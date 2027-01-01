package ap2p

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxMailboxHTTPBytes     = 8 * 1024 * 1024
	mailboxMetaTimeout      = 30 * time.Second
	mailboxPollTimeout      = 60 * time.Second
	mailboxDefaultPageLimit = 50
	mailboxSlowPageLimit    = 5
	mailboxMaxPages         = 64
)

func mailboxDepositTimeout(n int) time.Duration {
	secs := 0
	if n > 0 {
		secs = (n + 1023) / 1024
	}
	if secs < 30 {
		secs = 30
	}
	return time.Duration(secs+15) * time.Second
}

func isTimeoutErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "timed out") ||
		strings.Contains(strings.ToLower(err.Error()), "deadline exceeded")
}

func readLimitedBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxMailboxHTTPBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxMailboxHTTPBytes {
		return nil, errors.New("mailbox HTTP response exceeded size limit")
	}
	return b, nil
}

// MailboxToken holds a scoped bearer token with redacted formatting.
type MailboxToken struct {
	Token     string
	ExpiresAt time.Time
	Room      string
}

func (t MailboxToken) String() string   { return "MailboxToken{<redacted>}" }
func (t MailboxToken) GoString() string { return t.String() }

// MailboxTokenProvider supplies and invalidates bearer tokens shared across rooms.
type MailboxTokenProvider interface {
	Token(ctx context.Context, baseURL, room string) (MailboxToken, error)
	Invalidate(ctx context.Context, baseURL, room, failedToken string)
}

type inflightToken struct {
	done chan struct{}
	tok  MailboxToken
	err  error
}

// OpenMintMailboxTokenProvider coalesces concurrent /mailbox-credentials mints
// across rooms, sends Origin when configured, renews before expiry, and clears on 401.
type OpenMintMailboxTokenProvider struct {
	mu           sync.Mutex
	originHeader string
	hostHeader   string
	proxy        *ProxyConfig
	ttlSeconds   int
	scopeToRoom  bool
	renewBefore  time.Duration
	nowFn        func() time.Time
	httpClient   *http.Client
	cache        map[string]MailboxToken
	inflight     map[string]*inflightToken
}

type OpenMintMailboxTokenProviderOptions struct {
	OriginHeader string
	HostHeader   string
	Proxy        *ProxyConfig
	TTLSeconds   int
	ScopeToRoom  bool
	RenewBefore  time.Duration
	NowFn        func() time.Time
}

func (o OpenMintMailboxTokenProviderOptions) String() string {
	return "OpenMintMailboxTokenProviderOptions{<redacted>}"
}
func (o OpenMintMailboxTokenProviderOptions) GoString() string { return o.String() }

func (p *OpenMintMailboxTokenProvider) String() string   { return "OpenMintMailboxTokenProvider{<redacted>}" }
func (p *OpenMintMailboxTokenProvider) GoString() string { return p.String() }

func NewOpenMintMailboxTokenProvider(opts OpenMintMailboxTokenProviderOptions) (*OpenMintMailboxTokenProvider, error) {
	if err := validateNoCtl(opts.OriginHeader, "Origin header"); err != nil {
		return nil, err
	}
	if err := validateNoCtl(opts.HostHeader, "Host header"); err != nil {
		return nil, err
	}
	renew := opts.RenewBefore
	if renew <= 0 {
		renew = 300 * time.Second
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	p := opts.Proxy
	tr := &http.Transport{
		IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialWithProxy(ctx, addr, p)
		},
	}
	return &OpenMintMailboxTokenProvider{
		originHeader: opts.OriginHeader,
		hostHeader:   opts.HostHeader,
		proxy:        opts.Proxy,
		ttlSeconds:   opts.TTLSeconds,
		scopeToRoom:  opts.ScopeToRoom,
		renewBefore:  renew,
		nowFn:        nowFn,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache:    make(map[string]MailboxToken),
		inflight: make(map[string]*inflightToken),
	}, nil
}

func proxyEqual(a, b *ProxyConfig) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.URL == b.URL
}

func (p *OpenMintMailboxTokenProvider) cacheKey(baseURL, room string) string {
	norm := strings.TrimRight(baseURL, "/")
	if p.scopeToRoom && room != "" {
		return norm + "|" + room
	}
	return norm + "|*"
}

func (p *OpenMintMailboxTokenProvider) Token(ctx context.Context, baseURL, room string) (MailboxToken, error) {
	norm := strings.TrimRight(baseURL, "/")
	if isOnionURL(norm) && p.proxy == nil {
		return MailboxToken{}, errors.New(".onion mailbox-credentials endpoint requires a proxy")
	}
	key := p.cacheKey(norm, room)
	p.mu.Lock()
	if cached, ok := p.cache[key]; ok && cached.ExpiresAt.Sub(p.nowFn()) > p.renewBefore {
		p.mu.Unlock()
		return cached, nil
	}
	if pending, ok := p.inflight[key]; ok {
		p.mu.Unlock()
		select {
		case <-pending.done:
			return pending.tok, pending.err
		case <-ctx.Done():
			return MailboxToken{}, ctx.Err()
		}
	}
	entry := &inflightToken{done: make(chan struct{})}
	p.inflight[key] = entry
	p.mu.Unlock()

	mintCtx := context.WithoutCancel(ctx)
	go func() {
		tok, err := p.mint(mintCtx, norm, room)
		p.mu.Lock()
		entry.tok = tok
		entry.err = err
		if err == nil {
			p.cache[key] = tok
		}
		if p.inflight[key] == entry {
			delete(p.inflight, key)
		}
		close(entry.done)
		p.mu.Unlock()
	}()
	select {
	case <-entry.done:
		return entry.tok, entry.err
	case <-ctx.Done():
		return MailboxToken{}, ctx.Err()
	}
}

func (p *OpenMintMailboxTokenProvider) mint(ctx context.Context, norm, room string) (MailboxToken, error) {
	var q []string
	if p.scopeToRoom && room != "" {
		q = append(q, "room="+url.QueryEscape(room))
	}
	if p.ttlSeconds > 0 {
		q = append(q, fmt.Sprintf("ttl=%d", p.ttlSeconds))
	}
	u := norm + "/mailbox-credentials"
	if len(q) > 0 {
		u += "?" + strings.Join(q, "&")
	}
	reqCtx, cancel := context.WithTimeout(ctx, mailboxMetaTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, "GET", u, nil)
	if err != nil {
		return MailboxToken{}, err
	}
	if p.hostHeader != "" {
		req.Host = p.hostHeader
	}
	if p.originHeader != "" {
		req.Header.Set("Origin", p.originHeader)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return MailboxToken{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return MailboxToken{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return MailboxToken{}, fmt.Errorf("mailbox mint failed: HTTP %d", resp.StatusCode)
	}
	var dto struct {
		Token     string   `json:"token"`
		TTL       float64  `json:"ttl"`
		TTLS      float64  `json:"ttl_s"`
		ExpiresAt *float64 `json:"expires_at"`
		Room      string   `json:"room"`
	}
	if err := json.Unmarshal(body, &dto); err != nil {
		return MailboxToken{}, err
	}
	if strings.TrimSpace(dto.Token) == "" {
		return MailboxToken{}, errors.New("mailbox-credentials returned empty token")
	}
	if err := validateNoCtl(dto.Token, "mailbox token"); err != nil {
		return MailboxToken{}, err
	}
	var exp time.Time
	if dto.ExpiresAt != nil && !math.IsNaN(*dto.ExpiresAt) && !math.IsInf(*dto.ExpiresAt, 0) {
		sec := int64(*dto.ExpiresAt)
		nsec := int64((*dto.ExpiresAt - float64(sec)) * 1e9)
		exp = time.Unix(sec, nsec)
	} else {
		ttl := dto.TTL
		if ttl <= 0 {
			ttl = dto.TTLS
		}
		if ttl <= 0 || math.IsNaN(ttl) || math.IsInf(ttl, 0) {
			ttl = 3600
		}
		if ttl > 86400 {
			ttl = 86400
		}
		exp = p.nowFn().Add(time.Duration(ttl * float64(time.Second)))
	}
	return MailboxToken{Token: dto.Token, ExpiresAt: exp, Room: dto.Room}, nil
}

func (p *OpenMintMailboxTokenProvider) Invalidate(_ context.Context, baseURL, room, failedToken string) {
	key := p.cacheKey(baseURL, room)
	p.mu.Lock()
	if cur, ok := p.cache[key]; ok {
		if failedToken == "" || cur.Token == failedToken {
			delete(p.cache, key)
		}
	}
	p.mu.Unlock()
}

// CustomMailboxTokenProvider wraps a caller-provided token fetcher with caching,
// coalescing, and compare-and-clear 401 invalidation.
type CustomMailboxTokenProvider struct {
	mu          sync.Mutex
	fetcher     func(ctx context.Context, baseURL, room string) (MailboxToken, error)
	scopeToRoom bool
	renewBefore time.Duration
	nowFn       func() time.Time
	cache       map[string]MailboxToken
	inflight    map[string]*inflightToken
}

func (p *CustomMailboxTokenProvider) String() string   { return "CustomMailboxTokenProvider{<redacted>}" }
func (p *CustomMailboxTokenProvider) GoString() string { return p.String() }

func NewCustomMailboxTokenProvider(
	fetcher func(ctx context.Context, baseURL, room string) (MailboxToken, error),
	scopeToRoom bool,
	renewBefore time.Duration,
) *CustomMailboxTokenProvider {
	if renewBefore <= 0 {
		renewBefore = 30 * time.Second
	}
	return &CustomMailboxTokenProvider{
		fetcher:     fetcher,
		scopeToRoom: scopeToRoom,
		renewBefore: renewBefore,
		nowFn:       time.Now,
		cache:       make(map[string]MailboxToken),
		inflight:    make(map[string]*inflightToken),
	}
}

func (p *CustomMailboxTokenProvider) cacheKey(baseURL, room string) string {
	norm := strings.TrimRight(baseURL, "/")
	if p.scopeToRoom && room != "" {
		return norm + "|" + room
	}
	return norm + "|*"
}

func (p *CustomMailboxTokenProvider) Token(ctx context.Context, baseURL, room string) (MailboxToken, error) {
	norm := strings.TrimRight(baseURL, "/")
	key := p.cacheKey(norm, room)
	p.mu.Lock()
	if cached, ok := p.cache[key]; ok && cached.ExpiresAt.Sub(p.nowFn()) > p.renewBefore {
		p.mu.Unlock()
		return cached, nil
	}
	if pending, ok := p.inflight[key]; ok {
		p.mu.Unlock()
		select {
		case <-pending.done:
			return pending.tok, pending.err
		case <-ctx.Done():
			return MailboxToken{}, ctx.Err()
		}
	}
	entry := &inflightToken{done: make(chan struct{})}
	p.inflight[key] = entry
	p.mu.Unlock()

	rArg := ""
	if p.scopeToRoom {
		rArg = room
	}
	fetchCtx := context.WithoutCancel(ctx)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				p.mu.Lock()
				entry.err = fmt.Errorf("custom token fetcher panicked: %v", rec)
				if p.inflight[key] == entry {
					delete(p.inflight, key)
				}
				close(entry.done)
				p.mu.Unlock()
			}
		}()
		tok, err := p.fetcher(fetchCtx, norm, rArg)
		p.mu.Lock()
		entry.tok = tok
		entry.err = err
		if err == nil {
			p.cache[key] = tok
		}
		if p.inflight[key] == entry {
			delete(p.inflight, key)
		}
		close(entry.done)
		p.mu.Unlock()
	}()
	select {
	case <-entry.done:
		return entry.tok, entry.err
	case <-ctx.Done():
		return MailboxToken{}, ctx.Err()
	}
}

func (p *CustomMailboxTokenProvider) Invalidate(_ context.Context, baseURL, room, failedToken string) {
	key := p.cacheKey(baseURL, room)
	p.mu.Lock()
	if cur, ok := p.cache[key]; ok {
		if failedToken == "" || cur.Token == failedToken {
			delete(p.cache, key)
		}
	}
	p.mu.Unlock()
}

// MailboxEnvelope wraps a decrypted mailbox message with its persistent bucket and seq.
type MailboxEnvelope struct {
	EndpointIndex int
	Bucket        string
	Seq           string
	Kind          string
	Payload       json.RawMessage
	ID            string
	TimestampMs   int64
	BinaryData    []byte
}

// MailboxReplayOptions controls cursor-preserving paged replay.
type MailboxReplayOptions struct {
	Bucket        string
	After         string
	Before        string
	Limit         int
	EndpointIndex int
}

// MailboxReplayPage holds one page of replayed mailbox envelopes and gap metadata.
type MailboxReplayPage struct {
	Items     []MailboxEnvelope
	HasMore   bool
	OldestSeq *string
	LatestSeq *string
	Gap       bool
}

func toMailboxEnvelope(epIdx int, bucket, seq string, raw json.RawMessage) MailboxEnvelope {
	env := MailboxEnvelope{
		EndpointIndex: epIdx,
		Bucket:        bucket,
		Seq:           seq,
		Kind:          "msg",
		Payload:       raw,
	}
	var obj struct {
		Kind        string `json:"kind"`
		ID          string `json:"id"`
		Ts          *int64 `json:"ts"`
		TimestampMs *int64 `json:"timestamp_ms"`
		D           string `json:"d"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if obj.Kind != "" {
			env.Kind = obj.Kind
		}
		env.ID = obj.ID
		if obj.Ts != nil {
			env.TimestampMs = *obj.Ts
		} else if obj.TimestampMs != nil {
			env.TimestampMs = *obj.TimestampMs
		}
		if env.Kind == "bin" && obj.D != "" {
			if decoded, err := base64.StdEncoding.DecodeString(obj.D); err == nil {
				env.BinaryData = decoded
			}
		}
	}
	return env
}

func normalizeDecSeq(s, label string) (string, error) {
	d := strings.TrimSpace(s)
	if d == "" {
		return "", fmt.Errorf("%s must be an unsigned decimal integer string", label)
	}
	for i := 0; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return "", fmt.Errorf("%s must be an unsigned decimal integer string", label)
		}
	}
	trimmed := strings.TrimLeft(d, "0")
	if trimmed == "" {
		return "0", nil
	}
	return trimmed, nil
}

// MailboxEndpoint configures one offline mailbox operator endpoint.
type MailboxEndpoint struct {
	BaseURL       string
	Token         string
	TokenProvider MailboxTokenProvider
	HostHeader    string
	OriginHeader  string
	Proxy         *ProxyConfig
}

func (e MailboxEndpoint) String() string   { return fmt.Sprintf("MailboxEndpoint{BaseURL:%q, <redacted>}", e.BaseURL) }
func (e MailboxEndpoint) GoString() string { return e.String() }

type mailboxEndpointState struct {
	index          int
	id             string
	baseURL        string
	hostHeader     string
	originHeader   string
	httpClient     *http.Client
	token          string
	tokenExpiresMs int64
	tokenProvider  MailboxTokenProvider
	pageLimit      int
}

// MailboxClient handles encrypted offline mailbox deposits and polling with rotation
// and optional multi-operator striping.
type MailboxClient struct {
	mu          sync.Mutex
	cfg         *NamespaceConfig
	revocations *RevocationStore
	endpoints   []*mailboxEndpointState
	handle      uint32
	pollTimeout time.Duration
}

type MailboxOptions struct {
	BaseURL       string
	Endpoints     []MailboxEndpoint
	Config        *NamespaceConfig
	Secret        *RoomSecret
	Rotation      MailboxRotation
	Token         string
	TokenProvider MailboxTokenProvider
	HostHeader    string
	OriginHeader  string
	Proxy         *ProxyConfig
	CursorsJSON   string
	Revocations   *RevocationStore
	PollTimeout   time.Duration
}

func (o MailboxOptions) String() string   { return "MailboxOptions{<redacted>}" }
func (o MailboxOptions) GoString() string { return o.String() }

func NewMailboxClient(opts MailboxOptions) (*MailboxClient, error) {
	var rawEps []MailboxEndpoint
	if len(opts.Endpoints) > 0 {
		multi := len(opts.Endpoints) > 1
		rawEps = make([]MailboxEndpoint, len(opts.Endpoints))
		for i, ep := range opts.Endpoints {
			if !multi && ep.HostHeader == "" {
				ep.HostHeader = opts.HostHeader
			}
			if !multi && ep.Token == "" {
				ep.Token = opts.Token
			}
			if ep.OriginHeader == "" {
				ep.OriginHeader = opts.OriginHeader
			}
			if ep.TokenProvider == nil {
				ep.TokenProvider = opts.TokenProvider
			}
			if ep.Proxy == nil {
				ep.Proxy = opts.Proxy
			}
			rawEps[i] = ep
		}
	} else if opts.BaseURL != "" {
		rawEps = []MailboxEndpoint{{
			BaseURL:       opts.BaseURL,
			Token:         opts.Token,
			TokenProvider: opts.TokenProvider,
			HostHeader:    opts.HostHeader,
			OriginHeader:  opts.OriginHeader,
			Proxy:         opts.Proxy,
		}}
	} else {
		return nil, errors.New("at least one mailbox endpoint is required")
	}

	anyProxy := false
	for _, ep := range rawEps {
		if ep.Proxy != nil {
			anyProxy = true
			break
		}
	}
	for _, ep := range rawEps {
		if strings.TrimSpace(ep.BaseURL) == "" {
			return nil, errors.New("mailbox endpoint BaseURL must not be empty")
		}
		if isOnionURL(ep.BaseURL) && ep.Proxy == nil {
			return nil, errors.New(".onion mailbox endpoint requires a proxy")
		}
		if anyProxy && ep.Proxy == nil {
			return nil, errors.New("cannot mix proxied and direct mailbox endpoints")
		}
		if omp, ok := ep.TokenProvider.(*OpenMintMailboxTokenProvider); ok && omp != nil {
			if !proxyEqual(omp.proxy, ep.Proxy) {
				return nil, errors.New("token provider proxy configuration must match mailbox endpoint proxy")
			}
		}
	}

	states := make([]*mailboxEndpointState, 0, len(rawEps))
	for i, ep := range rawEps {
		if err := validateNoCtl(ep.HostHeader, "Host header"); err != nil {
			return nil, err
		}
		if err := validateNoCtl(ep.OriginHeader, "Origin header"); err != nil {
			return nil, err
		}
		if err := validateNoCtl(ep.Token, "mailbox token"); err != nil {
			return nil, err
		}
		clean := strings.TrimRight(ep.BaseURL, "/")
		p := ep.Proxy
		tr := &http.Transport{
			IdleConnTimeout: 30 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialWithProxy(ctx, addr, p)
			},
		}
		var exp int64
		if ep.Token != "" {
			exp = 1<<62 - 1
		}
		states = append(states, &mailboxEndpointState{
			index:        i,
			id:           fmt.Sprintf("%d:%s", i, clean),
			baseURL:      clean,
			hostHeader:   ep.HostHeader,
			originHeader: ep.OriginHeader,
			httpClient: &http.Client{
				Transport: tr,
				Timeout:   0,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			},
			token:          ep.Token,
			tokenExpiresMs: exp,
			tokenProvider:  ep.TokenProvider,
			pageLimit:      mailboxDefaultPageLimit,
		})
	}

	ch, err := opts.Config.getHandle()
	if err != nil {
		return nil, err
	}
	sh, err := opts.Secret.getHandle()
	if err != nil {
		return nil, err
	}
	rot := opts.Rotation
	if rot.Mode == "" {
		rot = DefaultMailboxRotation()
	}
	h, err := invokeHandle("mailbox_new", map[string]any{
		"config":        ch,
		"secret":        sh,
		"rotation_mode": rot.Mode,
		"lookback_days": rot.LookbackDays,
	}, false)
	if err != nil {
		return nil, err
	}
	pt := opts.PollTimeout
	if pt <= 0 {
		pt = mailboxPollTimeout
	}
	mc := &MailboxClient{
		cfg:         opts.Config,
		revocations: opts.Revocations,
		endpoints:   states,
		handle:      h,
		pollTimeout: pt,
	}
	if opts.CursorsJSON != "" {
		if err := mc.ImportCursorsJSON(opts.CursorsJSON); err != nil {
			_ = mc.Close()
			return nil, err
		}
	}
	return mc, nil
}

func (m *MailboxClient) ExportCursorsJSON() (string, error) {
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return "", ErrDisposed
	}
	raw, err := invoke("mailbox_export_cursors", map[string]any{"handle": h}, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func (m *MailboxClient) ImportCursorsJSON(cursorsJSON string) error {
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return ErrDisposed
	}
	_, err := invoke("mailbox_import_cursors", map[string]any{
		"handle":       h,
		"cursors_json": cursorsJSON,
	}, false)
	return err
}

func (m *MailboxClient) SetCursor(bucket, seqDecimal string, endpointIndex int) error {
	if endpointIndex < 0 || endpointIndex >= len(m.endpoints) {
		return fmt.Errorf("invalid endpoint index: %d", endpointIndex)
	}
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return ErrDisposed
	}
	_, err := invoke("mailbox_set_cursor_for", map[string]any{
		"handle":      h,
		"endpoint_id": m.endpoints[endpointIndex].id,
		"bucket":      bucket,
		"seq":         seqDecimal,
	}, false)
	return err
}

func (m *MailboxClient) ActiveBuckets(nowUnixS uint64, endpointIndex int) ([]string, error) {
	if endpointIndex < 0 || endpointIndex >= len(m.endpoints) {
		return nil, fmt.Errorf("invalid endpoint index: %d", endpointIndex)
	}
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return nil, ErrDisposed
	}
	if nowUnixS == 0 {
		nowUnixS = uint64(time.Now().Unix())
	}
	raw, err := invoke("mailbox_poll_targets_for", map[string]any{
		"handle":      h,
		"endpoint_id": m.endpoints[endpointIndex].id,
		"now_unix_s":  nowUnixS,
	}, false)
	if err != nil {
		return nil, err
	}
	var targets []struct {
		Bucket string `json:"bucket"`
	}
	if err := json.Unmarshal(raw, &targets); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.Bucket)
	}
	return out, nil
}

func (m *MailboxClient) ensureToken(ctx context.Context, ep *mailboxEndpointState, room string) (string, error) {
	if ep.tokenProvider != nil {
		tok, err := ep.tokenProvider.Token(ctx, ep.baseURL, room)
		if err != nil {
			return "", err
		}
		return tok.Token, nil
	}
	m.mu.Lock()
	nowMs := time.Now().UnixMilli()
	if ep.token != "" && nowMs+30_000 < ep.tokenExpiresMs {
		t := ep.token
		m.mu.Unlock()
		return t, nil
	}
	m.mu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, mailboxMetaTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, "GET", ep.baseURL+"/mailbox-credentials", nil)
	if err != nil {
		return "", err
	}
	if ep.hostHeader != "" {
		req.Host = ep.hostHeader
	}
	if ep.originHeader != "" {
		req.Header.Set("Origin", ep.originHeader)
	}
	resp, err := ep.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("mailbox mint failed: HTTP %d", resp.StatusCode)
	}
	var dto struct {
		Token string  `json:"token"`
		TTL   float64 `json:"ttl"`
		TTLS  float64 `json:"ttl_s"`
	}
	if err := json.Unmarshal(body, &dto); err != nil {
		return "", err
	}
	if strings.TrimSpace(dto.Token) == "" {
		return "", errors.New("mailbox-credentials returned empty token")
	}
	if err := validateNoCtl(dto.Token, "mailbox token"); err != nil {
		return "", err
	}
	ttl := dto.TTL
	if ttl <= 0 {
		ttl = dto.TTLS
	}
	if ttl <= 0 {
		ttl = 3600
	}
	m.mu.Lock()
	ep.token = dto.Token
	ep.tokenExpiresMs = time.Now().UnixMilli() + int64(ttl*1000)
	m.mu.Unlock()
	return dto.Token, nil
}

func (m *MailboxClient) invalidateToken(ctx context.Context, ep *mailboxEndpointState, room, failedToken string) {
	if ep.tokenProvider != nil {
		ep.tokenProvider.Invalidate(ctx, ep.baseURL, room, failedToken)
		return
	}
	m.mu.Lock()
	if ep.token == failedToken && ep.tokenExpiresMs != 1<<62-1 {
		ep.token = ""
		ep.tokenExpiresMs = 0
	}
	m.mu.Unlock()
}

func (m *MailboxClient) DepositJSON(ctx context.Context, payload any) (string, error) {
	inner, err := json.Marshal(map[string]any{"kind": "msg", "payload": payload})
	if err != nil {
		return "", err
	}
	return m.depositInner(ctx, string(inner))
}

func (m *MailboxClient) DepositBinary(ctx context.Context, data []byte) (string, error) {
	inner, err := json.Marshal(map[string]any{"kind": "bin", "d": b64(data)})
	if err != nil {
		return "", err
	}
	return m.depositInner(ctx, string(inner))
}

func (m *MailboxClient) DepositRevocationJSON(ctx context.Context, tombstoneJSON string) (string, error) {
	inner, err := json.Marshal(map[string]any{"kind": "revoke", "tombstone": json.RawMessage(tombstoneJSON)})
	if err != nil {
		return "", err
	}
	return m.depositInner(ctx, string(inner))
}

func (m *MailboxClient) depositInner(ctx context.Context, innerJSON string) (string, error) {
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return "", ErrDisposed
	}
	raw, err := invoke("mailbox_build_deposit", map[string]any{
		"handle":     h,
		"now_unix_s": uint64(time.Now().Unix()),
		"inner_json": innerJSON,
	}, true)
	if err != nil {
		return "", err
	}
	var dep struct {
		MailboxRoomID string `json:"mailbox_room_id"`
		BlobB64       string `json:"blob_b64"`
	}
	if err := json.Unmarshal(raw, &dep); err != nil {
		return "", err
	}
	blob, err := unb64(dep.BlobB64)
	if err != nil {
		return "", err
	}
	type depResult struct {
		seq string
		err error
	}
	resCh := make([]depResult, len(m.endpoints))
	var wg sync.WaitGroup
	for i, ep := range m.endpoints {
		wg.Add(1)
		go func(idx int, ep *mailboxEndpointState) {
			defer wg.Done()
			for attempt := 0; attempt < 2; attempt++ {
				tok, err := m.ensureToken(ctx, ep, dep.MailboxRoomID)
				if err != nil {
					resCh[idx] = depResult{err: err}
					return
				}
				reqCtx, cancel := context.WithTimeout(ctx, mailboxDepositTimeout(len(blob)))
				req, err := http.NewRequestWithContext(reqCtx, "POST", ep.baseURL+"/mailbox/v1/rooms/"+url.PathEscape(dep.MailboxRoomID)+"/messages", bytes.NewReader(blob))
				if err != nil {
					cancel()
					resCh[idx] = depResult{err: err}
					return
				}
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Content-Type", "application/octet-stream")
				if ep.hostHeader != "" {
					req.Host = ep.hostHeader
				}
				if ep.originHeader != "" {
					req.Header.Set("Origin", ep.originHeader)
				}
				resp, err := ep.httpClient.Do(req)
				if err != nil {
					cancel()
					resCh[idx] = depResult{err: err}
					return
				}
				body, readErr := readLimitedBody(resp.Body)
				_ = resp.Body.Close()
				cancel()
				if readErr != nil {
					resCh[idx] = depResult{err: readErr}
					return
				}
				if resp.StatusCode == 401 && attempt == 0 {
					m.invalidateToken(ctx, ep, dep.MailboxRoomID, tok)
					continue
				}
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					resCh[idx] = depResult{err: fmt.Errorf("mailbox deposit failed: HTTP %d", resp.StatusCode)}
					return
				}
				var out struct {
					Seq string `json:"seq"`
				}
				_ = json.Unmarshal(body, &out)
				resCh[idx] = depResult{seq: out.Seq}
				return
			}
		}(i, ep)
	}
	wg.Wait()
	var firstSeq string
	haveSuccess := false
	var lastErr error
	for _, r := range resCh {
		if r.err != nil {
			lastErr = r.err
		} else if !haveSuccess {
			haveSuccess = true
			firstSeq = r.seq
		}
	}
	if haveSuccess {
		return firstSeq, nil
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("all mailbox endpoints failed")
}

func (m *MailboxClient) PollMessagesPartial(ctx context.Context) ([]MailboxEnvelope, []error) {
	envs, errs, _ := m.pollAllEnvelopes(ctx, true)
	return envs, errs
}

func (m *MailboxClient) PollMessages(ctx context.Context) ([]MailboxEnvelope, error) {
	envs, errs, healthy := m.pollAllEnvelopes(ctx, false)
	if len(m.endpoints) == 1 {
		if len(errs) > 0 {
			return envs, errs[0]
		}
		return envs, nil
	}
	if healthy == 0 {
		if len(errs) > 0 {
			return envs, errs[0]
		}
		return envs, errors.New("all mailbox endpoints failed")
	}
	return envs, nil
}

func (m *MailboxClient) PollPartial(ctx context.Context) ([]json.RawMessage, []error) {
	envs, errs := m.PollMessagesPartial(ctx)
	out := make([]json.RawMessage, 0, len(envs))
	for _, e := range envs {
		out = append(out, e.Payload)
	}
	return out, errs
}

func (m *MailboxClient) Poll(ctx context.Context) ([]json.RawMessage, error) {
	envs, err := m.PollMessages(ctx)
	out := make([]json.RawMessage, 0, len(envs))
	for _, e := range envs {
		out = append(out, e.Payload)
	}
	return out, err
}

func (m *MailboxClient) Replay(ctx context.Context, opts MailboxReplayOptions) (*MailboxReplayPage, error) {
	if opts.EndpointIndex < 0 || opts.EndpointIndex >= len(m.endpoints) {
		return nil, fmt.Errorf("invalid endpoint index: %d", opts.EndpointIndex)
	}
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return nil, ErrDisposed
	}
	ep := m.endpoints[opts.EndpointIndex]
	rawTargets, err := invoke("mailbox_poll_targets_for", map[string]any{
		"handle":      h,
		"endpoint_id": ep.id,
		"now_unix_s":  uint64(time.Now().Unix()),
	}, false)
	if err != nil {
		return nil, err
	}
	var targets []struct {
		Bucket        string `json:"bucket"`
		MailboxRoomID string `json:"mailbox_room_id"`
	}
	if err := json.Unmarshal(rawTargets, &targets); err != nil {
		return nil, err
	}
	var target *struct {
		Bucket        string `json:"bucket"`
		MailboxRoomID string `json:"mailbox_room_id"`
	}
	if opts.Bucket != "" {
		for i := range targets {
			if targets[i].Bucket == opts.Bucket {
				target = &targets[i]
				break
			}
		}
		if target == nil {
			return nil, fmt.Errorf("inactive bucket: %s", opts.Bucket)
		}
	} else {
		if len(targets) == 0 {
			return nil, errors.New("no active buckets")
		}
		target = &targets[len(targets)-1]
	}
	if opts.After != "" && opts.Before != "" {
		return nil, errors.New("pass either After or Before, not both")
	}
	var aNorm, bNorm string
	if opts.After != "" {
		aNorm, err = normalizeDecSeq(opts.After, "after")
		if err != nil {
			return nil, err
		}
	}
	if opts.Before != "" {
		bNorm, err = normalizeDecSeq(opts.Before, "before")
		if err != nil {
			return nil, err
		}
	}
	lim := opts.Limit
	if lim <= 0 {
		lim = mailboxDefaultPageLimit
	}
	if lim > 500 {
		lim = 500
	}
	q := []string{fmt.Sprintf("limit=%d", lim)}
	if aNorm != "" {
		q = append(q, "after="+url.QueryEscape(aNorm))
	}
	if bNorm != "" {
		q = append(q, "before="+url.QueryEscape(bNorm))
	}
	u := fmt.Sprintf("%s/mailbox/v1/rooms/%s/messages?%s", ep.baseURL, url.PathEscape(target.MailboxRoomID), strings.Join(q, "&"))

	var resp *http.Response
	var body []byte
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := m.ensureToken(ctx, ep, target.MailboxRoomID)
		if err != nil {
			return nil, err
		}
		reqCtx, cancel := context.WithTimeout(ctx, m.pollTimeout)
		req, err := http.NewRequestWithContext(reqCtx, "GET", u, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if ep.hostHeader != "" {
			req.Host = ep.hostHeader
		}
		if ep.originHeader != "" {
			req.Header.Set("Origin", ep.originHeader)
		}
		resp, err = ep.httpClient.Do(req)
		if err != nil {
			cancel()
			return nil, err
		}
		body, err = readLimitedBody(resp.Body)
		_ = resp.Body.Close()
		cancel()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 401 && attempt == 0 {
			m.invalidateToken(ctx, ep, target.MailboxRoomID, tok)
			continue
		}
		break
	}
	if resp.StatusCode == 404 {
		gap := false
		if aNorm != "" {
			if afterNum, ok := new(big.Int).SetString(aNorm, 10); ok && afterNum.Sign() > 0 {
				gap = true
			}
		}
		return &MailboxReplayPage{Items: []MailboxEnvelope{}, Gap: gap}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mailbox replay failed: HTTP %d", resp.StatusCode)
	}
	var dto struct {
		OldestSeq *string `json:"oldest_seq"`
		LatestSeq *string `json:"latest_seq"`
		HasMore   bool    `json:"has_more"`
		Messages  []struct {
			Seq     string `json:"seq"`
			Payload string `json:"payload"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &dto); err != nil {
		return nil, err
	}
	gap := false
	if aNorm != "" && dto.OldestSeq != nil {
		afterNum, okA := new(big.Int).SetString(aNorm, 10)
		oldestNum, okO := new(big.Int).SetString(*dto.OldestSeq, 10)
		if okA && okO && oldestNum.Cmp(new(big.Int).Add(afterNum, big.NewInt(1))) > 0 {
			gap = true
		}
	}
	items := make([]MailboxEnvelope, 0, len(dto.Messages))
	for _, msg := range dto.Messages {
		blob, err := base64.StdEncoding.DecodeString(msg.Payload)
		if err != nil {
			continue
		}
		openedRaw, err := invoke("mailbox_open_blob_in_bucket", map[string]any{
			"handle": h,
			"bucket": target.Bucket,
			"blob":   b64(blob),
		}, false)
		if err != nil || string(openedRaw) == "null" {
			continue
		}
		var openedStr string
		if json.Unmarshal(openedRaw, &openedStr) == nil && openedStr != "" {
			items = append(items, toMailboxEnvelope(opts.EndpointIndex, target.Bucket, msg.Seq, json.RawMessage(openedStr)))
		}
	}
	return &MailboxReplayPage{
		Items:     items,
		HasMore:   dto.HasMore,
		OldestSeq: dto.OldestSeq,
		LatestSeq: dto.LatestSeq,
		Gap:       gap,
	}, nil
}

func (m *MailboxClient) pollAllEnvelopes(ctx context.Context, allowPartial bool) ([]MailboxEnvelope, []error, int) {
	m.mu.Lock()
	h := m.handle
	m.mu.Unlock()
	if h == 0 {
		return nil, []error{ErrDisposed}, 0
	}
	nowS := uint64(time.Now().Unix())
	type pollBatch struct {
		bucket    string
		oldestSeq *string
		items     []map[string]string
	}
	type epPollResult struct {
		epIdx   int
		epID    string
		batches []pollBatch
		err     error
		ok      bool
	}
	type pollTarget struct {
		Bucket        string  `json:"bucket"`
		MailboxRoomID string  `json:"mailbox_room_id"`
		AfterSeq      *string `json:"after_seq"`
	}
	epTargets := make([][]pollTarget, len(m.endpoints))
	epTargetErr := make([]error, len(m.endpoints))
	for i, ep := range m.endpoints {
		rawTargets, err := invoke("mailbox_poll_targets_for", map[string]any{
			"handle":      h,
			"endpoint_id": ep.id,
			"now_unix_s":  nowS,
		}, false)
		if err != nil {
			epTargetErr[i] = err
			continue
		}
		var targets []pollTarget
		if err := json.Unmarshal(rawTargets, &targets); err != nil {
			epTargetErr[i] = err
			continue
		}
		epTargets[i] = targets
	}

	results := make([]epPollResult, len(m.endpoints))
	var wg sync.WaitGroup
	for i, ep := range m.endpoints {
		if epTargetErr[i] != nil {
			results[i] = epPollResult{epIdx: ep.index, epID: ep.id, err: epTargetErr[i]}
			continue
		}
		wg.Add(1)
		go func(idx int, ep *mailboxEndpointState, targets []pollTarget) {
			defer wg.Done()
			var batches []pollBatch
			epOK := true
			var epErr error
			for _, t := range targets {
				cursor := ""
				if t.AfterSeq != nil {
					cursor = *t.AfterSeq
				}
				var oldest *string
				items := make([]map[string]string, 0)
				bucketBytes := 0
				pages := 0
				authRetried := false
				for pages < mailboxMaxPages {
					tok, err := m.ensureToken(ctx, ep, t.MailboxRoomID)
					if err != nil {
						epOK = false
						epErr = err
						break
					}
					m.mu.Lock()
					lim := ep.pageLimit
					m.mu.Unlock()
					if lim < mailboxSlowPageLimit {
						lim = mailboxSlowPageLimit
					}
					u := fmt.Sprintf("%s/mailbox/v1/rooms/%s/messages?after=%s&limit=%d",
						ep.baseURL, url.PathEscape(t.MailboxRoomID), url.QueryEscape(cursor), lim)
					reqCtx, cancel := context.WithTimeout(ctx, m.pollTimeout)
					req, err := http.NewRequestWithContext(reqCtx, "GET", u, nil)
					if err != nil {
						cancel()
						epOK = false
						epErr = err
						break
					}
					req.Header.Set("Authorization", "Bearer "+tok)
					if ep.hostHeader != "" {
						req.Host = ep.hostHeader
					}
					if ep.originHeader != "" {
						req.Header.Set("Origin", ep.originHeader)
					}
					resp, err := ep.httpClient.Do(req)
					if err != nil {
						cancel()
						if isTimeoutErr(err) && lim > mailboxSlowPageLimit {
							m.mu.Lock()
							ep.pageLimit = mailboxSlowPageLimit
							m.mu.Unlock()
							continue
						}
						epOK = false
						epErr = err
						break
					}
					body, readErr := readLimitedBody(resp.Body)
					_ = resp.Body.Close()
					cancel()
					if readErr != nil {
						if isTimeoutErr(readErr) && lim > mailboxSlowPageLimit {
							m.mu.Lock()
							ep.pageLimit = mailboxSlowPageLimit
							m.mu.Unlock()
							continue
						}
						epOK = false
						epErr = readErr
						break
					}
					if (resp.StatusCode == 408 || resp.StatusCode == 504) && lim > mailboxSlowPageLimit {
						m.mu.Lock()
						ep.pageLimit = mailboxSlowPageLimit
						m.mu.Unlock()
						continue
					}
					if resp.StatusCode == 401 && !authRetried {
						authRetried = true
						m.invalidateToken(ctx, ep, t.MailboxRoomID, tok)
						continue
					}
					if resp.StatusCode == 404 {
						break
					}
					if resp.StatusCode < 200 || resp.StatusCode >= 300 {
						epOK = false
						epErr = fmt.Errorf("mailbox poll failed: HTTP %d", resp.StatusCode)
						break
					}
					var dto struct {
						OldestSeq *string `json:"oldest_seq"`
						HasMore   bool    `json:"has_more"`
						Messages  []struct {
							Seq     string `json:"seq"`
							Payload string `json:"payload"`
						} `json:"messages"`
					}
					if err := json.Unmarshal(body, &dto); err != nil {
						epOK = false
						epErr = err
						break
					}
					if oldest == nil && dto.OldestSeq != nil {
						oldest = dto.OldestSeq
					}
					curNum := new(big.Int)
					if _, ok := curNum.SetString(cursor, 10); !ok {
						curNum.SetInt64(0)
					}
					maxNum := new(big.Int).Set(curNum)
					maxStr := ""
					for _, msg := range dto.Messages {
						items = append(items, map[string]string{"seq": msg.Seq, "payload_b64": msg.Payload})
						bucketBytes += (len(msg.Payload) * 3) / 4
						if sn, ok := new(big.Int).SetString(msg.Seq, 10); ok && sn.Cmp(maxNum) > 0 {
							maxNum = sn
							maxStr = msg.Seq
						}
					}
					pages++
					if bucketBytes >= 16*1024*1024 {
						break
					}
					if dto.HasMore && maxStr != "" && maxNum.Cmp(curNum) > 0 {
						cursor = maxStr
						continue
					}
					break
				}
				if !epOK {
					break
				}
				if len(items) > 0 || oldest != nil {
					batches = append(batches, pollBatch{
						bucket:    t.Bucket,
						oldestSeq: oldest,
						items:     items,
					})
				}
			}
			results[idx] = epPollResult{epIdx: ep.index, epID: ep.id, batches: batches, err: epErr, ok: epOK}
		}(i, ep, epTargets[i])
	}
	wg.Wait()

	healthy := 0
	singleFailed := false
	for _, r := range results {
		if r.ok {
			healthy++
		}
		if r.err != nil {
			singleFailed = true
		}
	}
	if !allowPartial && ((len(m.endpoints) == 1 && singleFailed) || healthy == 0) {
		var errs []error
		for _, r := range results {
			if r.err != nil {
				errs = append(errs, r.err)
			}
		}
		return nil, errs, healthy
	}

	const maxIngestChunkBytes = 1024 * 1024
	var collected []MailboxEnvelope
	var errs []error
	for _, r := range results {
		if allowPartial || r.ok {
			for _, b := range r.batches {
				first := true
				for start := 0; start < len(b.items) || (first && b.oldestSeq != nil); {
					end := start
					chunkBytes := 2
					for end < len(b.items) {
						itBytes, _ := json.Marshal(b.items[end])
						if end > start && chunkBytes+len(itBytes)+1 > maxIngestChunkBytes {
							break
						}
						chunkBytes += len(itBytes) + 1
						end++
					}
					var chunk []map[string]string
					if end > start {
						chunk = b.items[start:end]
					} else {
						chunk = []map[string]string{}
					}
					itemsBytes, _ := json.Marshal(chunk)
					args := map[string]any{
						"handle":      h,
						"endpoint_id": r.epID,
						"bucket":      b.bucket,
						"items_json":  string(itemsBytes),
					}
					if first && b.oldestSeq != nil {
						args["oldest_seq"] = *b.oldestSeq
					}
					first = false
					start = end
					ingRaw, err := invoke("mailbox_ingest_polled_items_for", args, false)
					if err != nil {
						errs = append(errs, err)
						break
					}
					var items []struct {
						Bucket string          `json:"bucket"`
						Seq    string          `json:"seq"`
						Value  json.RawMessage `json:"value"`
					}
					if json.Unmarshal(ingRaw, &items) == nil {
						if m.revocations != nil {
							for _, it := range items {
								var env struct {
									Kind      string          `json:"kind"`
									Tombstone json.RawMessage `json:"tombstone"`
								}
								if json.Unmarshal(it.Value, &env) == nil && env.Kind == "revoke" && len(env.Tombstone) > 0 {
									_, _ = m.revocations.IngestTrackedJSON(m.cfg, string(env.Tombstone))
								}
							}
						}
						for _, it := range items {
							collected = append(collected, toMailboxEnvelope(r.epIdx, it.Bucket, it.Seq, it.Value))
						}
					}
					if start >= len(b.items) {
						break
					}
				}
			}
		}
		if r.err != nil {
			errs = append(errs, r.err)
		}
	}
	return collected, errs, healthy
}

func (m *MailboxClient) Close() error {
	m.mu.Lock()
	h := m.handle
	m.handle = 0
	eps := m.endpoints
	for _, ep := range eps {
		ep.token = ""
		ep.tokenExpiresMs = 0
	}
	m.mu.Unlock()
	for _, ep := range eps {
		if ep.httpClient != nil {
			ep.httpClient.CloseIdleConnections()
		}
	}
	freeHandle(h)
	return nil
}

func (m *MailboxClient) String() string   { return "<redacted>" }
func (m *MailboxClient) GoString() string { return "<redacted>" }
