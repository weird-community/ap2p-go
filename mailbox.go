package ap2p

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// MailboxEndpoint configures one offline mailbox operator endpoint.
type MailboxEndpoint struct {
	BaseURL    string
	Token      string
	HostHeader string
	Proxy      *ProxyConfig
}

func (e MailboxEndpoint) String() string   { return fmt.Sprintf("MailboxEndpoint{BaseURL:%q, <redacted>}", e.BaseURL) }
func (e MailboxEndpoint) GoString() string { return e.String() }

type mailboxEndpointState struct {
	id             string
	baseURL        string
	hostHeader     string
	httpClient     *http.Client
	token          string
	tokenExpiresMs int64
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
	BaseURL     string
	Endpoints   []MailboxEndpoint
	Config      *NamespaceConfig
	Secret      *RoomSecret
	Rotation    MailboxRotation
	Token       string
	HostHeader  string
	Proxy       *ProxyConfig
	Revocations *RevocationStore
	PollTimeout time.Duration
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
			if ep.Proxy == nil {
				ep.Proxy = opts.Proxy
			}
			rawEps[i] = ep
		}
	} else if opts.BaseURL != "" {
		rawEps = []MailboxEndpoint{{
			BaseURL:    opts.BaseURL,
			Token:      opts.Token,
			HostHeader: opts.HostHeader,
			Proxy:      opts.Proxy,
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
	}

	states := make([]*mailboxEndpointState, 0, len(rawEps))
	for i, ep := range rawEps {
		if err := validateNoCtl(ep.HostHeader, "Host header"); err != nil {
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
			id:         fmt.Sprintf("%d:%s", i, clean),
			baseURL:    clean,
			hostHeader: ep.HostHeader,
			httpClient: &http.Client{
				Transport: tr,
				Timeout:   0,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			},
			token:          ep.Token,
			tokenExpiresMs: exp,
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
	return &MailboxClient{
		cfg:         opts.Config,
		revocations: opts.Revocations,
		endpoints:   states,
		handle:      h,
		pollTimeout: pt,
	}, nil
}

func (m *MailboxClient) ensureToken(ctx context.Context, ep *mailboxEndpointState) (string, error) {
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
			tok, err := m.ensureToken(ctx, ep)
			if err != nil {
				resCh[idx] = depResult{err: err}
				return
			}
			reqCtx, cancel := context.WithTimeout(ctx, mailboxDepositTimeout(len(blob)))
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, "POST", ep.baseURL+"/mailbox/v1/rooms/"+url.PathEscape(dep.MailboxRoomID)+"/messages", bytes.NewReader(blob))
			if err != nil {
				resCh[idx] = depResult{err: err}
				return
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "application/octet-stream")
			if ep.hostHeader != "" {
				req.Host = ep.hostHeader
			}
			resp, err := ep.httpClient.Do(req)
			if err != nil {
				resCh[idx] = depResult{err: err}
				return
			}
			body, readErr := readLimitedBody(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				resCh[idx] = depResult{err: readErr}
				return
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

func (m *MailboxClient) PollPartial(ctx context.Context) ([]json.RawMessage, []error) {
	msgs, errs, _ := m.pollAll(ctx)
	return msgs, errs
}

func (m *MailboxClient) Poll(ctx context.Context) ([]json.RawMessage, error) {
	msgs, errs, healthy := m.pollAll(ctx)
	if len(m.endpoints) == 1 {
		if len(errs) > 0 {
			return msgs, errs[0]
		}
		return msgs, nil
	}
	if healthy == 0 {
		if len(errs) > 0 {
			return msgs, errs[0]
		}
		return msgs, errors.New("all mailbox endpoints failed")
	}
	return msgs, nil
}

func (m *MailboxClient) pollAll(ctx context.Context) ([]json.RawMessage, []error, int) {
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
		itemsJSON string
	}
	type epPollResult struct {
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
			results[i] = epPollResult{epID: ep.id, err: epTargetErr[i]}
			continue
		}
		wg.Add(1)
		go func(idx int, ep *mailboxEndpointState, targets []pollTarget) {
			defer wg.Done()
			tok, err := m.ensureToken(ctx, ep)
			if err != nil {
				results[idx] = epPollResult{epID: ep.id, err: err}
				return
			}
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
				for pages < mailboxMaxPages {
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
					itemsBytes, _ := json.Marshal(items)
					batches = append(batches, pollBatch{
						bucket:    t.Bucket,
						oldestSeq: oldest,
						itemsJSON: string(itemsBytes),
					})
				}
			}
			results[idx] = epPollResult{epID: ep.id, batches: batches, err: epErr, ok: epOK}
		}(i, ep, epTargets[i])
	}
	wg.Wait()

	var collected []json.RawMessage
	var errs []error
	healthy := 0
	for _, r := range results {
		epOK := r.ok
		for _, b := range r.batches {
			args := map[string]any{
				"handle":      h,
				"endpoint_id": r.epID,
				"bucket":      b.bucket,
				"items_json":  b.itemsJSON,
			}
			if b.oldestSeq != nil {
				args["oldest_seq"] = *b.oldestSeq
			}
			ingRaw, err := invoke("mailbox_ingest_polled_for", args, false)
			if err != nil {
				epOK = false
				errs = append(errs, err)
				break
			}
			var msgs []json.RawMessage
			if json.Unmarshal(ingRaw, &msgs) == nil {
				if m.revocations != nil {
					for _, rawMsg := range msgs {
						var env struct {
							Kind      string          `json:"kind"`
							Tombstone json.RawMessage `json:"tombstone"`
						}
						if json.Unmarshal(rawMsg, &env) == nil && env.Kind == "revoke" && len(env.Tombstone) > 0 {
							_, _ = m.revocations.IngestTrackedJSON(m.cfg, string(env.Tombstone))
						}
					}
				}
				collected = append(collected, msgs...)
			}
		}
		if r.err != nil {
			errs = append(errs, r.err)
		}
		if epOK {
			healthy++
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
