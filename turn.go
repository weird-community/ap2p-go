package ap2p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	turnTimeout          = 15 * time.Second
	turnMaxResponseBytes = 65_536
)

// TurnIceServer holds time-limited TURN credentials with redacted formatting.
type TurnIceServer struct {
	URLs       []string
	Username   string
	Credential string
}

func (s TurnIceServer) String() string {
	return fmt.Sprintf("TurnIceServer{URLs:%d, <redacted>}", len(s.URLs))
}

func (s TurnIceServer) GoString() string { return s.String() }

// TurnCredentialsOptions configures a TurnCredentialsProvider.
type TurnCredentialsOptions struct {
	BaseURL      string
	OriginHeader string
	HostHeader   string
	BearerToken  string
	Proxy        *ProxyConfig
	RenewBefore  time.Duration
}

func (o TurnCredentialsOptions) String() string   { return "TurnCredentialsOptions{<redacted>}" }
func (o TurnCredentialsOptions) GoString() string { return o.String() }

// TurnCredentialsProvider fetches and caches short-lived turn:/turns: ICE servers
// from GET <BaseURL>/turn-credentials through proxy-aware HTTP with no redirects.
type TurnCredentialsProvider struct {
	mu           sync.Mutex
	baseURL      string
	originHeader string
	hostHeader   string
	bearerToken  string
	httpClient   *http.Client
	renewBefore  time.Duration
	cached       []TurnIceServer
	expiresAt    time.Time
}

func NewTurnCredentialsProvider(opts TurnCredentialsOptions) (*TurnCredentialsProvider, error) {
	base := strings.TrimRight(opts.BaseURL, "/")
	if strings.TrimSpace(base) == "" {
		return nil, errors.New("turn-credentials BaseURL must not be empty")
	}
	if isOnionURL(base) && opts.Proxy == nil {
		return nil, errors.New(".onion turn-credentials endpoint requires a proxy")
	}
	if err := validateNoCtl(opts.OriginHeader, "Origin header"); err != nil {
		return nil, err
	}
	if err := validateNoCtl(opts.HostHeader, "Host header"); err != nil {
		return nil, err
	}
	if err := validateNoCtl(opts.BearerToken, "bearer token"); err != nil {
		return nil, err
	}
	renew := opts.RenewBefore
	if renew <= 0 {
		renew = 60 * time.Second
	}
	p := opts.Proxy
	tr := &http.Transport{
		IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialWithProxy(ctx, addr, p)
		},
	}
	return &TurnCredentialsProvider{
		baseURL:      base,
		originHeader: opts.OriginHeader,
		hostHeader:   opts.HostHeader,
		bearerToken:  opts.BearerToken,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		renewBefore: renew,
	}, nil
}

func (t *TurnCredentialsProvider) Servers(ctx context.Context) ([]TurnIceServer, error) {
	now := time.Now()
	t.mu.Lock()
	if len(t.cached) > 0 && t.expiresAt.Sub(now) > t.renewBefore {
		out := make([]TurnIceServer, len(t.cached))
		copy(out, t.cached)
		t.mu.Unlock()
		return out, nil
	}
	t.mu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, turnTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, "GET", t.baseURL+"/turn-credentials", nil)
	if err != nil {
		return nil, err
	}
	if t.hostHeader != "" {
		req.Host = t.hostHeader
	}
	if t.originHeader != "" {
		req.Header.Set("Origin", t.originHeader)
	}
	if t.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.bearerToken)
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, turnMaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > turnMaxResponseBytes {
		return nil, errors.New("turn-credentials response exceeded 64 KiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("turn-credentials returned HTTP %d", resp.StatusCode)
	}

	var top map[string]any
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	inner := top
	if sub, ok := top["credentials"].(map[string]any); ok && sub != nil {
		inner = sub
	}
	var rawURLs []string
	switch v := inner["urls"].(type) {
	case string:
		rawURLs = []string{v}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				rawURLs = append(rawURLs, s)
			}
		}
	default:
		return nil, errors.New("missing urls in turn-credentials")
	}
	urls := make([]string, 0, len(rawURLs))
	for _, u := range rawURLs {
		lu := strings.ToLower(u)
		if strings.HasPrefix(lu, "turn:") || strings.HasPrefix(lu, "turns:") {
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 {
		return nil, errors.New("no valid turn:/turns: URLs in turn-credentials")
	}
	username, _ := inner["username"].(string)
	credential, _ := inner["credential"].(string)
	if username == "" || credential == "" {
		return nil, errors.New("empty TURN username or credential in turn-credentials")
	}
	ttl := 3600.0
	if rawTTL, ok := inner["ttl"].(float64); ok && !math.IsNaN(rawTTL) && !math.IsInf(rawTTL, 0) {
		ttl = math.Max(60.0, math.Min(rawTTL, 86400.0))
	}
	servers := []TurnIceServer{{URLs: urls, Username: username, Credential: credential}}
	t.mu.Lock()
	t.cached = servers
	t.expiresAt = time.Now().Add(time.Duration(ttl * float64(time.Second)))
	t.mu.Unlock()
	out := make([]TurnIceServer, len(servers))
	copy(out, servers)
	return out, nil
}

func (t *TurnCredentialsProvider) CurrentServers() []TurnIceServer {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]TurnIceServer, len(t.cached))
	copy(out, t.cached)
	return out
}

func (t *TurnCredentialsProvider) String() string {
	return fmt.Sprintf("TurnCredentialsProvider{BaseURL:%q, <redacted>}", t.baseURL)
}

func (t *TurnCredentialsProvider) GoString() string { return t.String() }
