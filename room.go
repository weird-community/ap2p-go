package ap2p

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

func isValidPeerID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isOnionURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.Contains(strings.ToLower(raw), ".onion")
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return strings.HasSuffix(h, ".onion")
}

const (
	maxRosterPeers     = 4096
	maxRoomDataEvents  = 512
	maxRoomStateEvents = 4096
	multiConnectSettle = 250 * time.Millisecond
)

var fatalRelayErrorCodes = map[string]bool{
	"room-full":          true,
	"too-many-rooms":     true,
	"origin-not-allowed": true,
	"invalid-room":       true,
	"invalid-peer":       true,
	"app-suspended":      true,
}

func isRoomDataEvent(t string) bool {
	return t == "message" || t == "binary" || t == "assembly_dropped" || t == "identity_revoked"
}

type RoomEndpoint struct {
	WsURL        string
	HostHeader   string
	OriginHeader string
	Proxy        *ProxyConfig
}

type RoomEvent struct {
	Type          string
	PeerID        string
	Identity      *Fingerprint
	PublicKeys    *PeerPublicKeys
	Delegation    *PeerDelegationInfo
	Transport     PeerTransport
	Status        *RoomConnectionStatus
	Code          string
	Message       string
	EndpointIndex int
	Root          *Fingerprint
	Tombstone     json.RawMessage
	Payload       json.RawMessage
	Data          []byte
	ID            string
	Reason        string
	AllowDirect   bool
	Epoch         string
	Gen           uint64
	PurgePrior    bool
	Count         int
}

type CoverSchedule string

const (
	CoverScheduleSteady  CoverSchedule = "steady"
	CoverSchedulePoisson CoverSchedule = "poisson"
)

type CoverTrafficOptions struct {
	Enabled            *bool
	Schedule           CoverSchedule
	IntervalMs         uint64
	JitterMs           *uint64
	MinPadBytes        int
	MaxPadBytes        int
	MaxBytesPerSec     int
	SuppressWhenActive *bool
	ShapeRealTraffic   *bool
}

func BoolPtr(v bool) *bool      { return &v }
func Uint64Ptr(v uint64) *uint64 { return &v }

func (c *CoverTrafficOptions) toMap() map[string]any {
	m := map[string]any{}
	if c.Enabled != nil {
		m["enabled"] = *c.Enabled
	}
	if c.Schedule != "" {
		m["schedule"] = string(c.Schedule)
	}
	if c.IntervalMs > 0 {
		m["interval_ms"] = c.IntervalMs
	}
	if c.JitterMs != nil {
		m["jitter_ms"] = *c.JitterMs
	}
	if c.MinPadBytes > 0 {
		m["min_pad_bytes"] = c.MinPadBytes
	}
	if c.MaxPadBytes > 0 {
		m["max_pad_bytes"] = c.MaxPadBytes
	}
	if c.MaxBytesPerSec > 0 {
		m["max_bytes_per_sec"] = c.MaxBytesPerSec
	}
	if c.SuppressWhenActive != nil {
		m["suppress_when_active"] = *c.SuppressWhenActive
	}
	if c.ShapeRealTraffic != nil {
		m["shape_real_traffic"] = *c.ShapeRealTraffic
	}
	return m
}

type RoomOptions struct {
	WsURL             string
	Endpoints         []RoomEndpoint
	Config            *NamespaceConfig
	Secret            *RoomSecret
	PeerID            string
	Identity          *HybridIdentity
	IPPrivacy         IpPrivacyMode
	HasTurnServers    bool
	LimitsJSON        string
	CoverTraffic      *CoverTrafficOptions
	HostHeader        string
	OriginHeader      string
	Proxy             *ProxyConfig
	AllowProxyWithRtc bool
	RtcFactory        RtcFactory
	AllowsDirect      func(peerID string, identity *Fingerprint) bool
	Revocations          *RevocationStore
	PinnedRoots          []string
	DisableAutoReconnect bool
	MaxReconnectDelay    time.Duration
	PingTimeout          time.Duration
	WakeProbeTimeout     time.Duration
}

func (o RoomOptions) resolveEndpoints() ([]RoomEndpoint, error) {
	var out []RoomEndpoint
	if len(o.Endpoints) > 0 {
		multi := len(o.Endpoints) > 1
		out = make([]RoomEndpoint, len(o.Endpoints))
		for i, ep := range o.Endpoints {
			if !multi && ep.HostHeader == "" {
				ep.HostHeader = o.HostHeader
			}
			if ep.OriginHeader == "" {
				ep.OriginHeader = o.OriginHeader
			}
			if ep.Proxy == nil {
				ep.Proxy = o.Proxy
			}
			out[i] = ep
		}
	} else if o.WsURL != "" {
		out = []RoomEndpoint{{
			WsURL:        o.WsURL,
			HostHeader:   o.HostHeader,
			OriginHeader: o.OriginHeader,
			Proxy:        o.Proxy,
		}}
	} else {
		return nil, errors.New("at least one room endpoint is required")
	}
	anyProxy := false
	for _, ep := range out {
		if ep.Proxy != nil {
			anyProxy = true
			break
		}
	}
	for _, ep := range out {
		if strings.TrimSpace(ep.WsURL) == "" {
			return nil, errors.New("room endpoint WsURL must not be empty")
		}
		if isOnionURL(ep.WsURL) && ep.Proxy == nil {
			return nil, errors.New(".onion room endpoint requires a proxy")
		}
		if anyProxy && ep.Proxy == nil {
			return nil, errors.New("cannot mix proxied and direct room endpoints")
		}
	}
	return out, nil
}

type pingProgress struct {
	pongMode bool
	val      uint64
}

type Room struct {
	RoomID          string
	PeerID          string
	PubsubTopic     string
	cfg                   *NamespaceConfig
	revocations           *RevocationStore
	lastRevGen            uint64
	cachedRevocationsJSON string
	hasCachedRevocations  bool
	mu                    sync.Mutex
	feedMu                sync.Mutex
	handle                uint32
	tickInterval          time.Duration
	openSockets           map[int]*wsClient
	socketOpenedAt        map[int]time.Time
	pingDeadlines         map[int]time.Time
	pingArmedAt           map[int]time.Time
	pingBaseline          map[int]pingProgress
	wakeProbeActive       map[int]bool
	probeTimers           map[int]*time.Timer
	connectingEps         map[int]bool
	connectGens           map[int]uint64
	nextConnectGen        uint64
	connectingCancels     map[int]context.CancelFunc
	peerPcGens            map[string]uint64
	reconnectTimers       map[int]*time.Timer
	reconnectAttempts     map[int]int
	fatalEps              map[int]bool
	peerTransports        map[string]PeerTransport
	peerFps               map[string]Fingerprint
	peerKeys              map[string]*PeerPublicKeys
	resolvedEndpoints     []RoomEndpoint
	autoReconnect         bool
	maxReconnectDelay     time.Duration
	pingTimeout           time.Duration
	wakeProbeTimeout      time.Duration
	dialCtx               context.Context
	endpointRosters       map[int][]string
	pendingInitial        int
	rtcFactory            RtcFactory
	allowsDirect          func(string, *Fingerprint) bool
	peers                 map[string]RtcPeerAdapter
	events                chan RoomEvent
	eventMu               sync.Mutex
	eventCond             *sync.Cond
	eventQueue            []RoomEvent
	eventDataCnt          int
	eventStateCnt         int
	eventDropped          int
	eventClosed           bool
	outMu                 sync.Mutex
	outCond               *sync.Cond
	outQ                  []func()
	prioQ                 []func()
	outClosed             bool
	outDone               chan struct{}
	rtcIn                 chan map[string]any
	done                  chan struct{}
	cancelDial            context.CancelFunc
	closed                bool
	wsClosedEmitted       bool
}

func ConnectRoom(ctx context.Context, opts RoomOptions) (*Room, error) {
	privacy := opts.IPPrivacy
	if privacy == "" {
		privacy = IpPrivacyTrustedDirect
	}
	endpoints, err := opts.resolveEndpoints()
	if err != nil {
		return nil, err
	}
	for _, ep := range endpoints {
		if ep.Proxy != nil && privacy != IpPrivacyWsOnly && !opts.AllowProxyWithRtc {
			return nil, errors.New("proxy requires IpPrivacyWsOnly unless AllowProxyWithRtc is explicitly true")
		}
		if ep.Proxy != nil && strings.TrimSpace(ep.Proxy.URL) == "" {
			return nil, errors.New("proxy URL must not be empty")
		}
	}
	ch, err := opts.Config.getHandle()
	if err != nil {
		return nil, err
	}
	sh, err := opts.Secret.getHandle()
	if err != nil {
		return nil, err
	}
	pid := opts.PeerID
	if pid == "" {
		pid, err = GeneratePeerID()
		if err != nil {
			return nil, err
		}
	}
	args := map[string]any{
		"config":           ch,
		"secret":           sh,
		"self_peer_id":     pid,
		"ip_privacy":       string(privacy),
		"has_turn_servers": opts.HasTurnServers,
		"now_ms":           uint64(time.Now().UnixMilli()),
	}
	if opts.Identity != nil {
		if opts.Revocations != nil {
			if certJSON, err := opts.Identity.DelegationJSON(); err == nil && certJSON != "" {
				if rev, _ := opts.Revocations.IsCertRevokedJSON(opts.Config, certJSON); rev {
					return nil, errors.New("local delegated identity is revoked")
				}
			}
		}
		ih, err := opts.Identity.getHandle()
		if err != nil {
			return nil, err
		}
		args["identity"] = ih
	}
	if opts.LimitsJSON != "" || opts.CoverTraffic != nil {
		merged := map[string]any{}
		if opts.LimitsJSON != "" {
			dec := json.NewDecoder(strings.NewReader(opts.LimitsJSON))
			dec.UseNumber()
			if err := dec.Decode(&merged); err != nil {
				return nil, err
			}
			if merged == nil {
				return nil, errors.New("limits_json must be a JSON object")
			}
			if err := dec.Decode(&struct{}{}); err != io.EOF {
				return nil, errors.New("limits_json must be a JSON object")
			}
		}
		if opts.CoverTraffic != nil {
			existing, ok := merged["cover_traffic"].(map[string]any)
			if !ok || existing == nil {
				existing = map[string]any{}
			}
			for k, v := range opts.CoverTraffic.toMap() {
				existing[k] = v
			}
			if _, hasEnabled := existing["enabled"]; !hasEnabled {
				existing["enabled"] = true
			}
			merged["cover_traffic"] = existing
		}
		raw, err := json.Marshal(merged)
		if err != nil {
			return nil, err
		}
		args["limits_json"] = string(raw)
	}
	h, err := invokeHandle("room_new", args, true)
	if err != nil {
		return nil, err
	}
	infoRaw, err := invoke("room_info", map[string]any{"handle": h}, false)
	if err != nil {
		freeHandle(h)
		return nil, err
	}
	var info struct {
		RoomID            string `json:"room_id"`
		PubsubTopic       string `json:"pubsub_topic"`
		SelfPeerID        string `json:"self_peer_id"`
		RecommendedTickMs uint64 `json:"recommended_tick_ms"`
	}
	if err := json.Unmarshal(infoRaw, &info); err != nil {
		freeHandle(h)
		return nil, err
	}
	tickMs := info.RecommendedTickMs
	if tickMs < 50 {
		tickMs = 500
	}
	allowsFn := opts.AllowsDirect
	if allowsFn == nil {
		allowsFn = func(string, *Fingerprint) bool { return false }
	}
	maxDelay := opts.MaxReconnectDelay
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second
	}
	if maxDelay < 250*time.Millisecond {
		maxDelay = 250 * time.Millisecond
	}
	pingTimeout := opts.PingTimeout
	if pingTimeout <= 0 {
		pingTimeout = 12 * time.Second
	}
	if pingTimeout < 200*time.Millisecond {
		pingTimeout = 200 * time.Millisecond
	}
	wakeProbeTimeout := opts.WakeProbeTimeout
	if wakeProbeTimeout <= 0 {
		wakeProbeTimeout = 3500 * time.Millisecond
	}
	if wakeProbeTimeout < 100*time.Millisecond {
		wakeProbeTimeout = 100 * time.Millisecond
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	roomCtx, cancelRoom := context.WithCancel(context.Background())
	r := &Room{
		RoomID:            info.RoomID,
		PeerID:            info.SelfPeerID,
		PubsubTopic:       info.PubsubTopic,
		cfg:               opts.Config,
		revocations:       opts.Revocations,
		handle:            h,
		tickInterval:      time.Duration(tickMs) * time.Millisecond,
		openSockets:       make(map[int]*wsClient),
		socketOpenedAt:    make(map[int]time.Time),
		pingDeadlines:     make(map[int]time.Time),
		pingArmedAt:       make(map[int]time.Time),
		pingBaseline:      make(map[int]pingProgress),
		wakeProbeActive:   make(map[int]bool),
		probeTimers:       make(map[int]*time.Timer),
		connectingEps:     make(map[int]bool),
		connectGens:       make(map[int]uint64),
		nextConnectGen:    1,
		connectingCancels: make(map[int]context.CancelFunc),
		peerPcGens:        make(map[string]uint64),
		reconnectTimers:   make(map[int]*time.Timer),
		reconnectAttempts: make(map[int]int),
		fatalEps:          make(map[int]bool),
		peerTransports:    make(map[string]PeerTransport),
		peerFps:           make(map[string]Fingerprint),
		peerKeys:          make(map[string]*PeerPublicKeys),
		resolvedEndpoints: endpoints,
		autoReconnect:     !opts.DisableAutoReconnect,
		maxReconnectDelay: maxDelay,
		pingTimeout:       pingTimeout,
		wakeProbeTimeout:  wakeProbeTimeout,
		dialCtx:           roomCtx,
		endpointRosters:   make(map[int][]string),
		pendingInitial:    len(endpoints),
		rtcFactory:        opts.RtcFactory,
		allowsDirect:      allowsFn,
		peers:             make(map[string]RtcPeerAdapter),
		events:            make(chan RoomEvent, 256),
		rtcIn:             make(chan map[string]any, 4096),
		done:              make(chan struct{}),
		cancelDial:        cancelRoom,
	}
	r.eventCond = sync.NewCond(&r.eventMu)
	r.outCond = sync.NewCond(&r.outMu)
	r.outDone = make(chan struct{})
	go r.outLoop()
	r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "connecting", TotalEndpoints: len(endpoints)}})
	if opts.Revocations != nil {
		if opts.Identity != nil {
			if fp, err := opts.Identity.EffectiveFingerprint(); err == nil {
				_ = opts.Revocations.ObserveRoot(fp.Hex)
			}
		}
		for _, rootHex := range opts.PinnedRoots {
			if err := opts.Revocations.PinRoot(rootHex); err != nil {
				_ = r.Close()
				return nil, err
			}
		}
		rh, err := opts.Revocations.getHandle()
		if err != nil {
			_ = r.Close()
			return nil, err
		}
		if _, err := invoke("room_import_revocations_store", map[string]any{
			"handle":      h,
			"now_ms":      uint64(max(0, time.Now().UnixMilli())),
			"revocations": rh,
		}, true); err != nil {
			_ = r.Close()
			return nil, err
		}
		if opts.Identity != nil {
			_, _ = invoke("room_export_revocations_into", map[string]any{
				"handle":      h,
				"revocations": rh,
			}, false)
		}
		r.lastRevGen, _ = opts.Revocations.Generation()
	}
	for _, rootHex := range opts.PinnedRoots {
		if _, err := invoke("room_pin_root", map[string]any{
			"handle":      h,
			"root_fp_hex": rootHex,
		}, false); err != nil {
			_ = r.Close()
			return nil, err
		}
	}

	type dialOutcome struct {
		idx int
		gen uint64
		ws  *wsClient
		err error
	}
	outcomes := make(chan dialOutcome, len(endpoints))
	joinBytes, _ := json.Marshal(map[string]any{"t": "join", "room": r.RoomID, "peer": r.PeerID})

	for idx, ep := range endpoints {
		r.mu.Lock()
		r.connectingEps[idx] = true
		gen := r.nextConnectGen
		r.nextConnectGen++
		r.connectGens[idx] = gen
		epCtx, epCancel := context.WithCancel(roomCtx)
		r.connectingCancels[idx] = epCancel
		r.mu.Unlock()
		go func(i int, g uint64, dctx context.Context, cancel context.CancelFunc, e RoomEndpoint) {
			defer cancel()
			ws, err := dialWS(dctx, e.WsURL, e.HostHeader, e.OriginHeader, e.Proxy)
			if err == nil {
				r.mu.Lock()
				skip := r.closed || r.fatalEps[i] || r.connectGens[i] != g || r.openSockets[i] != nil
				r.mu.Unlock()
				if skip {
					_ = ws.Close()
					outcomes <- dialOutcome{idx: i, gen: g, ws: nil, err: errors.New("endpoint superseded or closed")}
					return
				}
				if sendErr := ws.SendText(string(joinBytes)); sendErr != nil {
					_ = ws.Close()
					err = sendErr
				} else {
					_ = ws.EnqueuePing(false)
				}
			}
			outcomes <- dialOutcome{idx: i, gen: g, ws: ws, err: err}
		}(idx, gen, epCtx, epCancel, ep)
	}

	total := len(endpoints)
	settled := 0
	var lastErr error
	var settleTimer *time.Timer
	var settleCh <-chan time.Time

	for settled < total {
		select {
		case res := <-outcomes:
			settled++
			r.mu.Lock()
			if r.pendingInitial > 0 {
				r.pendingInitial--
			}
			if r.connectGens[res.idx] == res.gen {
				delete(r.connectingEps, res.idx)
				delete(r.connectingCancels, res.idx)
			}
			installed := false
			if res.err == nil {
				if r.closed || r.fatalEps[res.idx] || r.connectGens[res.idx] != res.gen || r.openSockets[res.idx] != nil {
					r.mu.Unlock()
					_ = res.ws.Close()
					continue
				}
				r.openSockets[res.idx] = res.ws
				r.socketOpenedAt[res.idx] = time.Now()
				installed = true
			} else {
				lastErr = res.err
			}
			openCount := len(r.openSockets)
			r.mu.Unlock()
			if installed {
				go r.readLoop(res.idx, res.ws)
				if total > 1 && openCount > 0 && settleTimer == nil && settled < total {
					settleTimer = time.NewTimer(multiConnectSettle)
					settleCh = settleTimer.C
				}
			}
		case <-settleCh:
			settled = total
		case <-ctx.Done():
			if settleTimer != nil {
				settleTimer.Stop()
			}
			_ = r.Close()
			return nil, ctx.Err()
		}
	}
	if settleTimer != nil {
		settleTimer.Stop()
	}

	r.mu.Lock()
	openCount := len(r.openSockets)
	var failedInitial []int
	if r.autoReconnect && openCount > 0 {
		for idx := 0; idx < total; idx++ {
			if r.openSockets[idx] == nil && !r.connectingEps[idx] && !r.fatalEps[idx] {
				failedInitial = append(failedInitial, idx)
			}
		}
	}
	r.mu.Unlock()
	if openCount == 0 {
		_ = r.Close()
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("all room endpoints failed")
	}
	for _, idx := range failedInitial {
		r.scheduleReconnect(idx)
	}

	// Drain any late initial dial outcomes in the background so they join smoothly.
	go func() {
		for {
			r.mu.Lock()
			rem := r.pendingInitial
			closed := r.closed
			r.mu.Unlock()
			if rem == 0 || closed {
				return
			}
			select {
			case <-r.done:
				return
			case res := <-outcomes:
				r.mu.Lock()
				if r.pendingInitial > 0 {
					r.pendingInitial--
				}
				if r.connectGens[res.idx] == res.gen {
					delete(r.connectingEps, res.idx)
					delete(r.connectingCancels, res.idx)
				}
				if r.closed || r.connectGens[res.idx] != res.gen {
					r.mu.Unlock()
					if res.ws != nil {
						_ = res.ws.Close()
					}
					continue
				}
				if res.err == nil {
					if r.fatalEps[res.idx] || r.openSockets[res.idx] != nil {
						r.mu.Unlock()
						_ = res.ws.Close()
						continue
					}
					r.openSockets[res.idx] = res.ws
					r.socketOpenedAt[res.idx] = time.Now()
					r.mu.Unlock()
					go r.readLoop(res.idx, res.ws)
				} else {
					sched := r.autoReconnect && !r.fatalEps[res.idx]
					shouldClose := !sched && len(r.openSockets) == 0 && r.pendingInitial == 0 && len(r.reconnectTimers) == 0 && len(r.connectingEps) == 0 && !r.wsClosedEmitted
					if shouldClose {
						r.wsClosedEmitted = true
					}
					r.mu.Unlock()
					if sched {
						r.scheduleReconnect(res.idx)
					} else if shouldClose {
						r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "closed", Reason: "ws_closed"}})
						r.emit(RoomEvent{Type: "ws_closed"})
					}
				}
			}
		}
	}()

	go func() {
		for {
			select {
			case <-r.done:
				return
			case m := <-r.rtcIn:
				r.feed(m)
			}
		}
	}()
	go r.eventLoop()
	r.emitJoinedStatus()
	r.feed(map[string]any{"type": "timer_tick"})
	go r.tickLoop()
	return r, nil
}

func (r *Room) Events() <-chan RoomEvent { return r.events }

func (r *Room) emit(ev RoomEvent) {
	r.eventMu.Lock()
	if r.eventClosed {
		r.eventMu.Unlock()
		return
	}
	if isRoomDataEvent(ev.Type) {
		if r.eventDataCnt >= maxRoomDataEvents {
			r.eventDropped++
			r.eventMu.Unlock()
			return
		}
		if r.eventDropped > 0 {
			c := r.eventDropped
			r.eventDropped = 0
			r.eventQueue = append(r.eventQueue, RoomEvent{Type: "events_dropped", Count: c})
		}
		r.eventQueue = append(r.eventQueue, ev)
		r.eventDataCnt++
	} else {
		if r.eventDropped > 0 {
			c := r.eventDropped
			r.eventDropped = 0
			r.eventQueue = append(r.eventQueue, RoomEvent{Type: "events_dropped", Count: c})
		}
		headEvicted := 0
		for (r.eventStateCnt >= maxRoomStateEvents || len(r.eventQueue) >= maxRoomDataEvents+maxRoomStateEvents) && len(r.eventQueue) > 0 {
			old := r.eventQueue[0]
			r.eventQueue = r.eventQueue[1:]
			if isRoomDataEvent(old.Type) {
				r.eventDataCnt--
				headEvicted++
			} else if old.Type == "events_dropped" {
				headEvicted += old.Count
			} else {
				r.eventStateCnt--
				headEvicted++
			}
		}
		if headEvicted > 0 {
			if len(r.eventQueue) > 0 && r.eventQueue[0].Type == "events_dropped" {
				r.eventQueue[0].Count += headEvicted
			} else {
				r.eventQueue = append([]RoomEvent{{Type: "events_dropped", Count: headEvicted}}, r.eventQueue...)
			}
		}
		r.eventQueue = append(r.eventQueue, ev)
		r.eventStateCnt++
	}
	r.eventCond.Signal()
	r.eventMu.Unlock()
}

const maxOutQueue = 4096

func (r *Room) enqueueOut(fns []func()) {
	if len(fns) == 0 {
		return
	}
	r.outMu.Lock()
	if r.outClosed {
		r.outMu.Unlock()
		return
	}
	avail := maxOutQueue - len(r.outQ)
	if avail <= 0 {
		r.outMu.Unlock()
		return
	}
	if len(fns) > avail {
		fns = fns[:avail]
	}
	r.outQ = append(r.outQ, fns...)
	r.outCond.Signal()
	r.outMu.Unlock()
}

func (r *Room) enqueuePriorityOut(fn func()) {
	r.outMu.Lock()
	if r.outClosed || len(r.prioQ) >= 64 {
		r.outMu.Unlock()
		return
	}
	r.prioQ = append(r.prioQ, fn)
	r.outCond.Signal()
	r.outMu.Unlock()
}

func (r *Room) outLoop() {
	defer close(r.outDone)
	for {
		r.outMu.Lock()
		for len(r.prioQ) == 0 && len(r.outQ) == 0 && !r.outClosed {
			r.outCond.Wait()
		}
		if len(r.prioQ) == 0 && len(r.outQ) == 0 && r.outClosed {
			r.outMu.Unlock()
			return
		}
		var fn func()
		if len(r.prioQ) > 0 {
			fn = r.prioQ[0]
			r.prioQ[0] = nil
			r.prioQ = r.prioQ[1:]
		} else {
			fn = r.outQ[0]
			r.outQ[0] = nil
			r.outQ = r.outQ[1:]
		}
		r.outMu.Unlock()
		fn()
	}
}

func (r *Room) eventLoop() {
	for {
		r.eventMu.Lock()
		for len(r.eventQueue) == 0 && r.eventDropped == 0 && !r.eventClosed {
			r.eventCond.Wait()
		}
		if len(r.eventQueue) == 0 && r.eventDropped == 0 && r.eventClosed {
			r.eventMu.Unlock()
			return
		}
		var ev RoomEvent
		if len(r.eventQueue) > 0 {
			ev = r.eventQueue[0]
			r.eventQueue = r.eventQueue[1:]
			if isRoomDataEvent(ev.Type) {
				r.eventDataCnt--
			} else if ev.Type != "events_dropped" {
				r.eventStateCnt--
			}
		} else {
			ev = RoomEvent{Type: "events_dropped", Count: r.eventDropped}
			r.eventDropped = 0
		}
		r.eventMu.Unlock()
		select {
		case r.events <- ev:
		case <-r.done:
			return
		}
	}
}

func (r *Room) unionRosterLocked() []string {
	keys := make([]int, 0, len(r.endpointRosters))
	maxLen := 0
	for k, list := range r.endpointRosters {
		keys = append(keys, k)
		if len(list) > maxLen {
			maxLen = len(list)
		}
	}
	sort.Ints(keys)
	seen := map[string]struct{}{r.PeerID: {}}
	out := make([]string, 0)
	for pos := 0; pos < maxLen; pos++ {
		for _, k := range keys {
			list := r.endpointRosters[k]
			if pos >= len(list) {
				continue
			}
			p := list[pos]
			if !isValidPeerID(p) {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
			if len(out) >= maxRosterPeers {
				return out
			}
		}
	}
	return out
}

func (r *Room) emitJoinedStatus() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.wsClosedEmitted = false
	active := len(r.openSockets)
	total := len(r.resolvedEndpoints)
	r.mu.Unlock()
	r.emit(RoomEvent{
		Type: "connection_status",
		Status: &RoomConnectionStatus{
			State:           "joined",
			ActiveEndpoints: active,
			TotalEndpoints:  total,
		},
	})
}

func (r *Room) refreshPeerTransport(remote string, events *[]RoomEvent) {
	r.mu.Lock()
	h := r.handle
	closed := r.closed
	r.mu.Unlock()
	if closed || h == 0 {
		return
	}
	raw, err := invoke("room_peer_transport", map[string]any{"handle": h, "peer_id": remote}, false)
	if err != nil {
		return
	}
	if string(raw) == "null" {
		r.mu.Lock()
		delete(r.peerTransports, remote)
		r.mu.Unlock()
		return
	}
	var ts string
	if json.Unmarshal(raw, &ts) != nil || ts == "" {
		return
	}
	t := PeerTransport(ts)
	r.mu.Lock()
	changed := r.peerTransports[remote] != t
	if changed {
		r.peerTransports[remote] = t
	}
	r.mu.Unlock()
	if changed {
		ev := RoomEvent{Type: "peer_transport_changed", PeerID: remote, Transport: t}
		if events != nil {
			*events = append(*events, ev)
		} else {
			r.emit(ev)
		}
	}
}

func reconnectBackoffBase(attempt int, maxDelay time.Duration) time.Duration {
	shift := attempt - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 20 {
		shift = 20
	}
	base := (500 * time.Millisecond) << shift
	if base > maxDelay {
		base = maxDelay
	}
	return base
}

func (r *Room) scheduleReconnect(idx int) {
	r.mu.Lock()
	if r.closed || !r.autoReconnect || r.fatalEps[idx] || r.openSockets[idx] != nil || r.connectingEps[idx] || r.reconnectTimers[idx] != nil || idx < 0 || idx >= len(r.resolvedEndpoints) {
		r.mu.Unlock()
		return
	}
	attempt := r.reconnectAttempts[idx] + 1
	r.reconnectAttempts[idx] = attempt
	emitReconn := len(r.openSockets) == 0
	maxDelay := r.maxReconnectDelay
	total := len(r.resolvedEndpoints)
	base := reconnectBackoffBase(attempt, maxDelay)
	delay := time.Duration(float64(base) * (0.75 + 0.5*rand.Float64()))
	if delay < 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	r.reconnectTimers[idx] = time.AfterFunc(delay, func() {
		r.mu.Lock()
		delete(r.reconnectTimers, idx)
		r.mu.Unlock()
		r.attemptReconnect(idx)
	})
	r.mu.Unlock()
	if emitReconn {
		r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "reconnecting", Attempt: attempt, TotalEndpoints: total}})
	}
}

func (r *Room) attemptReconnect(idx int) {
	r.mu.Lock()
	if r.closed || r.fatalEps[idx] || r.openSockets[idx] != nil || r.connectingEps[idx] || idx < 0 || idx >= len(r.resolvedEndpoints) {
		r.mu.Unlock()
		return
	}
	r.connectingEps[idx] = true
	gen := r.nextConnectGen
	r.nextConnectGen++
	r.connectGens[idx] = gen
	epCtx, epCancel := context.WithCancel(r.dialCtx)
	r.connectingCancels[idx] = epCancel
	ep := r.resolvedEndpoints[idx]
	rid := r.RoomID
	pid := r.PeerID
	r.mu.Unlock()
	defer epCancel()

	ws, err := dialWS(epCtx, ep.WsURL, ep.HostHeader, ep.OriginHeader, ep.Proxy)
	if err != nil {
		r.mu.Lock()
		if r.connectGens[idx] != gen {
			r.mu.Unlock()
			return
		}
		delete(r.connectingEps, idx)
		delete(r.connectingCancels, idx)
		retry := !r.closed && r.autoReconnect && !r.fatalEps[idx] && r.openSockets[idx] == nil
		allDown := !retry && !r.closed && len(r.openSockets) == 0 && r.pendingInitial == 0 && len(r.reconnectTimers) == 0 && len(r.connectingEps) == 0 && !r.wsClosedEmitted
		if allDown {
			r.wsClosedEmitted = true
		}
		hadFatal := len(r.fatalEps) > 0
		r.mu.Unlock()
		if retry {
			r.scheduleReconnect(idx)
		} else if allDown {
			reason := "ws_closed"
			if hadFatal {
				reason = "relay_rejected"
			}
			r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "closed", Reason: reason}})
			r.emit(RoomEvent{Type: "ws_closed"})
		}
		return
	}
	r.mu.Lock()
	if r.closed || r.fatalEps[idx] || r.connectGens[idx] != gen || r.openSockets[idx] != nil {
		if r.connectGens[idx] == gen {
			delete(r.connectingEps, idx)
			delete(r.connectingCancels, idx)
		}
		r.mu.Unlock()
		_ = ws.Close()
		return
	}
	r.openSockets[idx] = ws
	r.socketOpenedAt[idx] = time.Now()
	r.mu.Unlock()

	joinBytes, _ := json.Marshal(map[string]any{"t": "join", "room": rid, "peer": pid})
	if sendErr := ws.SendText(string(joinBytes)); sendErr != nil {
		r.mu.Lock()
		if r.openSockets[idx] == ws {
			delete(r.openSockets, idx)
			delete(r.socketOpenedAt, idx)
		}
		if r.connectGens[idx] != gen {
			r.mu.Unlock()
			_ = ws.Close()
			return
		}
		delete(r.connectingEps, idx)
		delete(r.connectingCancels, idx)
		retry := !r.closed && r.autoReconnect && !r.fatalEps[idx] && r.openSockets[idx] == nil
		allDown := !retry && !r.closed && len(r.openSockets) == 0 && r.pendingInitial == 0 && len(r.reconnectTimers) == 0 && len(r.connectingEps) == 0 && !r.wsClosedEmitted
		if allDown {
			r.wsClosedEmitted = true
		}
		hadFatal := len(r.fatalEps) > 0
		r.mu.Unlock()
		_ = ws.Close()
		if retry {
			r.scheduleReconnect(idx)
		} else if allDown {
			reason := "ws_closed"
			if hadFatal {
				reason = "relay_rejected"
			}
			r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "closed", Reason: reason}})
			r.emit(RoomEvent{Type: "ws_closed"})
		}
		return
	}
	r.mu.Lock()
	stale := r.closed || r.fatalEps[idx] || r.connectGens[idx] != gen || r.openSockets[idx] != ws
	if r.connectGens[idx] == gen {
		delete(r.connectingEps, idx)
		delete(r.connectingCancels, idx)
	}
	r.mu.Unlock()
	if stale {
		_ = ws.Close()
		return
	}
	_ = ws.EnqueuePing(false)
	r.emitJoinedStatus()
	go r.readLoop(idx, ws)
}

func (r *Room) clearPingStateLocked(idx int) {
	delete(r.pingDeadlines, idx)
	delete(r.pingArmedAt, idx)
	delete(r.pingBaseline, idx)
	delete(r.wakeProbeActive, idx)
	if tm := r.probeTimers[idx]; tm != nil {
		tm.Stop()
		delete(r.probeTimers, idx)
	}
}

func (r *Room) armPingDeadline(idx int, ws *wsClient, isWakeProbe bool) {
	r.mu.Lock()
	if r.closed || r.openSockets[idx] != ws {
		r.mu.Unlock()
		return
	}
	now := time.Now()
	timeout := r.pingTimeout
	if isWakeProbe {
		timeout = r.wakeProbeTimeout
		r.wakeProbeActive[idx] = true
	}
	if _, ok := r.pingArmedAt[idx]; !ok {
		r.pingArmedAt[idx] = now
		pm, pv := ws.ProgressSnapshot()
		r.pingBaseline[idx] = pingProgress{pongMode: pm, val: pv}
	}
	newDeadline := now.Add(timeout)
	if existing, ok := r.pingDeadlines[idx]; ok && !newDeadline.Before(existing) {
		r.mu.Unlock()
		return
	}
	r.pingDeadlines[idx] = newDeadline
	if old := r.probeTimers[idx]; old != nil {
		old.Stop()
	}
	var schedule func(wait time.Duration)
	schedule = func(wait time.Duration) {
		var tm *time.Timer
		tm = time.AfterFunc(wait, func() {
			r.mu.Lock()
			if r.probeTimers[idx] != tm {
				r.mu.Unlock()
				return
			}
			delete(r.probeTimers, idx)
			if r.closed || r.openSockets[idx] != ws {
				r.mu.Unlock()
				return
			}
			if _, ok := r.pingDeadlines[idx]; !ok {
				r.mu.Unlock()
				return
			}
			wasWake := r.wakeProbeActive[idx]
			now2 := time.Now()
			armedAt, hasArmed := r.pingArmedAt[idx]
			if !hasArmed {
				armedAt = now2
			}
			const maxExt = 30 * time.Second
			elapsed := now2.Sub(armedAt)
			pm, pv := ws.ProgressSnapshot()
			base := r.pingBaseline[idx]
			progressed := (pm != base.pongMode && elapsed < maxExt) || (pm == base.pongMode && pv > base.val)
			if progressed && elapsed < maxExt {
				r.pingBaseline[idx] = pingProgress{pongMode: pm, val: pv}
				win := r.pingTimeout
				if wasWake {
					win = r.wakeProbeTimeout
				}
				rem := maxExt - elapsed
				if win > rem {
					win = rem
				}
				r.pingDeadlines[idx] = now2.Add(win)
				schedule(win)
				r.mu.Unlock()
				return
			}
			r.clearPingStateLocked(idx)
			r.mu.Unlock()
			r.handleEndpointClosedMode(idx, ws, wasWake)
		})
		r.probeTimers[idx] = tm
	}
	schedule(timeout)
	r.mu.Unlock()
}

// Wake clears paused fatal endpoint flags, forces immediate reconnects for endpoints
// that were rejected (even if the relay kept the socket open), cancels stalled in-flight
// connect attempts, pings live sockets with a short probe deadline, and reconnects any
// closed endpoints without waiting for backoff timers.
func (r *Room) Wake() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	var fatalSocks []*wsClient
	var cancels []context.CancelFunc
	hadFatalRoster := false
	for idx := range r.fatalEps {
		r.clearPingStateLocked(idx)
		if ws := r.openSockets[idx]; ws != nil {
			fatalSocks = append(fatalSocks, ws)
			delete(r.openSockets, idx)
			delete(r.socketOpenedAt, idx)
		}
		if _, ok := r.endpointRosters[idx]; ok {
			delete(r.endpointRosters, idx)
			hadFatalRoster = true
		}
	}
	clear(r.fatalEps)
	now := time.Now()
	type sockEntry struct {
		idx int
		ws  *wsClient
	}
	live := make([]sockEntry, 0, len(r.openSockets))
	for idx, ws := range r.openSockets {
		if opened, ok := r.socketOpenedAt[idx]; ok && now.Sub(opened) >= 10*time.Second {
			r.reconnectAttempts[idx] = 0
		}
		live = append(live, sockEntry{idx: idx, ws: ws})
	}
	total := len(r.resolvedEndpoints)
	var reconnectIdxs []int
	for idx := 0; idx < total; idx++ {
		if r.openSockets[idx] == nil {
			if tm := r.reconnectTimers[idx]; tm != nil {
				tm.Stop()
				delete(r.reconnectTimers, idx)
			}
			if c := r.connectingCancels[idx]; c != nil {
				cancels = append(cancels, c)
				delete(r.connectingCancels, idx)
			}
			r.connectGens[idx] = r.nextConnectGen
			r.nextConnectGen++
			delete(r.connectingEps, idx)
			r.reconnectAttempts[idx] = 0
			reconnectIdxs = append(reconnectIdxs, idx)
		}
	}
	r.mu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, ws := range fatalSocks {
		_ = ws.Close()
	}
	if hadFatalRoster {
		r.syncRoster()
	}
	for _, se := range live {
		idx, ws := se.idx, se.ws
		r.armPingDeadline(idx, ws, true)
		if err := ws.EnqueuePing(true); err != nil {
			r.handleEndpointClosedMode(idx, ws, true)
		}
	}
	for _, idx := range reconnectIdxs {
		go r.attemptReconnect(idx)
	}
}

func (r *Room) handleEndpointClosed(idx int, wsRef *wsClient) {
	r.handleEndpointClosedMode(idx, wsRef, false)
}

func (r *Room) handleEndpointClosedMode(idx int, wsRef *wsClient, immediateReconnect bool) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if wsRef != nil && r.openSockets[idx] != wsRef {
		r.mu.Unlock()
		return
	}
	r.clearPingStateLocked(idx)
	ws := r.openSockets[idx]
	delete(r.openSockets, idx)
	delete(r.socketOpenedAt, idx)
	_, hadRoster := r.endpointRosters[idx]
	if hadRoster {
		delete(r.endpointRosters, idx)
	}
	imm := immediateReconnect && !r.fatalEps[idx] && idx >= 0 && idx < len(r.resolvedEndpoints)
	var cancel context.CancelFunc
	emitReconn := false
	total := len(r.resolvedEndpoints)
	if imm {
		if tm := r.reconnectTimers[idx]; tm != nil {
			tm.Stop()
			delete(r.reconnectTimers, idx)
		}
		cancel = r.connectingCancels[idx]
		delete(r.connectingCancels, idx)
		r.connectGens[idx] = r.nextConnectGen
		r.nextConnectGen++
		delete(r.connectingEps, idx)
		r.reconnectAttempts[idx] = 0
		emitReconn = len(r.openSockets) == 0
	}
	sched := !imm && r.autoReconnect && !r.fatalEps[idx]
	allDown := !imm && !sched && len(r.openSockets) == 0 && r.pendingInitial == 0 && len(r.reconnectTimers) == 0 && len(r.connectingEps) == 0 && !r.wsClosedEmitted
	if allDown {
		r.wsClosedEmitted = true
	}
	hadFatal := len(r.fatalEps) > 0
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if ws != nil {
		_ = ws.Close()
	}
	if hadRoster {
		r.syncRoster()
	}
	if imm {
		if emitReconn {
			r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "reconnecting", Attempt: 1, TotalEndpoints: total}})
		}
		go r.attemptReconnect(idx)
	} else if sched {
		r.scheduleReconnect(idx)
	} else if allDown {
		reason := "ws_closed"
		if hadFatal {
			reason = "relay_rejected"
		}
		r.emit(RoomEvent{Type: "connection_status", Status: &RoomConnectionStatus{State: "closed", Reason: reason}})
		r.emit(RoomEvent{Type: "ws_closed"})
	}
}

func (r *Room) readLoop(idx int, ws *wsClient) {
	for {
		text, err := ws.ReadText()
		if err != nil {
			r.handleEndpointClosed(idx, ws)
			return
		}
		r.handleWsText(idx, text, ws)
	}
}

func (r *Room) tickLoop() {
	interval := r.tickInterval
	if interval < 50*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	lastPing := time.Now()
	pingInterval := min(20*time.Second, r.pingTimeout*2)
	for {
		select {
		case <-r.done:
			return
		case <-t.C:
			if r.revocations != nil {
				if gen, err := r.revocations.Generation(); err == nil {
					r.mu.Lock()
					changed := gen != r.lastRevGen
					h := r.handle
					r.mu.Unlock()
					if changed && h != 0 {
						if rh, err := r.revocations.getHandle(); err == nil {
							var deferred []func()
							var events []RoomEvent
							var checks []verifiedCheck
							r.feedMu.Lock()
							if raw, err := invoke("room_sync_from_revocations", map[string]any{
								"handle":      h,
								"now_ms":      uint64(max(0, time.Now().UnixMilli())),
								"revocations": rh,
							}, true); err == nil {
								r.mu.Lock()
								r.lastRevGen = gen
								r.mu.Unlock()
								r.dispatchCmdsLocked(raw, &deferred, &events, &checks)
							}
							for _, ev := range events {
								r.emit(ev)
							}
							r.enqueueOut(deferred)
							r.feedMu.Unlock()
							for _, vc := range checks {
								if r.allowsDirect(vc.peerID, vc.identity) {
									r.SetPeerDirectTrust(vc.peerID, true)
								}
							}
						}
					}
				}
			}
			r.feed(map[string]any{"type": "timer_tick"})
			if time.Since(lastPing) >= pingInterval {
				lastPing = time.Now()
				r.mu.Lock()
				now := time.Now()
				socks := make(map[int]*wsClient, len(r.openSockets))
				for k, v := range r.openSockets {
					if opened, ok := r.socketOpenedAt[k]; ok && now.Sub(opened) >= 10*time.Second {
						r.reconnectAttempts[k] = 0
					}
					socks[k] = v
				}
				r.mu.Unlock()
				for idx, ws := range socks {
					r.armPingDeadline(idx, ws, false)
					if err := ws.EnqueuePing(false); err != nil {
						r.handleEndpointClosed(idx, ws)
					}
				}
			}
		}
	}
}

func (r *Room) handleWsText(idx int, raw string, wsRef *wsClient) {
	r.mu.Lock()
	if r.closed || (wsRef != nil && r.openSockets[idx] != wsRef) {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	var msg map[string]any
	if json.Unmarshal([]byte(raw), &msg) != nil {
		return
	}
	t, _ := msg["t"].(string)
	if t == "" {
		t, _ = msg["type"].(string)
	}
	code, _ := msg["code"].(string)
	isRateLimitedErr := t == "error" && (code == "rate-limited" || code == "app-rate-limited")
	if t == "pong" {
		targetWs := wsRef
		r.mu.Lock()
		if r.closed || (wsRef != nil && r.openSockets[idx] != wsRef) {
			r.mu.Unlock()
			return
		}
		if targetWs == nil {
			targetWs = r.openSockets[idx]
		}
		r.mu.Unlock()
		satisfiedWake := true
		if targetWs != nil {
			satisfiedWake = targetWs.OnPong()
		}
		r.mu.Lock()
		if !r.closed && (wsRef == nil || r.openSockets[idx] == wsRef) {
			if satisfiedWake || !r.wakeProbeActive[idx] {
				r.clearPingStateLocked(idx)
			}
			r.reconnectAttempts[idx] = 0
		}
		r.mu.Unlock()
		return
	}
	r.mu.Lock()
	if r.closed || (wsRef != nil && r.openSockets[idx] != wsRef) {
		r.mu.Unlock()
		return
	}
	if isRateLimitedErr {
		targetWs := r.openSockets[idx]
		r.clearPingStateLocked(idx)
		r.mu.Unlock()
		if targetWs != nil {
			targetWs.OnRateLimited()
		}
	} else {
		if !r.wakeProbeActive[idx] {
			r.clearPingStateLocked(idx)
		}
		r.mu.Unlock()
	}
	switch t {
	case "error":
		code, _ := msg["code"].(string)
		if code == "" {
			code = "unknown"
		}
		emsg, _ := msg["message"].(string)
		r.mu.Lock()
		if fatalRelayErrorCodes[code] {
			r.fatalEps[idx] = true
			if tm := r.reconnectTimers[idx]; tm != nil {
				tm.Stop()
				delete(r.reconnectTimers, idx)
			}
		} else {
			if r.reconnectAttempts[idx] < 1 {
				r.reconnectAttempts[idx] = 1
			} else {
				r.reconnectAttempts[idx]++
			}
		}
		r.mu.Unlock()
		r.emit(RoomEvent{Type: "relay_error", Code: code, Message: emsg, EndpointIndex: idx})
	case "peers":
		arr, _ := msg["peers"].([]any)
		peers := make([]string, 0, len(arr))
		for _, v := range arr {
			if len(peers) >= maxRosterPeers {
				break
			}
			if s, ok := v.(string); ok && s != r.PeerID && isValidPeerID(s) {
				peers = append(peers, s)
			}
		}
		r.mu.Lock()
		if r.closed || r.endpointRosters == nil {
			r.mu.Unlock()
			return
		}
		r.reconnectAttempts[idx] = 0
		r.endpointRosters[idx] = peers
		r.mu.Unlock()
		r.syncRoster()
	case "peer-joined":
		p, _ := msg["peer"].(string)
		if p == "" || p == r.PeerID || !isValidPeerID(p) {
			return
		}
		r.mu.Lock()
		if r.closed || r.endpointRosters == nil {
			r.mu.Unlock()
			return
		}
		list := r.endpointRosters[idx]
		found := false
		for _, x := range list {
			if x == p {
				found = true
				break
			}
		}
		if !found && len(list) < maxRosterPeers {
			r.endpointRosters[idx] = append(list, p)
		}
		r.mu.Unlock()
		r.syncRoster()
	case "peer-left":
		p, _ := msg["peer"].(string)
		r.mu.Lock()
		if r.closed || r.endpointRosters == nil {
			r.mu.Unlock()
			return
		}
		list := r.endpointRosters[idx]
		next := make([]string, 0, len(list))
		for _, x := range list {
			if x != p {
				next = append(next, x)
			}
		}
		r.endpointRosters[idx] = next
		r.mu.Unlock()
		r.syncRoster()
	case "signal":
		from, _ := msg["from"].(string)
		if from == "" {
			return
		}
		plStr, ok := msg["payload"].(string)
		if !ok {
			b, _ := json.Marshal(msg["payload"])
			plStr = string(b)
		}
		r.feed(map[string]any{"type": "ws_signal", "from": from, "payload": plStr})
	}
}

type verifiedCheck struct {
	peerID   string
	identity *Fingerprint
}

func (r *Room) syncRoster() {
	var deferred []func()
	var events []RoomEvent
	var checks []verifiedCheck
	r.feedMu.Lock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.feedMu.Unlock()
		return
	}
	cp := r.unionRosterLocked()
	r.mu.Unlock()
	r.feedLocked(map[string]any{"type": "roster_update", "peers": cp}, &deferred, &events, &checks)
	for _, ev := range events {
		r.emit(ev)
	}
	r.enqueueOut(deferred)
	r.feedMu.Unlock()
	for _, vc := range checks {
		r.SetPeerDirectTrust(vc.peerID, r.allowsDirect(vc.peerID, vc.identity))
	}
}

func (r *Room) feedChecked(input map[string]any) error {
	var deferred []func()
	var events []RoomEvent
	var checks []verifiedCheck
	r.feedMu.Lock()
	err := r.feedLocked(input, &deferred, &events, &checks)
	if err == nil {
		for _, ev := range events {
			r.emit(ev)
		}
		r.enqueueOut(deferred)
	}
	r.feedMu.Unlock()
	if err != nil {
		return err
	}
	for _, vc := range checks {
		r.SetPeerDirectTrust(vc.peerID, r.allowsDirect(vc.peerID, vc.identity))
	}
	return nil
}

func (r *Room) feed(input map[string]any) {
	_ = r.feedChecked(input)
}

func (r *Room) feedLocked(input map[string]any, deferred *[]func(), events *[]RoomEvent, checks *[]verifiedCheck) error {
	r.mu.Lock()
	if r.closed || r.handle == 0 {
		r.mu.Unlock()
		return errors.New("room closed")
	}
	if rawGen, ok := input["pc_gen"]; ok {
		gen, genOk := rawGen.(uint64)
		pid, _ := input["peer_id"].(string)
		if pid == "" {
			pid, _ = input["from"].(string)
		}
		delete(input, "pc_gen")
		if genOk && pid != "" && r.peerPcGens[pid] != gen {
			r.mu.Unlock()
			return nil
		}
	}
	h := r.handle
	r.mu.Unlock()

	inBytes, err := json.Marshal(input)
	if err != nil {
		return err
	}
	raw, err := invoke("room_handle_input", map[string]any{
		"handle":     h,
		"now_ms":     uint64(max(0, time.Now().UnixMilli())),
		"input_json": string(inBytes),
	}, true)
	if err != nil {
		return err
	}
	r.dispatchCmdsLocked(raw, deferred, events, checks)
	if it, _ := input["type"].(string); it == "dc_open" || it == "dc_closed" {
		if pid, _ := input["peer_id"].(string); pid != "" {
			r.refreshPeerTransport(pid, events)
		}
	}
	return nil
}

func (r *Room) dispatchCmdsLocked(raw json.RawMessage, deferred *[]func(), events *[]RoomEvent, checks *[]verifiedCheck) {
	var cmds []struct {
		Type          string          `json:"type"`
		To            string          `json:"to"`
		From          string          `json:"from"`
		PeerID        string          `json:"peer_id"`
		Payload       json.RawMessage `json:"payload"`
		Text          string          `json:"text"`
		DataB64       string          `json:"data_b64"`
		ChannelLabel  string          `json:"channel_label"`
		RelayOnly     bool            `json:"relay_only"`
		IceRestart    bool            `json:"ice_restart"`
		RemoteSdp     string          `json:"remote_sdp"`
		Candidate     *string         `json:"candidate"`
		SdpMid        *string             `json:"sdp_mid"`
		SdpMLineIndex *uint32             `json:"sdp_mline_index"`
		Identity      *Fingerprint        `json:"identity"`
		Delegation    *PeerDelegationInfo `json:"delegation"`
		Root          *Fingerprint        `json:"root"`
		Tombstone     json.RawMessage     `json:"tombstone"`
		ID            string              `json:"id"`
		Reason        string          `json:"reason"`
		AllowDirect   bool            `json:"allow_direct"`
		Epoch         string          `json:"epoch"`
		Gen           uint64          `json:"gen"`
		PurgePrior    bool            `json:"purge_prior"`
	}
	if json.Unmarshal(raw, &cmds) != nil {
		return
	}

	for _, cmd := range cmds {
		switch cmd.Type {
		case "send_ws_signal":
			var plStr string
			_ = json.Unmarshal(cmd.Payload, &plStr)
			var pv any = plStr
			var parsed any
			if json.Unmarshal([]byte(plStr), &parsed) == nil {
				pv = parsed
			}
			frame, _ := json.Marshal(map[string]any{"t": "signal", "to": cmd.To, "payload": pv})
			frameStr := string(frame)
			r.mu.Lock()
			socks := make(map[int]*wsClient, len(r.openSockets))
			for idx, ws := range r.openSockets {
				socks[idx] = ws
			}
			r.mu.Unlock()
			// Defer socket writes outside feedMu so a stalled operator cannot freeze the engine.
			*deferred = append(*deferred, func() {
				for idx, ws := range socks {
					if err := ws.EnqueueData(frameStr); err != nil {
						go r.handleEndpointClosed(idx, ws)
					}
				}
			})
		case "send_dc_text":
			r.mu.Lock()
			a := r.peers[cmd.To]
			r.mu.Unlock()
			if a != nil {
				txt := cmd.Text
				*deferred = append(*deferred, func() { a.SendText(txt) })
			}
		case "send_dc_binary":
			r.mu.Lock()
			a := r.peers[cmd.To]
			r.mu.Unlock()
			if a != nil {
				if data, err := unb64(cmd.DataB64); err == nil {
					*deferred = append(*deferred, func() { a.SendBinary(data) })
				}
			}
		case "create_peer_connection":
			if r.rtcFactory == nil {
				continue
			}
			remote := cmd.PeerID
			r.mu.Lock()
			old := r.peers[remote]
			delete(r.peers, remote)
			r.peerPcGens[remote]++
			pcGen := r.peerPcGens[remote]
			r.mu.Unlock()
			if old != nil {
				*deferred = append(*deferred, func() { old.Close() })
			}
			enqueue := func(m map[string]any) {
				r.mu.Lock()
				active := !r.closed && r.peerPcGens[remote] == pcGen
				r.mu.Unlock()
				if !active {
					return
				}
				m["pc_gen"] = pcGen
				select {
				case r.rtcIn <- m:
				case <-r.done:
				}
			}
			cbs := RtcCallbacks{
				OnLocalOffer: func(sdp string) {
					enqueue(map[string]any{"type": "local_offer", "peer_id": remote, "sdp": sdp})
				},
				OnLocalAnswer: func(sdp string) {
					enqueue(map[string]any{"type": "local_answer", "peer_id": remote, "sdp": sdp})
				},
				OnLocalIceCandidate: func(c *IceCandidatePayload) {
					m := map[string]any{"type": "local_ice_candidate", "peer_id": remote}
					if c != nil {
						m["candidate"] = c.Candidate
						if c.SdpMid != nil {
							m["sdp_mid"] = *c.SdpMid
						}
						if c.SdpMLineIndex != nil {
							m["sdp_mline_index"] = *c.SdpMLineIndex
						}
					} else {
						m["candidate"] = nil
					}
					enqueue(m)
				},
				OnDcOpen: func() {
					enqueue(map[string]any{"type": "dc_open", "peer_id": remote})
				},
				OnDcClosed: func() {
					enqueue(map[string]any{"type": "dc_closed", "peer_id": remote})
				},
				OnDcText: func(text string) {
					enqueue(map[string]any{"type": "dc_text", "from": remote, "text": text})
				},
				OnDcBinary: func(data []byte) {
					enqueue(map[string]any{"type": "dc_binary", "from": remote, "data_b64": b64(data)})
				},
			}
			adapter := r.rtcFactory(remote, cmd.ChannelLabel, cmd.RelayOnly, cmd.IceRestart, cbs)
			r.mu.Lock()
			if r.closed || r.peers == nil {
				r.mu.Unlock()
				if adapter != nil {
					*deferred = append(*deferred, func() { adapter.Close() })
				}
				continue
			}
			r.peers[remote] = adapter
			r.mu.Unlock()
		case "create_offer":
			r.mu.Lock()
			a := r.peers[cmd.PeerID]
			r.mu.Unlock()
			if a != nil {
				*deferred = append(*deferred, func() { a.CreateOffer() })
			}
		case "create_answer":
			r.mu.Lock()
			a := r.peers[cmd.PeerID]
			r.mu.Unlock()
			if a != nil {
				sdp := cmd.RemoteSdp
				*deferred = append(*deferred, func() { a.CreateAnswer(sdp) })
			}
		case "set_remote_answer":
			r.mu.Lock()
			a := r.peers[cmd.PeerID]
			r.mu.Unlock()
			if a != nil {
				sdp := cmd.RemoteSdp
				*deferred = append(*deferred, func() { a.SetRemoteAnswer(sdp) })
			}
		case "add_ice_candidate":
			r.mu.Lock()
			a := r.peers[cmd.PeerID]
			r.mu.Unlock()
			if a != nil {
				var cand *IceCandidatePayload
				if cmd.Candidate != nil {
					cand = &IceCandidatePayload{
						Candidate:     *cmd.Candidate,
						SdpMid:        cmd.SdpMid,
						SdpMLineIndex: cmd.SdpMLineIndex,
					}
				}
				*deferred = append(*deferred, func() { a.AddIceCandidate(cand) })
			}
		case "close_peer_connection":
			r.mu.Lock()
			r.peerPcGens[cmd.PeerID]++
			a := r.peers[cmd.PeerID]
			delete(r.peers, cmd.PeerID)
			r.mu.Unlock()
			if a != nil {
				*deferred = append(*deferred, func() { a.Close() })
			}
			r.refreshPeerTransport(cmd.PeerID, events)
		case "emit_peer_verified":
			if r.revocations != nil && cmd.Identity != nil {
				r.exportRevocationsMirror()
			}
			pks := r.PeerPublicKeys(cmd.PeerID)
			r.mu.Lock()
			if cmd.Identity != nil {
				r.peerFps[cmd.PeerID] = *cmd.Identity
			}
			if pks != nil {
				r.peerKeys[cmd.PeerID] = pks
			}
			r.mu.Unlock()
			*events = append(*events, RoomEvent{Type: "peer_verified", PeerID: cmd.PeerID, Identity: cmd.Identity, PublicKeys: pks, Delegation: cmd.Delegation})
			*checks = append(*checks, verifiedCheck{peerID: cmd.PeerID, identity: cmd.Identity})
			r.refreshPeerTransport(cmd.PeerID, events)
		case "emit_identity_revoked":
			if r.revocations != nil {
				r.exportRevocationsMirror()
			}
			*events = append(*events, RoomEvent{Type: "identity_revoked", Root: cmd.Root, Tombstone: cmd.Tombstone})
		case "emit_self_delegation_invalid":
			*events = append(*events, RoomEvent{Type: "self_delegation_invalid", Reason: cmd.Reason})
		case "emit_peer_left":
			r.mu.Lock()
			r.peerPcGens[cmd.PeerID]++
			delete(r.peerTransports, cmd.PeerID)
			delete(r.peerFps, cmd.PeerID)
			delete(r.peerKeys, cmd.PeerID)
			r.mu.Unlock()
			*events = append(*events, RoomEvent{Type: "peer_left", PeerID: cmd.PeerID})
		case "emit_message":
			*events = append(*events, RoomEvent{Type: "message", PeerID: cmd.From, Payload: cmd.Payload})
		case "emit_binary":
			if data, err := unb64(cmd.DataB64); err == nil {
				*events = append(*events, RoomEvent{Type: "binary", PeerID: cmd.From, Data: data})
			}
		case "emit_assembly_dropped":
			*events = append(*events, RoomEvent{Type: "assembly_dropped", PeerID: cmd.From, ID: cmd.ID, Reason: cmd.Reason})
		case "emit_direct_policy_changed":
			*events = append(*events, RoomEvent{Type: "direct_policy_changed", PeerID: cmd.PeerID, AllowDirect: cmd.AllowDirect})
			r.refreshPeerTransport(cmd.PeerID, events)
		case "emit_media_epoch_changed":
			*events = append(*events, RoomEvent{Type: "media_epoch_changed", PeerID: cmd.PeerID, Epoch: cmd.Epoch, Gen: cmd.Gen, PurgePrior: cmd.PurgePrior})
		case "emit_media_signal":
			*events = append(*events, RoomEvent{Type: "media_signal", PeerID: cmd.From, Payload: cmd.Payload})
		}
	}
}

func (r *Room) SelfDelegationUsable() bool {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return false
	}
	raw, err := invoke("room_self_delegation_usable", map[string]any{
		"handle": h,
		"now_ms": uint64(time.Now().UnixMilli()),
	}, false)
	if err != nil {
		return false
	}
	var out bool
	return json.Unmarshal(raw, &out) == nil && out
}

func (r *Room) SendJSON(payload any) error {
	if !r.SelfDelegationUsable() {
		r.feed(map[string]any{"type": "send_json", "payload": payload})
		return errors.New("local delegated identity expired or revoked")
	}
	r.feed(map[string]any{"type": "send_json", "payload": payload})
	return nil
}

func (r *Room) SendBinary(data []byte) error {
	if !r.SelfDelegationUsable() {
		r.feed(map[string]any{"type": "send_binary", "data_b64": b64(data)})
		return errors.New("local delegated identity expired or revoked")
	}
	r.feed(map[string]any{"type": "send_binary", "data_b64": b64(data)})
	return nil
}

func (r *Room) flushPendingCommandsLocked(deferred *[]func(), events *[]RoomEvent, checks *[]verifiedCheck) {
	r.mu.Lock()
	h := r.handle
	closed := r.closed
	r.mu.Unlock()
	if closed || h == 0 {
		return
	}
	if raw, err := invoke("room_drain_pending_commands", map[string]any{"handle": h}, false); err == nil && len(raw) > 2 {
		r.dispatchCmdsLocked(raw, deferred, events, checks)
	}
}

func (r *Room) sendTo(op string, extra map[string]any) error {
	r.mu.Lock()
	h := r.handle
	closed := r.closed
	r.mu.Unlock()
	if closed || h == 0 {
		return errors.New("room closed")
	}
	extra["handle"] = h
	extra["now_ms"] = uint64(max(0, time.Now().UnixMilli()))
	var deferred []func()
	var events []RoomEvent
	var checks []verifiedCheck
	r.feedMu.Lock()
	raw, err := invoke(op, extra, true)
	if err != nil {
		r.flushPendingCommandsLocked(&deferred, &events, &checks)
	} else {
		r.dispatchCmdsLocked(raw, &deferred, &events, &checks)
	}
	for _, ev := range events {
		r.emit(ev)
	}
	r.enqueueOut(deferred)
	r.feedMu.Unlock()
	for _, vc := range checks {
		if r.allowsDirect(vc.peerID, vc.identity) {
			r.SetPeerDirectTrust(vc.peerID, true)
		}
	}
	return parsePeerError(err)
}

func (r *Room) SendJSONTo(to string, payload any) error {
	pl, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return r.sendTo("room_send_json_to", map[string]any{"to": to, "payload_json": string(pl)})
}

func (r *Room) SendBinaryTo(to string, data []byte) error {
	return r.sendTo("room_send_binary_to", map[string]any{"to": to, "data": b64(data)})
}

func (r *Room) SendBlob(to string, plaintext []byte, chunkSize uint32) (*BlobSender, error) {
	if chunkSize == 0 {
		chunkSize = DefaultBlobChunkSize
	}
	sender, err := NewBlobSender(to, plaintext, chunkSize, DefaultStreamWindowChunks)
	if err != nil {
		return nil, err
	}
	offer, err := sender.OfferFrame()
	if err != nil {
		return nil, err
	}
	if err := r.SendBinaryTo(to, offer); err != nil {
		return nil, err
	}
	return sender, nil
}

func (r *Room) PeerPublicKeys(peerID string) *PeerPublicKeys {
	r.mu.Lock()
	if cached, ok := r.peerKeys[peerID]; ok && cached != nil {
		r.mu.Unlock()
		return cached
	}
	h := r.handle
	closed := r.closed
	r.mu.Unlock()
	if closed || h == 0 {
		return nil
	}
	raw, err := invoke("room_peer_public_keys", map[string]any{"handle": h, "peer_id": peerID}, false)
	if err != nil {
		return nil
	}
	pks, err := parsePeerPublicKeysJSON(raw)
	if err != nil || pks == nil {
		return nil
	}
	return pks
}

func (r *Room) PeerIdentity(peerID string) *PeerIdentityInfo {
	r.mu.Lock()
	fp, ok := r.peerFps[peerID]
	r.mu.Unlock()
	if !ok {
		return nil
	}
	pks := r.PeerPublicKeys(peerID)
	if pks == nil {
		return nil
	}
	return &PeerIdentityInfo{
		Fingerprint: fp,
		PublicKeys:  *pks,
		Delegation:  r.PeerDelegation(peerID),
	}
}

func (r *Room) PeerTransport(peerID string) (PeerTransport, bool) {
	r.mu.Lock()
	h := r.handle
	closed := r.closed
	r.mu.Unlock()
	if closed || h == 0 {
		return "", false
	}
	raw, err := invoke("room_peer_transport", map[string]any{"handle": h, "peer_id": peerID}, false)
	if err != nil || string(raw) == "null" {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil || s == "" {
		return "", false
	}
	return PeerTransport(s), true
}

func (r *Room) SetPeerDirectTrust(peerID string, trusted bool) {
	r.feed(map[string]any{"type": "set_peer_direct_trust", "peer_id": peerID, "trusted": trusted})
}

func (r *Room) exportRevocationsMirror() {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 || r.revocations == nil {
		return
	}
	rh, err := r.revocations.getHandle()
	if err != nil {
		return
	}
	_, _ = invoke("room_export_revocations_into", map[string]any{
		"handle":      h,
		"revocations": rh,
	}, false)
}

func (r *Room) SendRevocationJSON(tombstoneJSON string) error {
	return r.feedChecked(map[string]any{"type": "send_revocation", "tombstone": json.RawMessage(tombstoneJSON)})
}

func (r *Room) IngestRevocationJSON(tombstoneJSON string) error {
	return r.feedChecked(map[string]any{"type": "ingest_revocation", "tombstone": json.RawMessage(tombstoneJSON)})
}

func (r *Room) PinRoot(rootFpHex string) error {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return errors.New("room closed")
	}
	if _, err := invoke("room_pin_root", map[string]any{
		"handle":      h,
		"root_fp_hex": rootFpHex,
	}, false); err != nil {
		return err
	}
	if r.revocations != nil {
		_ = r.revocations.PinRoot(rootFpHex)
	}
	return nil
}

func (r *Room) RevocationsJSON() (string, error) {
	r.mu.Lock()
	h := r.handle
	closed := r.closed
	cached := r.cachedRevocationsJSON
	hasCached := r.hasCachedRevocations
	r.mu.Unlock()
	if closed || h == 0 {
		if hasCached {
			return cached, nil
		}
		return "", errors.New("room closed")
	}
	raw, err := invoke("room_revocations_json", map[string]any{"handle": h}, false)
	if err != nil {
		return "", err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	return out, nil
}

func (r *Room) PeerDelegation(peerID string) *PeerDelegationInfo {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return nil
	}
	raw, err := invoke("room_peer_delegation", map[string]any{"handle": h, "peer_id": peerID}, false)
	if err != nil || string(raw) == "null" {
		return nil
	}
	var info PeerDelegationInfo
	if json.Unmarshal(raw, &info) != nil {
		return nil
	}
	return &info
}

func (r *Room) VerifiedPeers() []string {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return nil
	}
	raw, err := invoke("room_verified_peers", map[string]any{"handle": h}, false)
	if err != nil {
		return nil
	}
	var out []string
	_ = json.Unmarshal(raw, &out)
	return out
}

func (r *Room) PeerAllowDirect(peerID string) bool {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return false
	}
	raw, err := invoke("room_peer_allow_direct", map[string]any{"handle": h, "peer_id": peerID}, false)
	if err != nil {
		return false
	}
	var out bool
	_ = json.Unmarshal(raw, &out)
	return out
}

func (r *Room) runMediaCmdLocked(op string, args map[string]any, needEntropy bool) error {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return errors.New("room closed")
	}
	args["handle"] = h
	args["now_ms"] = uint64(time.Now().UnixMilli())
	var deferred []func()
	var events []RoomEvent
	var checks []verifiedCheck
	r.feedMu.Lock()
	raw, err := invoke(op, args, needEntropy)
	if err == nil {
		r.dispatchCmdsLocked(raw, &deferred, &events, &checks)
		for _, ev := range events {
			r.emit(ev)
		}
		r.enqueueOut(deferred)
	}
	r.feedMu.Unlock()
	if err != nil {
		return err
	}
	for _, vc := range checks {
		if r.allowsDirect(vc.peerID, vc.identity) {
			r.SetPeerDirectTrust(vc.peerID, true)
		}
	}
	return nil
}

func (r *Room) EnableMedia(enabled bool) error {
	return r.runMediaCmdLocked("room_enable_media", map[string]any{
		"enabled": enabled,
	}, true)
}

func (r *Room) MediaEnabled() bool {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return false
	}
	raw, err := invoke("room_media_enabled", map[string]any{"handle": h}, false)
	if err != nil {
		return false
	}
	var out bool
	return json.Unmarshal(raw, &out) == nil && out
}

func (r *Room) RotateMediaEpoch() error {
	return r.runMediaCmdLocked("room_rotate_media_epoch", map[string]any{}, true)
}

func (r *Room) SendMediaSignal(to string, payload any) error {
	return r.runMediaCmdLocked("room_send_media_signal", map[string]any{
		"to":      to,
		"payload": payload,
	}, false)
}

func (r *Room) OutboundMediaKey() (*MediaEpochKey, error) {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return nil, errors.New("room closed")
	}
	kh, err := invokeHandle("room_outbound_media_key", map[string]any{
		"handle": h,
		"now_ms": uint64(time.Now().UnixMilli()),
	}, false)
	if err != nil {
		return nil, err
	}
	return newMediaEpochKey(kh), nil
}

func (r *Room) InboundMediaKey(peerID string) *MediaEpochKey {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return nil
	}
	raw, err := invoke("room_inbound_media_key", map[string]any{
		"handle":  h,
		"peer_id": peerID,
		"now_ms":  uint64(time.Now().UnixMilli()),
	}, false)
	if err != nil || string(raw) == "null" {
		return nil
	}
	var res struct {
		Handle uint32 `json:"handle"`
	}
	if json.Unmarshal(raw, &res) != nil || res.Handle == 0 {
		return nil
	}
	return newMediaEpochKey(res.Handle)
}

func (r *Room) PeerMediaRtcPolicy(peerID string) MediaRtcPolicy {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return MediaRtcPolicy{Allowed: false, RelayOnly: true}
	}
	raw, err := invoke("room_peer_media_rtc_policy", map[string]any{
		"handle":  h,
		"peer_id": peerID,
		"now_ms":  uint64(time.Now().UnixMilli()),
	}, false)
	if err != nil {
		return MediaRtcPolicy{Allowed: false, RelayOnly: true}
	}
	var out MediaRtcPolicy
	if json.Unmarshal(raw, &out) != nil {
		return MediaRtcPolicy{Allowed: false, RelayOnly: true}
	}
	return out
}

func (r *Room) PeerSafetyNumber(peerID string) []string {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return nil
	}
	raw, err := invoke("room_peer_safety_number", map[string]any{
		"handle":  h,
		"peer_id": peerID,
		"now_ms":  uint64(time.Now().UnixMilli()),
	}, false)
	if err != nil || string(raw) == "null" {
		return nil
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func (r *Room) MediaSafetyNumber() []string {
	r.mu.Lock()
	h := r.handle
	r.mu.Unlock()
	if h == 0 {
		return nil
	}
	raw, err := invoke("room_media_safety_number", map[string]any{
		"handle": h,
		"now_ms": uint64(time.Now().UnixMilli()),
	}, false)
	if err != nil || string(raw) == "null" {
		return nil
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func (r *Room) Close() error {
	r.feedMu.Lock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.feedMu.Unlock()
		return nil
	}
	r.closed = true
	h := r.handle
	r.handle = 0
	peers := r.peers
	r.peers = nil
	socks := r.openSockets
	r.openSockets = make(map[int]*wsClient)
	for idx, tm := range r.reconnectTimers {
		tm.Stop()
		delete(r.reconnectTimers, idx)
	}
	clear(r.socketOpenedAt)
	clear(r.fatalEps)
	clear(r.endpointRosters)
	cancel := r.cancelDial
	var cachedRev string
	var hasCachedRev bool
	if h != 0 {
		if raw, err := invoke("room_revocations_json", map[string]any{"handle": h}, false); err == nil {
			if json.Unmarshal(raw, &cachedRev) == nil {
				hasCachedRev = true
			}
		}
	}
	r.cachedRevocationsJSON = cachedRev
	r.hasCachedRevocations = hasCachedRev
	r.mu.Unlock()
	r.feedMu.Unlock()
	r.eventMu.Lock()
	r.eventClosed = true
	if r.eventCond != nil {
		r.eventCond.Broadcast()
	}
	r.eventMu.Unlock()
	r.outMu.Lock()
	r.outClosed = true
	outDone := r.outDone
	if r.outCond != nil {
		r.outCond.Broadcast()
	}
	r.outMu.Unlock()
	if outDone != nil {
		select {
		case <-outDone:
		case <-time.After(2 * time.Second):
		}
	}
	if cancel != nil {
		cancel()
	}
	close(r.done)
	for _, a := range peers {
		a.Close()
	}
	for _, ws := range socks {
		_ = ws.SendText(`{"t":"leave"}`)
		_ = ws.Close()
	}
	freeHandle(h)
	return nil
}

func (r *Room) String() string   { return "<redacted>" }
func (r *Room) GoString() string { return "<redacted>" }
