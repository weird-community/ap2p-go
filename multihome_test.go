package ap2p

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func wsWriteText(conn net.Conn, s string) error {
	b := []byte(s)
	hdr := []byte{0x81}
	n := len(b)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n < 65536:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, tmp[:]...)
	}
	_, err := conn.Write(append(hdr, b...))
	return err
}

func wsReadText(r *bufio.Reader) (string, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return "", err
	}
	op := hdr[0] & 0x0f
	if op == 0x8 {
		return "", io.EOF
	}
	masked := (hdr[1] & 0x80) != 0
	n := uint64(hdr[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return "", err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if n == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return "", err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return "", err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return string(payload), nil
}

type relayClient struct {
	conn net.Conn
	mu   sync.Mutex
}

func (rc *relayClient) writeText(s string) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return wsWriteText(rc.conn, s)
}

type mockRelay struct {
	url   string
	ln    net.Listener
	mu    sync.Mutex
	rooms map[string]map[string]*relayClient
	conns map[*relayClient]struct{}
}

func startMockRelay(t *testing.T) *mockRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mr := &mockRelay{
		url:   fmt.Sprintf("ws://%s/ws", ln.Addr().String()),
		ln:    ln,
		rooms: make(map[string]map[string]*relayClient),
		conns: make(map[*relayClient]struct{}),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rc := &relayClient{conn: c}
			mr.mu.Lock()
			mr.conns[rc] = struct{}{}
			mr.mu.Unlock()
			go mr.handle(rc)
		}
	}()
	return mr
}

func (mr *mockRelay) handle(rc *relayClient) {
	c := rc.conn
	defer func() {
		_ = c.Close()
		mr.mu.Lock()
		delete(mr.conns, rc)
		mr.mu.Unlock()
	}()
	r := bufio.NewReader(c)
	var key string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
			key = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	rc.mu.Lock()
	_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	rc.mu.Unlock()

	var joinedRoom, joinedPeer string
	for {
		txt, err := wsReadText(r)
		if err != nil {
			break
		}
		var msg map[string]any
		if json.Unmarshal([]byte(txt), &msg) != nil {
			continue
		}
		switch msg["t"] {
		case "join":
			rm, _ := msg["room"].(string)
			pr, _ := msg["peer"].(string)
			mr.mu.Lock()
			m := mr.rooms[rm]
			if m == nil {
				m = make(map[string]*relayClient)
				mr.rooms[rm] = m
			}
			existing := make([]string, 0, len(m))
			targets := make([]*relayClient, 0, len(m))
			for k, cl := range m {
				existing = append(existing, k)
				targets = append(targets, cl)
			}
			m[pr] = rc
			mr.mu.Unlock()
			joinedRoom, joinedPeer = rm, pr
			jb, _ := json.Marshal(map[string]any{"t": "peer-joined", "peer": pr})
			for _, tc := range targets {
				_ = tc.writeText(string(jb))
			}
			pb, _ := json.Marshal(map[string]any{"t": "peers", "peers": existing})
			_ = rc.writeText(string(pb))
		case "signal":
			to, _ := msg["to"].(string)
			mr.mu.Lock()
			target := mr.rooms[joinedRoom][to]
			mr.mu.Unlock()
			if target != nil {
				sb, _ := json.Marshal(map[string]any{"t": "signal", "from": joinedPeer, "payload": msg["payload"]})
				_ = target.writeText(string(sb))
			}
		case "leave":
			return
		}
	}
	if joinedRoom != "" {
		mr.mu.Lock()
		m := mr.rooms[joinedRoom]
		delete(m, joinedPeer)
		targets := make([]*relayClient, 0, len(m))
		for _, tc := range m {
			targets = append(targets, tc)
		}
		mr.mu.Unlock()
		lb, _ := json.Marshal(map[string]any{"t": "peer-left", "peer": joinedPeer})
		for _, tc := range targets {
			_ = tc.writeText(string(lb))
		}
	}
}

func (mr *mockRelay) close() {
	_ = mr.ln.Close()
	mr.mu.Lock()
	for c := range mr.conns {
		_ = c.conn.Close()
	}
	mr.conns = map[*relayClient]struct{}{}
	mr.mu.Unlock()
}

func startMockMailbox(startSeq uint64) (*httptest.Server, *atomic.Bool) {
	var online atomic.Bool
	online.Store(true)
	var seq atomic.Uint64
	seq.Store(startSeq)
	type entry struct {
		seq  uint64
		body []byte
	}
	var mu sync.Mutex
	store := make(map[string][]entry)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/mailbox-credentials":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"tok-mock","ttl":3600}`))
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/mailbox/v1/rooms/"):
			rm := strings.Split(r.URL.Path, "/")[4]
			b, _ := io.ReadAll(r.Body)
			cur := seq.Add(1) - 1
			mu.Lock()
			store[rm] = append(store[rm], entry{seq: cur, body: b})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"seq":"%d"}`, cur)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/mailbox/v1/rooms/"):
			rm := strings.Split(r.URL.Path, "/")[4]
			after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
			mu.Lock()
			list := append([]entry(nil), store[rm]...)
			mu.Unlock()
			oldest := "0"
			if len(list) > 0 {
				oldest = strconv.FormatUint(list[0].seq, 10)
			}
			msgs := make([]map[string]string, 0)
			for _, e := range list {
				if e.seq > after {
					msgs = append(msgs, map[string]string{
						"seq":     strconv.FormatUint(e.seq, 10),
						"payload": base64.StdEncoding.EncodeToString(e.body),
					})
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"oldest_seq": oldest, "messages": msgs})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv, &online
}

func TestMultiInviteFragmentRoundtrip(t *testing.T) {
	sec, err := GenerateRoomSecret()
	if err != nil {
		t.Fatal(err)
	}
	eps := []string{"wss://op1.example/ws", "ws://examplehiddenserviceaddress.onion/ws"}
	frag, err := EncodeMultiInviteFragment(sec, eps, "r")
	if err != nil {
		t.Fatal(err)
	}
	parsed, ok := ParseMultiInviteFragment(frag, "r")
	if !ok {
		t.Fatal("expected parse success")
	}
	s1, _ := sec.ToBase64Url()
	s2, _ := parsed.Secret.ToBase64Url()
	if s1 != s2 {
		t.Fatal("secret mismatch")
	}
	if len(parsed.Endpoints) != len(eps) || parsed.Endpoints[1] != eps[1] {
		t.Fatalf("endpoints mismatch: %v", parsed.Endpoints)
	}
	only, ok := ParseInviteFragment(frag, "r")
	if !ok {
		t.Fatal("expected single-secret parse success")
	}
	s3, _ := only.ToBase64Url()
	if s3 != s1 {
		t.Fatal("single-secret mismatch")
	}
}

func TestRoomStripingFailoverAndDedup(t *testing.T) {
	cfg, _ := NewNamespaceConfig("org.example.go-multi/v1", "", "")
	sec, _ := GenerateRoomSecret()
	ctx := context.Background()

	if _, err := ConnectRoom(ctx, RoomOptions{
		Endpoints: []RoomEndpoint{
			{WsURL: "ws://127.0.0.1:1/ws"},
			{WsURL: "ws://hidden.example.invalid/ws", Proxy: &ProxyConfig{URL: "socks5://127.0.0.1:9050"}},
		},
		Config: cfg,
		Secret: sec,
	}); err == nil {
		t.Fatal("expected proxy fail-closed error")
	}

	r1 := startMockRelay(t)
	r2 := startMockRelay(t)
	defer r2.close()

	ra, err := ConnectRoom(ctx, RoomOptions{
		Endpoints: []RoomEndpoint{{WsURL: r1.url}, {WsURL: r2.url}},
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ra.Close() }()
	rb, err := ConnectRoom(ctx, RoomOptions{
		Endpoints: []RoomEndpoint{{WsURL: r1.url}, {WsURL: r2.url}},
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rb.Close() }()
	rc, err := ConnectRoom(ctx, RoomOptions{
		WsURL:     r2.url,
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()

	contains := func(list []string, target string) bool {
		for _, x := range list {
			if x == target {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if contains(ra.VerifiedPeers(), rb.PeerID) &&
			contains(ra.VerifiedPeers(), rc.PeerID) &&
			contains(rb.VerifiedPeers(), ra.PeerID) &&
			contains(rc.VerifiedPeers(), ra.PeerID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !contains(ra.VerifiedPeers(), rb.PeerID) || !contains(ra.VerifiedPeers(), rc.PeerID) {
		t.Fatalf("peers not verified in time: ra=%s(verified=%v) rb=%s(verified=%v) rc=%s(verified=%v) r.endpointRosters=%v/%v/%v",
			ra.PeerID, ra.VerifiedPeers(), rb.PeerID, rb.VerifiedPeers(), rc.PeerID, rc.VerifiedPeers(),
			ra.endpointRosters, rb.endpointRosters, rc.endpointRosters)
	}

	ra.SendJSON(map[string]any{"hello": "striped"})
	waitB := time.After(400 * time.Millisecond)
	bCount := 0
loopB:
	for {
		select {
		case ev := <-rb.Events():
			if ev.Type == "message" && strings.Contains(string(ev.Payload), "striped") {
				bCount++
			}
		case <-waitB:
			break loopB
		}
	}
	if bCount != 1 {
		t.Fatalf("expected exactly 1 striped message at B, got %d", bCount)
	}
	gotC := false
	deadlineC := time.Now().Add(2 * time.Second)
	for !gotC && time.Now().Before(deadlineC) {
		select {
		case ev := <-rc.Events():
			if ev.Type == "message" && strings.Contains(string(ev.Payload), "striped") {
				gotC = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !gotC {
		t.Fatal("expected message at C on disjoint relay")
	}

	r1.close()
	time.Sleep(150 * time.Millisecond)
	rb.SendJSON(map[string]any{"after": 1})
	gotAfter := false
	deadlineA := time.Now().Add(2 * time.Second)
	for !gotAfter && time.Now().Before(deadlineA) {
		select {
		case ev := <-ra.Events():
			if ev.Type == "ws_closed" {
				t.Fatal("unexpected ws_closed while r2 is alive")
			}
			if ev.Type == "message" && strings.Contains(string(ev.Payload), "after") {
				gotAfter = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !gotAfter {
		t.Fatal("expected after-kill message at A")
	}
}

func TestMailboxStripingSkewedClocksAndFailover(t *testing.T) {
	cfg, _ := NewNamespaceConfig("org.example.go-multi-mbx/v1", "", "")
	sec, _ := GenerateRoomSecret()
	m1, on1 := startMockMailbox(5_000_000)
	defer m1.Close()
	m2, _ := startMockMailbox(1)
	defer m2.Close()

	senderBoth, err := NewMailboxClient(MailboxOptions{
		Endpoints: []MailboxEndpoint{{BaseURL: m1.URL}, {BaseURL: m2.URL}},
		Config:    cfg,
		Secret:    sec,
		Rotation:  MailboxRotation{Mode: "static"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = senderBoth.Close() }()
	senderM2, err := NewMailboxClient(MailboxOptions{
		BaseURL:  m2.URL,
		Config:   cfg,
		Secret:   sec,
		Rotation: MailboxRotation{Mode: "static"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = senderM2.Close() }()
	reader, err := NewMailboxClient(MailboxOptions{
		Endpoints: []MailboxEndpoint{{BaseURL: m1.URL}, {BaseURL: m2.URL}},
		Config:    cfg,
		Secret:    sec,
		Rotation:  MailboxRotation{Mode: "static"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()

	ctx := context.Background()
	if _, err := senderBoth.DepositJSON(ctx, map[string]any{"msg": "shared"}); err != nil {
		t.Fatal(err)
	}
	p1, err := reader.Poll(ctx)
	if err != nil || len(p1) != 1 || !strings.Contains(string(p1[0]), "shared") {
		t.Fatalf("unexpected p1: %v err=%v", p1, err)
	}
	if _, err := senderM2.DepositJSON(ctx, map[string]any{"msg": "m2-only"}); err != nil {
		t.Fatal(err)
	}
	p2, err := reader.Poll(ctx)
	if err != nil || len(p2) != 1 || !strings.Contains(string(p2[0]), "m2-only") {
		t.Fatalf("unexpected p2: %v err=%v", p2, err)
	}
	on1.Store(false)
	if _, err := senderBoth.DepositJSON(ctx, map[string]any{"msg": "failover"}); err != nil {
		t.Fatal(err)
	}
	p3, err := reader.Poll(ctx)
	if err != nil || len(p3) != 1 || !strings.Contains(string(p3[0]), "failover") {
		t.Fatalf("unexpected p3: %v err=%v", p3, err)
	}
}

func TestMultiEndpointGuardsAndRoundRobinRoster(t *testing.T) {
	cfg, _ := NewNamespaceConfig("org.example.go-multi-guard/v1", "", "")
	sec, _ := GenerateRoomSecret()
	ctx := context.Background()

	if _, err := ConnectRoom(ctx, RoomOptions{
		WsURL:     "ws://examplehiddenserviceaddress.onion/ws",
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
	}); err == nil {
		t.Fatal("expected onion-without-proxy error")
	}
	if _, err := ConnectRoom(ctx, RoomOptions{
		Endpoints: []RoomEndpoint{
			{WsURL: "wss://a.example/ws", Proxy: &ProxyConfig{URL: "socks5://127.0.0.1:9050"}},
			{WsURL: "wss://b.example/ws"},
		},
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
	}); err == nil {
		t.Fatal("expected mixed proxy/direct error")
	}
	if _, err := NewMailboxClient(MailboxOptions{
		Endpoints: []MailboxEndpoint{
			{BaseURL: "https://a.example", Proxy: &ProxyConfig{URL: "socks5://127.0.0.1:9050"}},
			{BaseURL: "https://b.example"},
		},
		Config: cfg,
		Secret: sec,
	}); err == nil {
		t.Fatal("expected mixed mailbox proxy/direct error")
	}

	// Fair round-robin union: endpoint 0 flooding 4096 valid IDs must not starve endpoint 1.
	flood := make([]string, maxRosterPeers)
	for i := 0; i < maxRosterPeers; i++ {
		flood[i] = fmt.Sprintf("0000000000000000000000000000%04x", i)
	}
	honest := "ffffffffffffffffffffffffffffffff"
	r := &Room{
		PeerID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		endpointRosters: map[int][]string{
			0: flood,
			1: {honest, "not-a-valid-peer-id"},
		},
	}
	union := r.unionRosterLocked()
	if len(union) != maxRosterPeers {
		t.Fatalf("expected capped union %d, got %d", maxRosterPeers, len(union))
	}
	foundHonest := false
	for _, p := range union {
		if p == honest {
			foundHonest = true
		}
		if p == "not-a-valid-peer-id" {
			t.Fatal("invalid peer id leaked into union")
		}
	}
	if !foundHonest {
		t.Fatal("honest peer on endpoint 1 was starved by endpoint 0 flood")
	}
}

func TestCoverTrafficEmitsChaffWithZeroSpuriousEvents(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	wsURL := fmt.Sprintf("ws://%s/ws", ln.Addr().String())
	var mu sync.Mutex
	rooms := map[string]map[string]*relayClient{}
	var sigCount atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				key := req.Header.Get("Sec-WebSocket-Key")
				sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
				accept := base64.StdEncoding.EncodeToString(sum[:])
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
				rc := &relayClient{conn: conn}
				var rm, pr string
				for {
					txt, err := wsReadText(br)
					if err != nil {
						return
					}
					var msg map[string]any
					if json.Unmarshal([]byte(txt), &msg) != nil {
						continue
					}
					switch msg["t"] {
					case "join":
						rm, _ = msg["room"].(string)
						pr, _ = msg["peer"].(string)
						mu.Lock()
						if rooms[rm] == nil {
							rooms[rm] = map[string]*relayClient{}
						}
						existing := make([]string, 0, len(rooms[rm]))
						for id, other := range rooms[rm] {
							existing = append(existing, id)
							jb, _ := json.Marshal(map[string]any{"t": "peer-joined", "peer": pr})
							_ = other.writeText(string(jb))
						}
						rooms[rm][pr] = rc
						mu.Unlock()
						pb, _ := json.Marshal(map[string]any{"t": "peers", "peers": existing})
						_ = rc.writeText(string(pb))
					case "signal":
						sigCount.Add(1)
						to, _ := msg["to"].(string)
						mu.Lock()
						target := rooms[rm][to]
						mu.Unlock()
						if target != nil {
							sb, _ := json.Marshal(map[string]any{"t": "signal", "from": pr, "payload": msg["payload"]})
							_ = target.writeText(string(sb))
						}
					case "leave":
						return
					}
				}
			}(c)
		}
	}()

	cfg, _ := NewNamespaceConfig("org.example.go-cover/v1", "", "")
	sec, _ := GenerateRoomSecret()
	defer func() { _ = sec.Close(); _ = cfg.Close() }()

	ra, err := ConnectRoom(context.Background(), RoomOptions{
		WsURL:     wsURL,
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
		CoverTraffic: &CoverTrafficOptions{
			Schedule:       CoverScheduleSteady,
			IntervalMs:     100,
			JitterMs:       Uint64Ptr(0),
			MinPadBytes:    256,
			MaxPadBytes:    512,
			MaxBytesPerSec: 262144,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ra.Close() }()
	rb, err := ConnectRoom(context.Background(), RoomOptions{
		WsURL:     wsURL,
		Config:    cfg,
		Secret:    sec,
		IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rb.Close() }()

	time.Sleep(650 * time.Millisecond)
	if sigCount.Load() < 6 {
		t.Fatalf("expected >=6 signals with cover traffic, got %d", sigCount.Load())
	}
	ra.SendJSON(map[string]any{"real": "go-ok"})
	gotReal := false
	deadline := time.After(2 * time.Second)
loop:
	for {
		select {
		case ev := <-rb.Events():
			if ev.Type == "binary" {
				t.Fatalf("unexpected binary event from chaff")
			}
			if ev.Type == "message" {
				if !strings.Contains(string(ev.Payload), "go-ok") {
					t.Fatalf("unexpected message payload: %s", string(ev.Payload))
				}
				gotReal = true
				break loop
			}
		case <-deadline:
			break loop
		}
	}
	if !gotReal {
		t.Fatal("peer did not receive real message after chaff")
	}
}
