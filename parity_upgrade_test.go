package ap2p

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testWSMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func testWSWriteText(conn net.Conn, s string) error {
	b := []byte(s)
	hdr := []byte{0x81}
	n := len(b)
	if n < 126 {
		hdr = append(hdr, byte(n))
	} else if n < 65536 {
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	} else {
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	_, err := conn.Write(append(hdr, b...))
	return err
}

func testWSReadText(r *bufio.Reader) (string, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return "", err
	}
	opcode := hdr[0] & 0x0F
	if opcode == 0x8 {
		return "", io.EOF
	}
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return "", err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if length == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return "", err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return "", err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	if opcode == 0x1 {
		return string(payload), nil
	}
	return "", nil
}

type parityRelay struct {
	ln            net.Listener
	url           string
	mu            sync.Mutex
	rooms         map[string]map[string]net.Conn
	rejectCode    string
	closeOnReject bool
	joinCount     int
}

func startParityRelay(t *testing.T, rejectCode string, closeOnReject bool) *parityRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pr := &parityRelay{
		ln:            ln,
		url:           "ws://" + ln.Addr().String() + "/ws",
		rooms:         make(map[string]map[string]net.Conn),
		rejectCode:    rejectCode,
		closeOnReject: closeOnReject,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go pr.serve(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return pr
}

func (p *parityRelay) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	var key string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
			key = strings.TrimSpace(line[len("sec-websocket-key:"):])
		}
	}
	sum := sha1.Sum([]byte(key + testWSMagic))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)

	var rid, pid string
	var wmu sync.Mutex
	defer func() {
		if rid == "" {
			return
		}
		p.mu.Lock()
		rm := p.rooms[rid]
		var others []net.Conn
		if rm != nil && rm[pid] == c {
			delete(rm, pid)
			for _, oc := range rm {
				others = append(others, oc)
			}
		}
		p.mu.Unlock()
		msg, _ := json.Marshal(map[string]any{"t": "peer-left", "peer": pid})
		for _, oc := range others {
			_ = testWSWriteText(oc, string(msg))
		}
	}()

	for {
		txt, err := testWSReadText(br)
		if err != nil {
			return
		}
		if txt == "" {
			continue
		}
		var msg map[string]any
		if json.Unmarshal([]byte(txt), &msg) != nil {
			continue
		}
		switch msg["t"] {
		case "join":
			p.mu.Lock()
			p.joinCount++
			rej := p.rejectCode
			if rej != "" {
				p.rejectCode = ""
			}
			closeRej := p.closeOnReject
			p.mu.Unlock()
			if rej != "" {
				f, _ := json.Marshal(map[string]any{"t": "error", "code": rej, "message": "denied"})
				wmu.Lock()
				_ = testWSWriteText(c, string(f))
				wmu.Unlock()
				if closeRej {
					return
				}
				continue
			}
			rid, _ = msg["room"].(string)
			pid, _ = msg["peer"].(string)
			p.mu.Lock()
			rm := p.rooms[rid]
			if rm == nil {
				rm = make(map[string]net.Conn)
				p.rooms[rid] = rm
			}
			existing := make([]string, 0, len(rm))
			others := make([]net.Conn, 0, len(rm))
			for op, oc := range rm {
				existing = append(existing, op)
				others = append(others, oc)
			}
			rm[pid] = c
			p.mu.Unlock()
			pf, _ := json.Marshal(map[string]any{"t": "peers", "peers": existing})
			wmu.Lock()
			_ = testWSWriteText(c, string(pf))
			wmu.Unlock()
			jf, _ := json.Marshal(map[string]any{"t": "peer-joined", "peer": pid})
			for _, oc := range others {
				_ = testWSWriteText(oc, string(jf))
			}
		case "signal":
			to, _ := msg["to"].(string)
			p.mu.Lock()
			tc := p.rooms[rid][to]
			p.mu.Unlock()
			if tc != nil {
				sf, _ := json.Marshal(map[string]any{"t": "signal", "from": pid, "payload": msg["payload"]})
				_ = testWSWriteText(tc, string(sf))
			}
		case "ping":
			wmu.Lock()
			_ = testWSWriteText(c, `{"t":"pong"}`)
			wmu.Unlock()
		case "leave":
			return
		}
	}
}

func waitEvent(t *testing.T, ch <-chan RoomEvent, stash *[]RoomEvent, pred func(RoomEvent) bool, timeout time.Duration) RoomEvent {
	t.Helper()
	for i, ev := range *stash {
		if pred(ev) {
			*stash = append((*stash)[:i], (*stash)[i+1:]...)
			return ev
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev := <-ch:
			if pred(ev) {
				return ev
			}
			*stash = append(*stash, ev)
		case <-timer.C:
			t.Fatalf("timed out waiting for room event after %s", timeout)
			return RoomEvent{}
		}
	}
}

func TestParityStreamLimitAndKeySeeds(t *testing.T) {
	if DefaultMaxStreamBlobBytes != 64*1024*1024 {
		t.Fatalf("expected 64 MiB default stream blob limit, got %d", DefaultMaxStreamBlobBytes)
	}
	edSeed := make([]byte, 32)
	mlSeed := make([]byte, 32)
	for i := 0; i < 32; i++ {
		edSeed[i] = byte(i + 1)
		mlSeed[i] = byte(i*7 + 3)
	}
	id1, err := HybridIdentityFromKeySeeds(edSeed, mlSeed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = id1.Close() }()
	id2, err := HybridIdentityFromKeySeedsBase64Url(
		base64.RawURLEncoding.EncodeToString(edSeed),
		base64.RawURLEncoding.EncodeToString(mlSeed),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = id2.Close() }()
	e1, err := id1.EdPub()
	if err != nil {
		t.Fatal(err)
	}
	e2, err := id2.EdPub()
	if err != nil {
		t.Fatal(err)
	}
	m1, err := id1.MLDSAPub()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := id2.MLDSAPub()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e1, e2) || len(e1) != 32 {
		t.Fatalf("ed_pub mismatch")
	}
	if !bytes.Equal(m1, m2) || len(m1) != 1952 {
		t.Fatalf("mldsa_pub mismatch")
	}
	if _, err := HybridIdentityFromKeySeeds(make([]byte, 32), mlSeed); err == nil {
		t.Fatalf("expected error for zero ed seed")
	}
	if _, err := HybridIdentityFromKeySeeds(edSeed, make([]byte, 32)); err == nil {
		t.Fatalf("expected error for zero mldsa seed")
	}
}

func TestParityUnicastPeerKeysTransport(t *testing.T) {
	relay := startParityRelay(t, "", true)
	cfg, err := NewNamespaceConfig("parity-go-room", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cfg.Close() }()
	sec, err := GenerateRoomSecret()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sec.Close() }()
	idA, _ := GenerateHybridIdentity(cfg)
	idB, _ := GenerateHybridIdentity(cfg)
	idC, _ := GenerateHybridIdentity(cfg)
	defer func() { _ = idA.Close(); _ = idB.Close(); _ = idC.Close() }()

	ctx := context.Background()
	ra, err := ConnectRoom(ctx, RoomOptions{Config: cfg, Secret: sec, WsURL: relay.url, Identity: idA})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ra.Close() }()
	rb, err := ConnectRoom(ctx, RoomOptions{Config: cfg, Secret: sec, WsURL: relay.url, Identity: idB})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rb.Close() }()
	rc, err := ConnectRoom(ctx, RoomOptions{Config: cfg, Secret: sec, WsURL: relay.url, Identity: idC})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()

	var sa, sb, sc []RoomEvent
	evB := waitEvent(t, ra.Events(), &sa, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rb.PeerID }, 5*time.Second)
	waitEvent(t, ra.Events(), &sa, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rc.PeerID }, 5*time.Second)
	waitEvent(t, ra.Events(), &sa, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == rb.PeerID && e.Transport == PeerTransportSignaling }, 5*time.Second)
	waitEvent(t, rb.Events(), &sb, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == ra.PeerID }, 5*time.Second)
	waitEvent(t, rc.Events(), &sc, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == ra.PeerID }, 5*time.Second)

	bEd, _ := idB.EdPub()
	bMl, _ := idB.MLDSAPub()
	if evB.PublicKeys == nil || !bytes.Equal(evB.PublicKeys.Ed25519, bEd) || !bytes.Equal(evB.PublicKeys.MLDSA65, bMl) {
		t.Fatalf("peer_verified public keys mismatch")
	}
	if pks := ra.PeerPublicKeys(rb.PeerID); pks == nil || !bytes.Equal(pks.Ed25519, bEd) {
		t.Fatalf("PeerPublicKeys mismatch")
	}
	if info := ra.PeerIdentity(rb.PeerID); info == nil || !bytes.Equal(info.PublicKeys.MLDSA65, bMl) {
		t.Fatalf("PeerIdentity mismatch")
	}
	if tr, ok := ra.PeerTransport(rb.PeerID); !ok || tr != PeerTransportSignaling {
		t.Fatalf("expected signaling transport, got %q (%v)", tr, ok)
	}

	if err := ra.SendJSONTo(rb.PeerID, map[string]string{"only": "b"}); err != nil {
		t.Fatal(err)
	}
	msgB := waitEvent(t, rb.Events(), &sb, func(e RoomEvent) bool { return e.Type == "message" }, 5*time.Second)
	if !strings.Contains(string(msgB.Payload), `"only":"b"`) {
		t.Fatalf("unexpected msg payload: %s", string(msgB.Payload))
	}
	if err := ra.SendBinaryTo(rb.PeerID, []byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	binB := waitEvent(t, rb.Events(), &sb, func(e RoomEvent) bool { return e.Type == "binary" }, 5*time.Second)
	if !bytes.Equal(binB.Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("unexpected binary payload: %v", binB.Data)
	}

	// Verify C never received B's unicast frames.
	cTimer := time.NewTimer(250 * time.Millisecond)
	defer cTimer.Stop()
	for {
		select {
		case ev := <-rc.Events():
			if ev.Type == "message" || ev.Type == "binary" {
				t.Fatalf("peer C unexpectedly received unicast event: %s", ev.Type)
			}
		case <-cTimer.C:
			goto checkedC
		}
	}
checkedC:
	err = ra.SendJSONTo(strings.Repeat("0", 32), map[string]bool{"x": true})
	var pnf *PeerNotFoundError
	if !errors.Is(err, ErrPeerNotFound) || !errors.As(err, &pnf) {
		t.Fatalf("expected PeerNotFoundError, got %v", err)
	}
	err = ra.SendBinaryTo(strings.Repeat("0", 32), []byte("x"))
	if !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound for binary, got %v", err)
	}
}

func TestParityRelayErrorFatalPauseAndWake(t *testing.T) {
	for _, closeOnReject := range []bool{true, false} {
		relay := startParityRelay(t, "room-full", closeOnReject)
		cfg, _ := NewNamespaceConfig("parity-go-wake", "", "")
		sec, _ := GenerateRoomSecret()
		room, err := ConnectRoom(context.Background(), RoomOptions{Config: cfg, Secret: sec, WsURL: relay.url})
		if err != nil {
			t.Fatal(err)
		}
		var st []RoomEvent
		waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" }, 5*time.Second)
		re := waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "relay_error" }, 5*time.Second)
		if re.Code != "room-full" {
			t.Fatalf("expected room-full, got %q", re.Code)
		}
		if closeOnReject {
			waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "ws_closed" }, 5*time.Second)
		}
		time.Sleep(250 * time.Millisecond)
		relay.mu.Lock()
		jc := relay.joinCount
		relay.mu.Unlock()
		if jc != 1 {
			t.Fatalf("expected paused reconnect (joinCount=1), got %d (closeOnReject=%v)", jc, closeOnReject)
		}
		room.Wake()
		waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" && e.Status.ActiveEndpoints == 1 }, 5*time.Second)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			relay.mu.Lock()
			jc = relay.joinCount
			relay.mu.Unlock()
			if jc >= 2 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if jc < 2 {
			t.Fatalf("expected wake reconnect (joinCount>=2), got %d (closeOnReject=%v)", jc, closeOnReject)
		}
		_ = room.Close()
		_ = sec.Close()
		_ = cfg.Close()
	}
}

func TestParityWakeCancelsStalledInFlightConnect(t *testing.T) {
	relay := startParityRelay(t, "", false)
	relayPort := relay.url[strings.LastIndex(relay.url, ":")+1 : strings.LastIndex(relay.url, "/")]
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	stall := false
	var active []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			s := stall
			active = append(active, c)
			mu.Unlock()
			if s {
				continue
			}
			go func(client net.Conn) {
				up, err := net.Dial("tcp", "127.0.0.1:"+relayPort)
				if err != nil {
					_ = client.Close()
					return
				}
				mu.Lock()
				active = append(active, up)
				mu.Unlock()
				go func() { _, _ = io.Copy(up, client); _ = up.Close() }()
				_, _ = io.Copy(client, up)
				_ = client.Close()
			}(c)
		}
	}()
	cfg, _ := NewNamespaceConfig("parity-go-stall", "", "")
	sec, _ := GenerateRoomSecret()
	room, err := ConnectRoom(context.Background(), RoomOptions{Config: cfg, Secret: sec, WsURL: "ws://" + ln.Addr().String() + "/ws"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = room.Close()
		_ = sec.Close()
		_ = cfg.Close()
		mu.Lock()
		for _, c := range active {
			_ = c.Close()
		}
		mu.Unlock()
	}()
	var st []RoomEvent
	waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" }, 5*time.Second)
	mu.Lock()
	stall = true
	toClose := active
	active = nil
	mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
	time.Sleep(900 * time.Millisecond)
	mu.Lock()
	stall = false
	mu.Unlock()
	t0 := time.Now()
	room.Wake()
	waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" && e.Status.ActiveEndpoints == 1 }, 2500*time.Millisecond)
	if time.Since(t0) >= 2500*time.Millisecond {
		t.Fatalf("wake took too long: %v", time.Since(t0))
	}
}

func TestParityMailboxSharedProviderReplayAndTurn(t *testing.T) {
	type msgItem struct {
		seq int
		b64 string
	}
	var mu sync.Mutex
	mintCalls := 0
	var mintOrigins []string
	validToken := "tok-1"
	rooms := map[string][]msgItem{}
	turnCalls := 0
	var turnOrigins []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/mailbox-credentials":
			time.Sleep(40 * time.Millisecond)
			mu.Lock()
			mintCalls++
			mintOrigins = append(mintOrigins, origin)
			tok := fmt.Sprintf("tok-%d", mintCalls)
			validToken = tok
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"token": tok, "ttl": 3600})
		case r.URL.Path == "/turn-credentials":
			mu.Lock()
			turnCalls++
			turnOrigins = append(turnOrigins, origin)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"urls":       []string{"stun:skip.example:3478", "turns:turn.example:5349?transport=tcp"},
				"username":   "u1",
				"credential": "secret-turn-cred",
				"ttl":        3600,
			})
		case strings.HasPrefix(r.URL.Path, "/mailbox/v1/rooms/") && strings.HasSuffix(r.URL.Path, "/messages"):
			mu.Lock()
			expected := "Bearer " + validToken
			mu.Unlock()
			if r.Header.Get("Authorization") != expected {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
				return
			}
			rid := strings.Split(r.URL.Path, "/")[4]
			if r.Method == "POST" {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				list := rooms[rid]
				seq := 5
				if len(list) > 0 {
					seq = list[len(list)-1].seq + 1
				}
				rooms[rid] = append(list, msgItem{seq: seq, b64: base64.StdEncoding.EncodeToString(body)})
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"seq": fmt.Sprintf("%d", seq)})
				return
			}
			mu.Lock()
			all := append([]msgItem(nil), rooms[rid]...)
			mu.Unlock()
			if len(all) == 0 {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "not_found"})
				return
			}
			after := 0
			_, _ = fmt.Sscanf(r.URL.Query().Get("after"), "%d", &after)
			limit := 50
			_, _ = fmt.Sscanf(r.URL.Query().Get("limit"), "%d", &limit)
			if limit <= 0 {
				limit = 50
			}
			var filtered []map[string]string
			for _, it := range all {
				if it.seq > after {
					filtered = append(filtered, map[string]string{"seq": fmt.Sprintf("%d", it.seq), "payload": it.b64})
				}
			}
			hasMore := len(filtered) > limit
			if hasMore {
				filtered = filtered[:limit]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages":   filtered,
				"oldest_seq": fmt.Sprintf("%d", all[0].seq),
				"latest_seq": fmt.Sprintf("%d", all[len(all)-1].seq),
				"has_more":   hasMore,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg, _ := NewNamespaceConfig("parity-go-mbx", "", "")
	sec, _ := GenerateRoomSecret()
	defer func() { _ = sec.Close(); _ = cfg.Close() }()

	provider, err := NewOpenMintMailboxTokenProvider(OpenMintMailboxTokenProviderOptions{OriginHeader: "https://app.example"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains((MailboxToken{Token: "top-secret"}).String(), "top-secret") {
		t.Fatalf("MailboxToken must redact token")
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, _ := GenerateRoomSecret()
			mc, err := NewMailboxClient(MailboxOptions{
				Config: cfg,
				Secret: s,
				Endpoints: []MailboxEndpoint{{
					BaseURL:       srv.URL,
					OriginHeader:  "https://app.example",
					TokenProvider: provider,
				}},
			})
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = mc.PollMessages(ctx)
			_ = mc.Close()
			_ = s.Close()
		}()
	}
	wg.Wait()
	mu.Lock()
	if mintCalls != 1 || len(mintOrigins) != 1 || mintOrigins[0] != "https://app.example" {
		t.Fatalf("expected 1 coalesced mint with Origin, got calls=%d origins=%v", mintCalls, mintOrigins)
	}
	mu.Unlock()

	c1, err := NewMailboxClient(MailboxOptions{
		Config: cfg,
		Secret: sec,
		Endpoints: []MailboxEndpoint{{BaseURL: srv.URL, OriginHeader: "https://app.example", TokenProvider: provider}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	_, _ = c1.DepositJSON(ctx, map[string]int{"n": 1})
	_, _ = c1.DepositJSON(ctx, map[string]int{"n": 2})
	_, _ = c1.DepositJSON(ctx, map[string]int{"n": 3})

	// Force 401 token rotation and verify transparent invalidation + retry.
	mu.Lock()
	validToken = "rotated"
	mu.Unlock()
	envs, err := c1.PollMessages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) != 3 || envs[0].Seq != "5" || envs[1].Seq != "6" || envs[2].Seq != "7" {
		t.Fatalf("unexpected envelopes: %+v", envs)
	}
	saved, err := c1.ExportCursorsJSON()
	if err != nil || saved == "" {
		t.Fatalf("ExportCursorsJSON failed: %v", err)
	}
	c2, err := NewMailboxClient(MailboxOptions{
		Config:      cfg,
		Secret:      sec,
		CursorsJSON: saved,
		Endpoints:   []MailboxEndpoint{{BaseURL: srv.URL, OriginHeader: "https://app.example", TokenProvider: provider}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	empty, err := c2.PollMessages(ctx)
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected 0 new messages after cursor import, got %d (%v)", len(empty), err)
	}
	page, err := c2.Replay(ctx, MailboxReplayOptions{Bucket: envs[0].Bucket, After: "4", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || !page.HasMore || page.Gap {
		t.Fatalf("unexpected replay page: %+v", page)
	}
	gapPage, err := c2.Replay(ctx, MailboxReplayOptions{Bucket: envs[0].Bucket, After: "2", Limit: 10})
	if err != nil || !gapPage.Gap || len(gapPage.Items) != 3 {
		t.Fatalf("expected gap=true and 3 items, got %+v (%v)", gapPage, err)
	}

	tp, err := NewTurnCredentialsProvider(TurnCredentialsOptions{BaseURL: srv.URL, OriginHeader: "https://app.example"})
	if err != nil {
		t.Fatal(err)
	}
	s1, err := tp.Servers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := tp.Servers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(s1) != 1 || len(s2) != 1 || len(s1[0].URLs) != 1 || s1[0].URLs[0] != "turns:turn.example:5349?transport=tcp" {
		t.Fatalf("unexpected TURN servers: %+v", s1)
	}
	if strings.Contains(s1[0].String(), "secret-turn-cred") || strings.Contains(tp.String(), "secret-turn-cred") {
		t.Fatalf("TURN credentials must be redacted")
	}
	mu.Lock()
	if turnCalls != 1 || turnOrigins[0] != "https://app.example" {
		t.Fatalf("expected 1 cached TURN fetch with Origin, got calls=%d origins=%v", turnCalls, turnOrigins)
	}
	mu.Unlock()

	// Cancelled mint leader must not poison concurrent live waiter.
	cp := NewCustomMailboxTokenProvider(func(ctx context.Context, _ string, _ string) (MailboxToken, error) {
		time.Sleep(80 * time.Millisecond)
		return MailboxToken{Token: "live-tok", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}, false, 30*time.Second)
	if strings.Contains(cp.String(), "live-tok") {
		t.Fatalf("provider must redact")
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 15*time.Millisecond)
	defer shortCancel()
	liveCh := make(chan MailboxToken, 1)
	errCh := make(chan error, 1)
	go func() {
		tok, err := cp.Token(ctx, srv.URL, "")
		if err != nil {
			errCh <- err
			return
		}
		liveCh <- tok
	}()
	if _, err := cp.Token(shortCtx, srv.URL, ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected leader deadline exceeded, got %v", err)
	}
	select {
	case tok := <-liveCh:
		if tok.Token != "live-tok" {
			t.Fatalf("unexpected token: %s", tok.Token)
		}
	case err := <-errCh:
		t.Fatalf("live waiter poisoned by cancelled leader: %v", err)
	case <-time.After(time.Second):
		t.Fatalf("live waiter timed out")
	}
}

func TestParityCancelledConnectContextAndBackoffCap(t *testing.T) {
	relay := startParityRelay(t, "room-full", true)
	cfg, _ := NewNamespaceConfig("parity-go-ctx", "", "")
	sec, _ := GenerateRoomSecret()
	defer func() { _ = sec.Close(); _ = cfg.Close() }()

	connectCtx, cancel := context.WithCancel(context.Background())
	room, err := ConnectRoom(connectCtx, RoomOptions{Config: cfg, Secret: sec, WsURL: relay.url})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = room.Close() }()
	// Cancel caller context immediately after ConnectRoom returns.
	cancel()

	var st []RoomEvent
	waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" }, 5*time.Second)
	waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "relay_error" && e.Code == "room-full" }, 5*time.Second)
	waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "ws_closed" }, 5*time.Second)

	room.Wake()
	waitEvent(t, room.Events(), &st, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" }, 5*time.Second)

	// Verify attempt=40 backoff stays bounded (no int64 overflow collapse to 100ms).
	base := reconnectBackoffBase(40, 30*time.Second)
	if base != 30*time.Second {
		t.Fatalf("expected capped 30s backoff base, got %v", base)
	}
}

type mockRetrustAdapter struct {
	mu       sync.Mutex
	closed   bool
	paired   *mockRetrustAdapter
	owner    string
	remote   string
	cb       RtcCallbacks
	hub      map[string]*mockRetrustAdapter
	hubMu    *sync.Mutex
	offerSdp string
	ansSdp   string
}

func (m *mockRetrustAdapter) CreateOffer() {
	m.mu.Lock()
	c := m.closed
	m.mu.Unlock()
	if !c {
		m.cb.OnLocalOffer(m.offerSdp)
	}
}
func (m *mockRetrustAdapter) CreateAnswer(string) {
	m.mu.Lock()
	c := m.closed
	m.mu.Unlock()
	if c {
		return
	}
	m.hubMu.Lock()
	peer := m.hub[m.remote+"->"+m.owner]
	if peer != nil {
		peer.mu.Lock()
		pc := peer.closed
		if !pc {
			m.mu.Lock()
			m.paired = peer
			m.mu.Unlock()
			peer.paired = m
		}
		peer.mu.Unlock()
	}
	m.hubMu.Unlock()
	m.cb.OnLocalAnswer(m.ansSdp)
	go func() {
		time.Sleep(20 * time.Millisecond)
		m.mu.Lock()
		c2 := m.closed
		m.mu.Unlock()
		if c2 {
			return
		}
		m.cb.OnDcOpen()
		if peer != nil {
			m.hubMu.Lock()
			stillCurrent := m.hub[m.remote+"->"+m.owner] == peer
			m.hubMu.Unlock()
			if stillCurrent {
				peer.mu.Lock()
				pc := peer.closed
				peer.mu.Unlock()
				if !pc {
					peer.cb.OnDcOpen()
				}
			}
		}
	}()
}
func (m *mockRetrustAdapter) SetRemoteAnswer(string)              {}
func (m *mockRetrustAdapter) AddIceCandidate(*IceCandidatePayload) {}
func (m *mockRetrustAdapter) SendText(string)                     {}
func (m *mockRetrustAdapter) SendBinary([]byte)                   {}
func (m *mockRetrustAdapter) Close() {
	m.mu.Lock()
	was := m.closed
	m.closed = true
	peer := m.paired
	m.paired = nil
	m.mu.Unlock()
	if was {
		return
	}
	m.hubMu.Lock()
	if m.hub[m.owner+"->"+m.remote] == m {
		delete(m.hub, m.owner+"->"+m.remote)
	}
	m.hubMu.Unlock()
	if peer != nil {
		go func() {
			time.Sleep(5 * time.Millisecond)
			m.hubMu.Lock()
			stillCurrent := m.hub[m.remote+"->"+m.owner] == peer
			m.hubMu.Unlock()
			if !stillCurrent {
				return
			}
			peer.mu.Lock()
			pc := peer.closed
			peer.mu.Unlock()
			if !pc {
				peer.cb.OnDcClosed()
			}
		}()
	}
}

func TestParityDirectTrustWithdrawAndRegrantEventsBothRoles(t *testing.T) {
	offerSdp := "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
	ansSdp := "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"
	relay := startParityRelay(t, "", false)
	cfg, _ := NewNamespaceConfig("parity-go-retrust", "", "")
	defer func() { _ = cfg.Close() }()

	for _, xIsOfferer := range []bool{true, false} {
		sec, _ := GenerateRoomSecret()
		idX, idY := "0000000000000000000000000000001a", "0000000000000000000000000000002b"
		if !xIsOfferer {
			idX, idY = idY, idX
		}
		var hubMu sync.Mutex
		hub := map[string]*mockRetrustAdapter{}
		mk := func(owner string) RtcFactory {
			return func(remote, _ string, _, _ bool, cb RtcCallbacks) RtcPeerAdapter {
				a := &mockRetrustAdapter{owner: owner, remote: remote, cb: cb, hub: hub, hubMu: &hubMu, offerSdp: offerSdp, ansSdp: ansSdp}
				hubMu.Lock()
				hub[owner+"->"+remote] = a
				hubMu.Unlock()
				return a
			}
		}
		rX, err := ConnectRoom(context.Background(), RoomOptions{
			Config: cfg, Secret: sec, WsURL: relay.url, PeerID: idX,
			IPPrivacy: IpPrivacyTrustedDirect, HasTurnServers: false, RtcFactory: mk(idX),
			AllowsDirect: func(string, *Fingerprint) bool { return true },
		})
		if err != nil {
			t.Fatal(err)
		}
		rY, err := ConnectRoom(context.Background(), RoomOptions{
			Config: cfg, Secret: sec, WsURL: relay.url, PeerID: idY,
			IPPrivacy: IpPrivacyTrustedDirect, HasTurnServers: false, RtcFactory: mk(idY),
			AllowsDirect: func(string, *Fingerprint) bool { return true },
		})
		if err != nil {
			t.Fatal(err)
		}
		var sX, sY []RoomEvent
		waitEvent(t, rX.Events(), &sX, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idY && e.Transport == PeerTransportSignaling }, 4*time.Second)
		waitEvent(t, rX.Events(), &sX, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idY && e.Transport == PeerTransportDirectRTC }, 4*time.Second)
		waitEvent(t, rY.Events(), &sY, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idX && e.Transport == PeerTransportSignaling }, 4*time.Second)
		waitEvent(t, rY.Events(), &sY, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idX && e.Transport == PeerTransportDirectRTC }, 4*time.Second)

		rX.SetPeerDirectTrust(idY, false)
		waitEvent(t, rX.Events(), &sX, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idY && e.Transport == PeerTransportSignaling }, 4*time.Second)
		waitEvent(t, rY.Events(), &sY, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idX && e.Transport == PeerTransportSignaling }, 4*time.Second)

		time.Sleep(700 * time.Millisecond)
		rX.SetPeerDirectTrust(idY, true)
		waitEvent(t, rX.Events(), &sX, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idY && e.Transport == PeerTransportDirectRTC }, 4*time.Second)
		waitEvent(t, rY.Events(), &sY, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.PeerID == idX && e.Transport == PeerTransportDirectRTC }, 4*time.Second)

		_ = rX.Close()
		_ = rY.Close()
		_ = sec.Close()
	}
}

type mockDataRtcAdapter struct {
	mu       sync.Mutex
	paired   *mockDataRtcAdapter
	owner    string
	remote   string
	cb       RtcCallbacks
	hub      map[string]*mockDataRtcAdapter
	hubMu    *sync.Mutex
	offerSdp string
	ansSdp   string
}

func (m *mockDataRtcAdapter) CreateOffer() { m.cb.OnLocalOffer(m.offerSdp) }
func (m *mockDataRtcAdapter) CreateAnswer(string) {
	m.hubMu.Lock()
	peer := m.hub[m.remote+"->"+m.owner]
	if peer != nil {
		m.mu.Lock()
		m.paired = peer
		m.mu.Unlock()
		peer.mu.Lock()
		peer.paired = m
		peer.mu.Unlock()
	}
	m.hubMu.Unlock()
	m.cb.OnLocalAnswer(m.ansSdp)
	go func() {
		time.Sleep(20 * time.Millisecond)
		m.cb.OnDcOpen()
		if peer != nil {
			peer.cb.OnDcOpen()
		}
	}()
}
func (m *mockDataRtcAdapter) SetRemoteAnswer(string)               {}
func (m *mockDataRtcAdapter) AddIceCandidate(*IceCandidatePayload) {}
func (m *mockDataRtcAdapter) SendText(t string) {
	m.mu.Lock()
	p := m.paired
	m.mu.Unlock()
	if p != nil {
		p.cb.OnDcText(t)
	}
}
func (m *mockDataRtcAdapter) SendBinary(d []byte) {
	m.mu.Lock()
	p := m.paired
	m.mu.Unlock()
	if p != nil {
		cp := append([]byte(nil), d...)
		p.cb.OnDcBinary(cp)
	}
}
func (m *mockDataRtcAdapter) Close() {}

func TestParitySilentRelayWakeProbeFifoEventsAndDskeyRotation(t *testing.T) {
	relay := startParityRelay(t, "", false)
	targetPort := strings.TrimPrefix(strings.TrimSuffix(relay.url, "/ws"), "ws://")

	var blackhole atomic.Bool
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	fwdURL := "ws://" + ln.Addr().String() + "/ws"
	var fwdMu sync.Mutex
	var fwdConns []net.Conn
	cutFwd := func() {
		fwdMu.Lock()
		list := fwdConns
		fwdConns = nil
		fwdMu.Unlock()
		for _, c := range list {
			_ = c.Close()
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				up, err := net.Dial("tcp", targetPort)
				if err != nil {
					_ = client.Close()
					return
				}
				fwdMu.Lock()
				fwdConns = append(fwdConns, client, up)
				fwdMu.Unlock()
				done := make(chan struct{}, 2)
				pipe := func(src, dst net.Conn) {
					buf := make([]byte, 4096)
					for {
						n, err := src.Read(buf)
						if n > 0 && !blackhole.Load() {
							if _, werr := dst.Write(buf[:n]); werr != nil {
								break
							}
						}
						if err != nil {
							break
						}
					}
					done <- struct{}{}
				}
				go pipe(client, up)
				go pipe(up, client)
				<-done
				_ = client.Close()
				_ = up.Close()
			}(c)
		}
	}()

	cfg, _ := NewNamespaceConfig("parity-go-v014", "", "")
	defer func() { _ = cfg.Close() }()

	// 1) Silent blackholed relay detected quickly by Wake() probe.
	sec, _ := GenerateRoomSecret()
	rA, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: sec, WsURL: fwdURL,
		IPPrivacy: IpPrivacyWsOnly, PingTimeout: 500 * time.Millisecond, WakeProbeTimeout: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	rB, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: sec, WsURL: relay.url, IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	var sA, sB []RoomEvent
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rB.PeerID }, 4*time.Second)
	sA = nil
	// 1a) Passive ping timeout WITHOUT Wake() (PingTimeout=500ms => pingInterval=1s).
	blackhole.Store(true)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "reconnecting" }, 3500*time.Millisecond)
	blackhole.Store(false)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" }, 4*time.Second)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rB.PeerID }, 4*time.Second)
	sA = nil
	// 1b) Active Wake() probe detects silent blackhole quickly.
	blackhole.Store(true)
	t0 := time.Now()
	rA.Wake()
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "reconnecting" }, 2500*time.Millisecond)
	if time.Since(t0) > 2*time.Second {
		t.Fatalf("wake probe took too long: %v", time.Since(t0))
	}
	blackhole.Store(false)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "connection_status" && e.Status != nil && e.Status.State == "joined" }, 4*time.Second)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rB.PeerID }, 4*time.Second)
	if err := rA.SendJSONTo(rB.PeerID, map[string]any{"after": "wake"}); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, rB.Events(), &sB, func(e RoomEvent) bool { return e.Type == "message" && strings.Contains(string(e.Payload), "wake") }, 4*time.Second)
	_ = rA.Close()
	_ = rB.Close()
	_ = sec.Close()

	// 2) Slow consumer FIFO causal ordering across disconnect + reconnect with same peer ID.
	sec2, _ := GenerateRoomSecret()
	fixedB := "000000000000000000000000000000ba"
	rA2, err := ConnectRoom(context.Background(), RoomOptions{Config: cfg, Secret: sec2, WsURL: relay.url, IPPrivacy: IpPrivacyWsOnly})
	if err != nil {
		t.Fatal(err)
	}
	rBReconn, err := ConnectRoom(context.Background(), RoomOptions{Config: cfg, Secret: sec2, WsURL: fwdURL, PeerID: fixedB, IPPrivacy: IpPrivacyWsOnly})
	if err != nil {
		t.Fatal(err)
	}
	var sBReconn []RoomEvent
	waitEvent(t, rBReconn.Events(), &sBReconn, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rA2.PeerID }, 4*time.Second)
	time.Sleep(50 * time.Millisecond)
	_ = rBReconn.SendJSON(map[string]any{"seq": 1})
	_ = rBReconn.SendJSON(map[string]any{"seq": 2})
	time.Sleep(150 * time.Millisecond)
	cutFwd()
	time.Sleep(100 * time.Millisecond)
	sBReconn = nil
	rBReconn.Wake()
	waitEvent(t, rBReconn.Events(), &sBReconn, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rA2.PeerID }, 4*time.Second)
	time.Sleep(50 * time.Millisecond)
	_ = rBReconn.SendJSON(map[string]any{"seq": 3})
	time.Sleep(200 * time.Millisecond)
	var order []string
	drainDone := false
	for !drainDone {
		select {
		case e := <-rA2.Events():
			switch {
			case e.Type == "peer_verified" && e.PeerID == fixedB:
				order = append(order, "V")
			case e.Type == "peer_left" && e.PeerID == fixedB:
				order = append(order, "L")
			case e.Type == "message":
				if strings.Contains(string(e.Payload), "1") {
					order = append(order, "M1")
				} else if strings.Contains(string(e.Payload), "2") {
					order = append(order, "M2")
				} else if strings.Contains(string(e.Payload), "3") {
					order = append(order, "M3")
				}
			}
		case <-time.After(150 * time.Millisecond):
			drainDone = true
		}
	}
	want := "V,M1,M2,L,V,M3"
	if strings.Join(order, ",") != want {
		t.Fatalf("expected FIFO causal order %s, got %s", want, strings.Join(order, ","))
	}
	_ = rA2.Close()
	_ = rBReconn.Close()
	_ = sec2.Close()

	// 3) dskey rotation over DataChannel with skey_rotate_frames = 2 delivers 8/8 binary frames.
	offerSdp := "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
	ansSdp := "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"
	sec3, _ := GenerateRoomSecret()
	idA, idB := "000000000000000000000000000000aa", "000000000000000000000000000000bb"
	var hubMu sync.Mutex
	hub := map[string]*mockDataRtcAdapter{}
	mk := func(owner string) RtcFactory {
		return func(remote, _ string, _, _ bool, cb RtcCallbacks) RtcPeerAdapter {
			a := &mockDataRtcAdapter{owner: owner, remote: remote, cb: cb, hub: hub, hubMu: &hubMu, offerSdp: offerSdp, ansSdp: ansSdp}
			hubMu.Lock()
			hub[owner+"->"+remote] = a
			hubMu.Unlock()
			return a
		}
	}
	rA3, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: sec3, WsURL: relay.url, PeerID: idA,
		IPPrivacy: IpPrivacyTrustedDirect, LimitsJSON: `{"skey_rotate_frames":2}`,
		RtcFactory: mk(idA), AllowsDirect: func(string, *Fingerprint) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	rB3, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: sec3, WsURL: relay.url, PeerID: idB,
		IPPrivacy: IpPrivacyTrustedDirect, LimitsJSON: `{"skey_rotate_frames":2}`,
		RtcFactory: mk(idB), AllowsDirect: func(string, *Fingerprint) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	var sA3, sB3 []RoomEvent
	waitEvent(t, rA3.Events(), &sA3, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.Transport == PeerTransportDirectRTC }, 4*time.Second)
	waitEvent(t, rB3.Events(), &sB3, func(e RoomEvent) bool { return e.Type == "peer_transport_changed" && e.Transport == PeerTransportDirectRTC }, 4*time.Second)
	for i := 0; i < 8; i++ {
		if err := rA3.SendBinaryTo(idB, []byte{byte(i), 1, 2, 3, 4, 5, 6, 7, 8, 9}); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, 0, 8)
	dl := time.After(3 * time.Second)
	for len(got) < 8 {
		select {
		case e := <-rB3.Events():
			if e.Type == "binary" && len(e.Data) > 0 {
				got = append(got, e.Data[0])
			}
		case <-dl:
			t.Fatalf("timed out waiting for rotated dskey frames: got %v", got)
		}
	}
	for i := 0; i < 8; i++ {
		if got[i] != byte(i) {
			t.Fatalf("unexpected frame order: got %v", got)
		}
	}
	_ = rA3.Close()
	_ = rB3.Close()
	_ = sec3.Close()
}

func startZombieThrottleFwd(t *testing.T, targetAddr string) (string, *atomic.Bool, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var blackholeFirst atomic.Bool
	var throttleBps atomic.Int64
	var mu sync.Mutex
	var conns []net.Conn
	var connID atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cid := connID.Add(1)
			go func(client net.Conn, id int64) {
				up, err := net.Dial("tcp", targetAddr)
				if err != nil {
					_ = client.Close()
					return
				}
				mu.Lock()
				conns = append(conns, client, up)
				mu.Unlock()
				done := make(chan struct{}, 2)
				pump := func(src, dst net.Conn, throttle bool) {
					buf := make([]byte, 4096)
					for {
						n, err := src.Read(buf)
						if n > 0 && !(id == 1 && blackholeFirst.Load()) {
							bps := int64(0)
							if throttle {
								bps = throttleBps.Load()
							}
							off := 0
							for off < n {
								step := n - off
								if bps > 0 && step > 2048 {
									step = 2048
								}
								if _, werr := dst.Write(buf[off : off+step]); werr != nil {
									done <- struct{}{}
									return
								}
								off += step
								if bps > 0 {
									d := time.Duration(step) * time.Second / time.Duration(bps)
									if d < time.Millisecond {
										d = time.Millisecond
									}
									time.Sleep(d)
								}
							}
						}
						if err != nil {
							break
						}
					}
					done <- struct{}{}
				}
				go pump(client, up, true)
				go pump(up, client, false)
				<-done
			}(c, cid)
		}
	}()
	closeFn := func() {
		_ = ln.Close()
		mu.Lock()
		list := conns
		conns = nil
		mu.Unlock()
		for _, c := range list {
			_ = c.Close()
		}
	}
	return "ws://" + ln.Addr().String() + "/ws", &blackholeFirst, &throttleBps, closeFn
}

func TestParityZombieRelayReconnectAndSlowActiveWake(t *testing.T) {
	relay := startParityRelay(t, "", false)
	targetAddr := strings.TrimPrefix(strings.TrimSuffix(relay.url, "/ws"), "ws://")
	cfg, _ := NewNamespaceConfig("parity-go-v015", "", "")
	defer func() { _ = cfg.Close() }()

	// A) Zombie-relay silent loss: conn #1 blackholed WITHOUT closing either TCP half.
	zURL, bhFirst, _, zClose := startZombieThrottleFwd(t, targetAddr)
	defer zClose()
	secA, _ := GenerateRoomSecret()
	fixedA := "000000000000000000000000000000aa"
	seedA := make([]byte, 32)
	seedB := make([]byte, 32)
	for i := range seedA {
		seedA[i] = 0x31
		seedB[i] = 0x42
	}
	idA, _ := HybridIdentityFromSeed(seedA, cfg)
	idB, _ := HybridIdentityFromSeed(seedB, cfg)
	rA, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: secA, WsURL: zURL, PeerID: fixedA, Identity: idA,
		IPPrivacy: IpPrivacyWsOnly, PingTimeout: 10 * time.Second, WakeProbeTimeout: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	rB, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: secA, WsURL: relay.url, Identity: idB, IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	var sA, sB []RoomEvent
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rB.PeerID }, 4*time.Second)
	waitEvent(t, rB.Events(), &sB, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == fixedA }, 4*time.Second)
	sA = nil
	sB = nil
	bhFirst.Store(true)
	rA.Wake()
	waitEvent(t, rB.Events(), &sB, func(e RoomEvent) bool { return e.Type == "peer_left" && e.PeerID == fixedA }, 5*time.Second)
	waitEvent(t, rB.Events(), &sB, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == fixedA }, 5*time.Second)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == rB.PeerID }, 5*time.Second)
	if err := rA.SendJSONTo(rB.PeerID, map[string]any{"dir": "a->b"}); err != nil {
		t.Fatal(err)
	}
	if err := rB.SendJSONTo(fixedA, map[string]any{"dir": "b->a"}); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, rB.Events(), &sB, func(e RoomEvent) bool { return e.Type == "message" && strings.Contains(string(e.Payload), "a->b") }, 4*time.Second)
	waitEvent(t, rA.Events(), &sA, func(e RoomEvent) bool { return e.Type == "message" && strings.Contains(string(e.Payload), "b->a") }, 4*time.Second)
	_ = rA.Close()
	_ = rB.Close()
	_ = secA.Close()

	// B) Slow active link (~125 KB/s): queueing 20 x 30 KB binary frames + Wake() must NOT drop.
	sURL, _, throttleBps, sClose := startZombieThrottleFwd(t, targetAddr)
	defer sClose()
	secB, _ := GenerateRoomSecret()
	srA, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: secB, WsURL: sURL,
		IPPrivacy: IpPrivacyWsOnly, PingTimeout: 10 * time.Second, WakeProbeTimeout: 1200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	srB, err := ConnectRoom(context.Background(), RoomOptions{
		Config: cfg, Secret: secB, WsURL: relay.url, IPPrivacy: IpPrivacyWsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	var ssA, ssB []RoomEvent
	waitEvent(t, srA.Events(), &ssA, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == srB.PeerID }, 4*time.Second)
	waitEvent(t, srB.Events(), &ssB, func(e RoomEvent) bool { return e.Type == "peer_verified" && e.PeerID == srA.PeerID }, 4*time.Second)
	throttleBps.Store(125_000)
	var dropped atomic.Bool
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		for {
			select {
			case ev, ok := <-srA.Events():
				if !ok {
					return
				}
				if ev.Type == "connection_status" && ev.Status != nil && ev.Status.State == "reconnecting" {
					dropped.Store(true)
				}
			case <-time.After(22 * time.Second):
				return
			}
		}
	}()
	for i := 0; i < 20; i++ {
		buf := make([]byte, 30_000)
		for j := range buf {
			buf[j] = byte(i)
		}
		if err := srA.SendBinaryTo(srB.PeerID, buf); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(350 * time.Millisecond)
	srA.Wake()
	seen := make(map[byte]bool)
	dl := time.Now().Add(20 * time.Second)
	for len(seen) < 20 && time.Now().Before(dl) {
		select {
		case ev := <-srB.Events():
			if ev.Type == "binary" && len(ev.Data) == 30_000 {
				seen[ev.Data[0]] = true
			}
		case <-time.After(2 * time.Second):
		}
	}
	if dropped.Load() {
		t.Fatal("Wake() must NOT drop an active slow socket")
	}
	if len(seen) != 20 {
		t.Fatalf("expected 20/20 30KB binary messages, got %d", len(seen))
	}
	_ = srA.Close()
	_ = srB.Close()
	_ = secB.Close()
	<-watchDone
}
