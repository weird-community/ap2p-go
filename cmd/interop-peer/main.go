package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	ap2p "github.com/weird-community/ap2p-go"
)

const dtlsFP = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"

func arg(name string) string {
	flag := "--" + name
	for i := 1; i+1 < len(os.Args); i++ {
		if os.Args[i] == flag {
			return os.Args[i+1]
		}
	}
	fmt.Fprintf(os.Stderr, "missing flag %s\n", flag)
	os.Exit(2)
	return ""
}

func binPayload() []byte {
	out := make([]byte, 512)
	for i := range out {
		out[i] = byte((i*17 + 0x42) & 0xff)
	}
	return out
}

func chunkPayload() []byte {
	out := make([]byte, 70_000)
	for i := range out {
		out[i] = byte((i*37 + 13) & 0xff)
	}
	return out
}

type tcpDcStats struct {
	mu           sync.Mutex
	textFrames   int
	binaryFrames int
	dcOpen       bool
	peerVerified bool
	bundleSent   bool
	onReady      func()
}

func (s *tcpDcStats) markOpen() {
	s.mu.Lock()
	s.dcOpen = true
	var cb func()
	if s.peerVerified && !s.bundleSent {
		s.bundleSent = true
		cb = s.onReady
	}
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (s *tcpDcStats) markPeerVerified() {
	s.mu.Lock()
	s.peerVerified = true
	var cb func()
	if s.dcOpen && !s.bundleSent {
		s.bundleSent = true
		cb = s.onReady
	}
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (s *tcpDcStats) setOnReady(cb func()) {
	s.mu.Lock()
	s.onReady = cb
	fire := s.dcOpen && s.peerVerified && !s.bundleSent
	if fire {
		s.bundleSent = true
	}
	s.mu.Unlock()
	if fire {
		cb()
	}
}

func (s *tcpDcStats) snapshot() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.textFrames, s.binaryFrames
}

type tcpDcAdapter struct {
	cbs    ap2p.RtcCallbacks
	stats  *tcpDcStats
	mu     sync.Mutex
	conn   net.Conn
	ln     net.Listener
	closed bool
}

func makeSDP(role string, port int) string {
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\nc=IN IP4 192.0.2.10\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 %s\r\na=setup:%s\r\na=mid:0\r\na=sctp-port:%d\r\n", dtlsFP, role, port)
}

func ptrStr(s string) *string { return &s }
func ptrU32(v uint32) *uint32 { return &v }

func (a *tcpDcAdapter) CreateOffer() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	a.mu.Lock()
	a.ln = ln
	a.mu.Unlock()
	go func() {
		conn, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			return
		}
		a.attach(conn)
	}()
	a.cbs.OnLocalOffer(makeSDP("actpass", port))
	a.cbs.OnLocalIceCandidate(&ap2p.IceCandidatePayload{
		Candidate: "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host", SdpMid: ptrStr("0"), SdpMLineIndex: ptrU32(0),
	})
	a.cbs.OnLocalIceCandidate(&ap2p.IceCandidatePayload{
		Candidate: "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54321", SdpMid: ptrStr("0"), SdpMLineIndex: ptrU32(0),
	})
}

func (a *tcpDcAdapter) CreateAnswer(remoteSdp string) {
	if strings.Contains(remoteSdp, "192.0.2.10") || !strings.Contains(remoteSdp, "c=IN IP4 0.0.0.0") {
		fmt.Fprintf(os.Stderr, "FAIL: leaked IP in remote offer SDP: %s\n", remoteSdp)
		os.Exit(1)
	}
	var port int
	for _, line := range strings.Split(remoteSdp, "\r\n") {
		if strings.HasPrefix(line, "a=sctp-port:") {
			_, _ = fmt.Sscanf(line, "a=sctp-port:%d", &port)
		}
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		panic(err)
	}
	a.cbs.OnLocalAnswer(makeSDP("active", port))
	a.cbs.OnLocalIceCandidate(&ap2p.IceCandidatePayload{
		Candidate: "candidate:1 1 udp 2122260223 192.0.2.10 54322 typ host", SdpMid: ptrStr("0"), SdpMLineIndex: ptrU32(0),
	})
	a.cbs.OnLocalIceCandidate(&ap2p.IceCandidatePayload{
		Candidate: "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54322", SdpMid: ptrStr("0"), SdpMLineIndex: ptrU32(0),
	})
	a.attach(conn)
}

func (a *tcpDcAdapter) SetRemoteAnswer(remoteSdp string) {
	if strings.Contains(remoteSdp, "192.0.2.10") || !strings.Contains(remoteSdp, "c=IN IP4 0.0.0.0") {
		fmt.Fprintf(os.Stderr, "FAIL: leaked IP in remote answer SDP\n")
		os.Exit(1)
	}
}

func (a *tcpDcAdapter) AddIceCandidate(c *ap2p.IceCandidatePayload) {
	if c != nil && (strings.Contains(c.Candidate, "192.0.2.10") || strings.Contains(c.Candidate, "typ host")) {
		fmt.Fprintf(os.Stderr, "FAIL: unscrubbed ICE candidate: %s\n", c.Candidate)
		os.Exit(1)
	}
}

func (a *tcpDcAdapter) attach(conn net.Conn) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		_ = conn.Close()
		return
	}
	a.conn = conn
	a.mu.Unlock()
	// Fire OnDcOpen BEFORE starting read loop.
	a.cbs.OnDcOpen()
	a.stats.markOpen()
	go a.readLoop(conn)
}

func (a *tcpDcAdapter) readLoop(conn net.Conn) {
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			break
		}
		kind := hdr[0]
		ln := binary.BigEndian.Uint32(hdr[1:5])
		payload := make([]byte, ln)
		if _, err := io.ReadFull(conn, payload); err != nil {
			break
		}
		a.stats.mu.Lock()
		if kind == 0 {
			a.stats.textFrames++
		} else {
			a.stats.binaryFrames++
		}
		a.stats.mu.Unlock()
		if kind == 0 {
			a.cbs.OnDcText(string(payload))
		} else {
			a.cbs.OnDcBinary(payload)
		}
	}
	a.cbs.OnDcClosed()
}

func (a *tcpDcAdapter) writeFrame(kind byte, payload []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.conn == nil {
		return
	}
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	buf := make([]byte, 5+len(payload))
	copy(buf[:5], hdr[:])
	copy(buf[5:], payload)
	_, _ = a.conn.Write(buf)
}

func (a *tcpDcAdapter) SendText(text string)   { a.writeFrame(0, []byte(text)) }
func (a *tcpDcAdapter) SendBinary(data []byte) { a.writeFrame(1, data) }

func (a *tcpDcAdapter) Close() {
	a.mu.Lock()
	a.closed = true
	c := a.conn
	l := a.ln
	a.conn = nil
	a.ln = nil
	a.mu.Unlock()
	if c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = c.Close()
	}
	if l != nil {
		_ = l.Close()
	}
}

func main() {
	role := arg("role")
	url := strings.TrimRight(arg("url"), "/")
	host := arg("host")
	namespace := arg("namespace")
	channelLabel := arg("channel-label")
	secretB64 := arg("secret")
	outFile := arg("out")
	label := arg("label")

	cfg, err := ap2p.NewNamespaceConfig(namespace, channelLabel, "")
	if err != nil {
		panic(err)
	}
	secret, err := ap2p.RoomSecretFromBase64Url(secretB64)
	if err != nil {
		panic(err)
	}
	ident, err := ap2p.GenerateHybridIdentity(cfg)
	if err != nil {
		panic(err)
	}
	myFp, err := ident.Fingerprint()
	if err != nil {
		panic(err)
	}
	myBundle, err := ap2p.GeneratePrivateBundle()
	if err != nil {
		panic(err)
	}
	myBid, err := myBundle.SignWithIdentity(ident, cfg)
	if err != nil {
		panic(err)
	}
	myPubB64, err := myBundle.PublicBundleBase64Url(myBid)
	if err != nil {
		panic(err)
	}

	stats := &tcpDcStats{}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	wsURL := strings.Replace(strings.Replace(url, "http://", "ws://", 1), "https://", "wss://", 1) + "/ws"
	room, err := ap2p.ConnectRoom(ctx, ap2p.RoomOptions{
		WsURL:          wsURL,
		Config:         cfg,
		Secret:         secret,
		Identity:       ident,
		IPPrivacy:      ap2p.IpPrivacyTrustedDirect,
		HasTurnServers: true,
		HostHeader:     host,
		RtcFactory: func(_, _ string, _, _ bool, cbs ap2p.RtcCallbacks) ap2p.RtcPeerAdapter {
			return &tcpDcAdapter{cbs: cbs, stats: stats}
		},
	})
	if err != nil {
		panic(err)
	}
	mbx, err := ap2p.NewMailboxClient(ap2p.MailboxOptions{
		BaseURL:    url,
		Config:     cfg,
		Secret:     secret,
		Rotation:   ap2p.MailboxRotation{Mode: "daily_utc", LookbackDays: 1},
		HostHeader: host,
	})
	if err != nil {
		panic(err)
	}
	sessionCtx := "interop-session/v1"

	if role == "sender" {
		var peerFp *ap2p.Fingerprint
		var sess *ap2p.Session
		safety := ""
		sentData := false
		for {
			select {
			case <-ctx.Done():
				fmt.Fprintln(os.Stderr, "FAIL: sender timeout")
				os.Exit(1)
			case ev := <-room.Events():
				switch ev.Type {
				case "peer_verified":
					peerFp = ev.Identity
				case "message":
					var p map[string]any
					if json.Unmarshal(ev.Payload, &p) != nil {
						continue
					}
					switch p["t"] {
					case "bundle":
						pbJSON, ok := ap2p.ParsePublicBundleBase64Url(p["b"].(string))
						if !ok {
							panic("bad bundle")
						}
						if !sentData {
							sentData = true
							if _, err := mbx.DepositJSON(ctx, map[string]any{"kind_tag": "mailbox", "from": label}); err != nil {
								panic(err)
							}
							room.SendJSON(map[string]any{"t": "msg", "from": label})
							room.SendBinary(binPayload())
							room.SendBinary(chunkPayload())
						}
						s, err := ap2p.BeginSession(cfg, myBundle, pbJSON, sessionCtx, myBid)
						if err != nil {
							panic(err)
						}
						s1, err := s.Seal([]byte("pq-start-"+label), pbJSON, sessionCtx)
						if err != nil {
							panic(err)
						}
						safety, err = s.SafetyNumber()
						if err != nil {
							panic(err)
						}
						sess = s
						room.SendJSON(map[string]any{"t": "s1", "env": base64.StdEncoding.EncodeToString(s1)})
					case "s2":
						env, err := base64.StdEncoding.DecodeString(p["env"].(string))
						if err != nil {
							panic(err)
						}
						out, err := sess.Open(env)
						if err != nil || out.Status != "opened" || !strings.HasPrefix(string(out.Plaintext), "pq-reply-") {
							panic("bad s2")
						}
						tf, bf := stats.snapshot()
						report, _ := json.MarshalIndent(map[string]any{
							"role": "sender", "label": label,
							"self_fp_hex": myFp.Hex, "self_fp_emoji": myFp.Emoji,
							"peer_fp_hex": peerFp.Hex, "peer_fp_emoji": peerFp.Emoji,
							"safety_number": safety, "dc_text_frames": tf, "dc_binary_frames": bf,
						}, "", "  ")
						if err := os.WriteFile(outFile, report, 0o600); err != nil {
							panic(err)
						}
						_ = room.Close()
						return
					}
				}
			}
		}
	} else {
		var peerFp *ap2p.Fingerprint
		gotMsg, gotBin, gotChunk, gotMbx, gotS1 := false, false, false, false, false
		safety := ""
		wantBin := binPayload()
		wantChunk := chunkPayload()
		stats.setOnReady(func() {
			go room.SendJSON(map[string]any{"t": "bundle", "b": myPubB64})
		})
		for !(gotMsg && gotBin && gotChunk && gotMbx && gotS1) {
			select {
			case <-ctx.Done():
				fmt.Fprintln(os.Stderr, "FAIL: receiver timeout")
				os.Exit(1)
			case ev := <-room.Events():
				switch ev.Type {
				case "peer_verified":
					peerFp = ev.Identity
					stats.markPeerVerified()
				case "message":
					var p map[string]any
					if json.Unmarshal(ev.Payload, &p) != nil {
						continue
					}
					switch p["t"] {
					case "msg":
						gotMsg = true
						for i := 0; i < 20; i++ {
							polled, err := mbx.Poll(ctx)
							if err != nil {
								panic(err)
							}
							for _, raw := range polled {
								var m map[string]any
								if json.Unmarshal(raw, &m) == nil {
									if pl, ok := m["payload"].(map[string]any); ok && pl["kind_tag"] == "mailbox" {
										gotMbx = true
									}
								}
							}
							if gotMbx {
								break
							}
							time.Sleep(100 * time.Millisecond)
						}
						if !gotMbx {
							panic("missing mailbox deposit")
						}
					case "s1":
						env, err := base64.StdEncoding.DecodeString(p["env"].(string))
						if err != nil {
							panic(err)
						}
						rs, pt, err := ap2p.AcceptSession(cfg, myBundle, env, sessionCtx, myBid)
						if err != nil || rs == nil || !strings.HasPrefix(string(pt), "pq-start-") {
							panic("failed accept s1")
						}
						safety, err = rs.SafetyNumber()
						if err != nil {
							panic(err)
						}
						if err := rs.PrepareResponderTurn(); err != nil {
							panic(err)
						}
						s2, err := rs.Seal([]byte("pq-reply-"+label), "", "")
						if err != nil {
							panic(err)
						}
						room.SendJSON(map[string]any{"t": "s2", "env": base64.StdEncoding.EncodeToString(s2)})
						gotS1 = true
					}
				case "binary":
					if len(ev.Data) == len(wantBin) {
						if !bytes.Equal(ev.Data, wantBin) {
							panic("bin mismatch")
						}
						gotBin = true
					} else if len(ev.Data) == len(wantChunk) {
						if !bytes.Equal(ev.Data, wantChunk) {
							panic("chunk mismatch")
						}
						gotChunk = true
					} else {
						panic(fmt.Sprintf("unexpected bin len %d", len(ev.Data)))
					}
				}
			}
		}
		tf, bf := stats.snapshot()
		report, _ := json.MarshalIndent(map[string]any{
			"role": "receiver", "label": label,
			"self_fp_hex": myFp.Hex, "self_fp_emoji": myFp.Emoji,
			"peer_fp_hex": peerFp.Hex, "peer_fp_emoji": peerFp.Emoji,
			"safety_number": safety, "dc_text_frames": tf, "dc_binary_frames": bf,
		}, "", "  ")
		if err := os.WriteFile(outFile, report, 0o600); err != nil {
			panic(err)
		}
		waitTimer := time.NewTimer(500 * time.Millisecond)
	waitLoop:
		for {
			select {
			case <-waitTimer.C:
				break waitLoop
			case wev, ok := <-room.Events():
				if !ok || wev.Type == "peer_left" || wev.Type == "ws_closed" {
					break waitLoop
				}
			}
		}
		waitTimer.Stop()
		_ = room.Close()
	}
}
