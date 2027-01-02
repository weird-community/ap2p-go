package ap2p

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxWSHeaderBytes  = 16384
	maxWSMessageBytes = 1048576
	wsPacePingStride  = uint64(32768)
	wsPaceWindowMax   = uint64(65536)
)

type wsPendingPing struct {
	target uint64
	isWake bool
}

type wsClient struct {
	conn              net.Conn
	br                *bufio.Reader
	wmu               sync.Mutex
	closed            atomic.Bool
	lastDataWriteNano atomic.Int64

	pmu              sync.Mutex
	pcond            *sync.Cond
	pacerStarted     bool
	pacerClosed      bool
	pongSupported    bool
	pongGraceChecked bool
	wakePingWritten  bool
	rlWaiting        bool
	rlProbeSent      bool
	rlProbePending   bool
	rlGen            uint64
	graceTimerArmed  bool
	totalDataWritten uint64
	ackedDataBytes   uint64
	lastPingTarget   uint64
	pendingPings     []wsPendingPing
	prioPings        []bool
	dataQ            []string
}

func (w *wsClient) LastDataWriteNano() int64 {
	return w.lastDataWriteNano.Load()
}

func (w *wsClient) pushPendingPingLocked(target uint64, isWake bool) {
	if len(w.pendingPings) >= 128 {
		w.pendingPings = w.pendingPings[1:]
	}
	w.pendingPings = append(w.pendingPings, wsPendingPing{target: target, isWake: isWake})
	w.lastPingTarget = target
}

func (w *wsClient) ensurePacer() {
	w.pmu.Lock()
	if w.pacerStarted {
		w.pmu.Unlock()
		return
	}
	w.pacerStarted = true
	if w.pcond == nil {
		w.pcond = sync.NewCond(&w.pmu)
	}
	w.pmu.Unlock()
	go w.pacerLoop()
}

func (w *wsClient) pacerLoop() {
	for {
		w.pmu.Lock()
		for {
			if w.pacerClosed || w.closed.Load() {
				w.pmu.Unlock()
				return
			}
			if len(w.prioPings) > 0 {
				isWake := w.prioPings[0]
				w.prioPings = w.prioPings[1:]
				if w.rlWaiting {
					w.rlProbeSent = true
					if isWake {
						w.wakePingWritten = true
					}
				} else {
					w.pushPendingPingLocked(w.totalDataWritten, isWake)
					if isWake {
						w.wakePingWritten = true
					}
				}
				w.pmu.Unlock()
				if err := w.sendFrameTracked(0x01, []byte(`{"t":"ping"}`), false); err != nil {
					_ = w.Close()
					return
				}
				w.pmu.Lock()
				continue
			}
			if w.rlProbePending {
				w.rlProbePending = false
				if w.rlWaiting {
					w.rlProbeSent = true
					gen := w.rlGen
					w.pmu.Unlock()
					if err := w.sendFrameTracked(0x01, []byte(`{"t":"ping"}`), false); err != nil {
						_ = w.Close()
						return
					}
					w.scheduleRlProbe(gen, 500*time.Millisecond)
					w.pmu.Lock()
					continue
				}
			}
			if len(w.dataQ) > 0 && !w.rlWaiting {
				inFlight := uint64(0)
				if w.totalDataWritten > w.ackedDataBytes {
					inFlight = w.totalDataWritten - w.ackedDataBytes
				}
				if inFlight < wsPaceWindowMax || (w.pongGraceChecked && !w.pongSupported) {
					msg := w.dataQ[0]
					w.dataQ[0] = ""
					w.dataQ = w.dataQ[1:]
					if len(w.dataQ) == 0 {
						w.dataQ = nil
					}
					w.pmu.Unlock()
					if err := w.sendFrameTracked(0x01, []byte(msg), true); err != nil {
						_ = w.Close()
						return
					}
					w.pmu.Lock()
					w.totalDataWritten += uint64(len(msg))
					needPace := (w.pongSupported || !w.pongGraceChecked) &&
						w.totalDataWritten >= w.lastPingTarget &&
						(w.totalDataWritten-w.lastPingTarget) >= wsPacePingStride
					if needPace {
						w.pushPendingPingLocked(w.totalDataWritten, false)
					}
					w.pmu.Unlock()
					if needPace {
						if err := w.sendFrameTracked(0x01, []byte(`{"t":"ping"}`), false); err != nil {
							_ = w.Close()
							return
						}
					}
					w.pmu.Lock()
					continue
				}
				if !w.pongSupported && !w.pongGraceChecked && !w.graceTimerArmed {
					w.graceTimerArmed = true
					time.AfterFunc(40*time.Millisecond, func() {
						w.pmu.Lock()
						w.pongGraceChecked = true
						if w.pcond != nil {
							w.pcond.Broadcast()
						}
						w.pmu.Unlock()
					})
				}
			}
			w.pcond.Wait()
		}
	}
}

func (w *wsClient) EnqueueData(text string) error {
	if w.closed.Load() {
		return errors.New("ws closed")
	}
	w.ensurePacer()
	w.pmu.Lock()
	if w.pacerClosed || w.closed.Load() {
		w.pmu.Unlock()
		return errors.New("ws closed")
	}
	if len(w.dataQ) >= 4096 {
		w.pmu.Unlock()
		return errors.New("ws outbound queue full")
	}
	w.dataQ = append(w.dataQ, text)
	w.pcond.Signal()
	w.pmu.Unlock()
	return nil
}

func (w *wsClient) EnqueuePing(isWake bool) error {
	if w.closed.Load() {
		return errors.New("ws closed")
	}
	w.ensurePacer()
	w.pmu.Lock()
	if w.pacerClosed || w.closed.Load() {
		w.pmu.Unlock()
		return errors.New("ws closed")
	}
	if len(w.prioPings) < 64 {
		w.prioPings = append(w.prioPings, isWake)
		w.pcond.Signal()
	}
	w.pmu.Unlock()
	return nil
}

func (w *wsClient) scheduleRlProbe(gen uint64, delay time.Duration) {
	time.AfterFunc(delay, func() {
		w.pmu.Lock()
		if !w.pacerClosed && !w.closed.Load() && w.rlWaiting && w.rlGen == gen {
			w.rlProbePending = true
			if w.pcond != nil {
				w.pcond.Broadcast()
			}
		}
		w.pmu.Unlock()
	})
}

func (w *wsClient) OnPong() bool {
	w.pmu.Lock()
	wasPong := w.pongSupported
	w.pongSupported = true
	if !wasPong && w.pongGraceChecked {
		w.pendingPings = nil
		w.ackedDataBytes = w.totalDataWritten
		w.lastPingTarget = w.totalDataWritten
	}
	satisfiedWake := false
	if w.rlWaiting {
		satisfiedWake = w.wakePingWritten || w.rlProbeSent
		w.wakePingWritten = false
		if w.rlProbeSent {
			w.rlWaiting = false
			w.rlProbeSent = false
			w.rlProbePending = false
			w.rlGen++
			w.pendingPings = nil
			w.ackedDataBytes = w.totalDataWritten
			w.lastPingTarget = w.totalDataWritten
		}
	} else {
		if len(w.pendingPings) > 0 {
			p := w.pendingPings[0]
			w.pendingPings = w.pendingPings[1:]
			if p.target > w.ackedDataBytes {
				w.ackedDataBytes = p.target
			}
			satisfiedWake = p.isWake || w.wakePingWritten
		} else {
			w.ackedDataBytes = w.totalDataWritten
			satisfiedWake = true
		}
		w.wakePingWritten = false
	}
	if w.pcond != nil {
		w.pcond.Broadcast()
	}
	w.pmu.Unlock()
	return satisfiedWake
}

func (w *wsClient) OnRateLimited() {
	w.pmu.Lock()
	w.pongSupported = true
	w.pendingPings = nil
	w.ackedDataBytes = w.totalDataWritten
	w.lastPingTarget = w.totalDataWritten
	startProbe := false
	gen := uint64(0)
	if !w.rlWaiting {
		w.rlWaiting = true
		w.rlProbeSent = false
		w.rlProbePending = false
		w.rlGen++
		gen = w.rlGen
		startProbe = true
	}
	if w.pcond != nil {
		w.pcond.Broadcast()
	}
	w.pmu.Unlock()
	if startProbe {
		w.scheduleRlProbe(gen, 250*time.Millisecond)
	}
}

func (w *wsClient) ProgressSnapshot() (bool, uint64) {
	w.pmu.Lock()
	defer w.pmu.Unlock()
	if w.pongSupported {
		return true, w.ackedDataBytes
	}
	v := w.lastDataWriteNano.Load()
	if v < 0 {
		v = 0
	}
	return false, uint64(v)
}

func (w *wsClient) FlushAndClose(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for !w.closed.Load() && time.Now().Before(deadline) {
		w.pmu.Lock()
		empty := len(w.dataQ) == 0 && len(w.prioPings) == 0
		w.pmu.Unlock()
		if empty {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = w.SendPriorityPing(`{"t":"leave"}`)
	return w.Close()
}

func wsAcceptKey(clientKey string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(clientKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func readLineLimited(br *bufio.Reader, remaining *int) (string, error) {
	if *remaining <= 0 {
		return "", errors.New("WebSocket upgrade header too large")
	}
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		*remaining--
		if b == '\n' {
			return string(buf), nil
		}
		if *remaining <= 0 {
			return "", errors.New("WebSocket upgrade header too large")
		}
	}
}

func headerContainsToken(val, token string) bool {
	for _, part := range strings.Split(val, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func dialWS(ctx context.Context, rawURL, hostHeader, originHeader string, proxy *ProxyConfig) (*wsClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	var isTLS bool
	switch scheme {
	case "wss":
		isTLS = true
	case "ws":
		isTLS = false
	default:
		return nil, fmt.Errorf("unsupported WebSocket scheme: %s", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if isTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	hostHdr := u.Host
	if hostHeader != "" {
		hostHdr = hostHeader
	}
	if err := validateNoCtl(path, "WebSocket path"); err != nil {
		return nil, err
	}
	if err := validateNoCtl(hostHdr, "WebSocket Host header"); err != nil {
		return nil, err
	}
	if err := validateNoCtl(originHeader, "WebSocket Origin header"); err != nil {
		return nil, err
	}

	conn, err := dialWithProxy(ctx, net.JoinHostPort(host, port), proxy)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(proxyHandshakeTimeout))
	if isTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes[:])
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&sb, "Host: %s\r\n", hostHdr)
	sb.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", key)
	if originHeader != "" {
		fmt.Fprintf(&sb, "Origin: %s\r\n", originHeader)
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	remaining := maxWSHeaderBytes
	statusLine, err := readLineLimited(br, &remaining)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	parts := strings.Fields(statusLine)
	if len(parts) < 2 || parts[1] != "101" {
		_ = conn.Close()
		return nil, fmt.Errorf("WebSocket upgrade rejected: %s", strings.TrimSpace(statusLine))
	}
	var gotUpgrade, gotConn, gotAccept bool
	expectedAccept := wsAcceptKey(key)
	for {
		line, err := readLineLimited(br, &remaining)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			kn := strings.TrimSpace(k)
			vv := strings.TrimSpace(v)
			switch {
			case strings.EqualFold(kn, "Upgrade"):
				gotUpgrade = headerContainsToken(vv, "websocket")
			case strings.EqualFold(kn, "Connection"):
				gotConn = headerContainsToken(vv, "upgrade")
			case strings.EqualFold(kn, "Sec-WebSocket-Accept"):
				gotAccept = vv == expectedAccept
			}
		}
	}
	if !gotUpgrade || !gotConn || !gotAccept {
		_ = conn.Close()
		return nil, errors.New("WebSocket upgrade response missing valid Upgrade/Connection/Sec-WebSocket-Accept")
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsClient{conn: conn, br: br}, nil
}

func (w *wsClient) sendFrame(opcode byte, payload []byte) error {
	return w.sendFrameTracked(opcode, payload, false)
}

func (w *wsClient) sendFrameTracked(opcode byte, payload []byte, isData bool) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed.Load() {
		return errors.New("ws closed")
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	n := len(payload)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode)
	if n < 126 {
		hdr = append(hdr, 0x80|byte(n))
	} else if n <= 0xffff {
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	} else {
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr = append(hdr, mask[:]...)
	frame := make([]byte, len(hdr)+n)
	copy(frame, hdr)
	for i := 0; i < n; i++ {
		frame[len(hdr)+i] = payload[i] ^ mask[i&3]
	}
	const chunkBytes = 16384
	for off := 0; off < len(frame); {
		end := off + chunkBytes
		if end > len(frame) {
			end = len(frame)
		}
		_ = w.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		written, err := w.conn.Write(frame[off:end])
		if written > 0 && isData {
			w.lastDataWriteNano.Store(time.Now().UnixNano())
		}
		if err != nil {
			return err
		}
		off += written
	}
	return nil
}

func (w *wsClient) SendText(text string) error {
	return w.sendFrameTracked(0x01, []byte(text), true)
}

func (w *wsClient) SendPriorityPing(text string) error {
	return w.sendFrameTracked(0x01, []byte(text), false)
}

func (w *wsClient) ReadText() (string, error) {
	var assembled []byte
	var asmOpcode byte
	assembling := false
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return "", err
		}
		if hdr[0]&0x70 != 0 {
			return "", errors.New("WebSocket RSV bits must be zero")
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		if masked {
			return "", errors.New("WebSocket server frame must not be masked")
		}
		length := uint64(hdr[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return "", err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return "", err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		if opcode >= 0x08 && (!fin || length > 125) {
			return "", errors.New("invalid WebSocket control frame")
		}
		if length > maxWSMessageBytes {
			return "", errors.New("WebSocket frame too large")
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return "", err
			}
		}
		switch opcode {
		case 0x08:
			return "", io.EOF
		case 0x09:
			_ = w.sendFrame(0x0A, payload)
		case 0x0A:
			continue
		case 0x01, 0x02:
			if assembling {
				return "", errors.New("unexpected WebSocket data frame during fragmentation")
			}
			if fin {
				if opcode == 0x01 {
					return string(payload), nil
				}
				continue
			}
			assembling = true
			asmOpcode = opcode
			assembled = append(assembled[:0], payload...)
		case 0x00:
			if !assembling {
				return "", errors.New("unexpected WebSocket continuation frame")
			}
			if uint64(len(assembled))+uint64(len(payload)) > maxWSMessageBytes {
				return "", errors.New("WebSocket assembled message too large")
			}
			assembled = append(assembled, payload...)
			if fin {
				assembling = false
				if asmOpcode == 0x01 {
					return string(assembled), nil
				}
				assembled = nil
			}
		default:
			return "", fmt.Errorf("unsupported WebSocket opcode: 0x%x", opcode)
		}
	}
}

func (w *wsClient) Close() error {
	if !w.closed.CompareAndSwap(false, true) {
		return nil
	}
	w.pmu.Lock()
	w.pacerClosed = true
	w.dataQ = nil
	w.prioPings = nil
	if w.pcond != nil {
		w.pcond.Broadcast()
	}
	w.pmu.Unlock()
	return w.conn.Close()
}
