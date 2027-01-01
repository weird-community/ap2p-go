package ap2p

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/weird-community/ap2p-go/internal/wasm"
)

func TestRedactedAndDispose(t *testing.T) {
	cfg, err := NewNamespaceConfig("org.example.go/v1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	sec, err := GenerateRoomSecret()
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateHybridIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := GeneratePrivateBundle()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sec.String(), fmt.Sprintf("%#v", sec), id.String(), b.String()} {
		if s != "<redacted>" {
			t.Fatalf("expected <redacted>, got %q", s)
		}
	}
	_ = sec.Close()
	if _, err := sec.ToBase64Url(); err != ErrDisposed {
		t.Fatalf("expected ErrDisposed, got %v", err)
	}
}

func TestKeyfileCustody0600AndAntiRollback(t *testing.T) {
	cfg, _ := NewNamespaceConfig("org.example.go-cust/v1", "", "acme-go")
	aB, _ := GeneratePrivateBundle()
	bB, _ := GeneratePrivateBundle()
	bPub, _ := bB.PublicBundleJSON("")
	alice, _ := BeginSession(cfg, aB, bPub, "ctx", "")

	parentDir := t.TempDir()
	dir := filepath.Join(parentDir, "custody")
	kc, err := OpenKeyfileCustody(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Permissive 0755 custody directory must be rejected.
	badDir := filepath.Join(parentDir, "bad-dir")
	if err := os.Mkdir(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badDir, 0o755)
	if _, err := OpenKeyfileCustody(badDir, cfg); err == nil {
		t.Fatal("expected permissive directory rejection")
	}
	g, _ := NewSealedStateGuard()
	if _, err := kc.SealAndSave("s1", alice, g, []byte("m1"), bPub, "ctx"); err != nil {
		t.Fatal(err)
	}
	sPath := filepath.Join(dir, sha256Hex("s1")+".sealed")
	gen1, _ := os.ReadFile(sPath)
	if _, err := kc.SealAndSave("s1", alice, g, []byte("m2"), bPub, "ctx"); err != nil {
		t.Fatal(err)
	}
	gen, _, _ := g.LastGeneration()
	tok, _ := g.LastSaveToken()
	latest, _ := NewSealedStateGuardWithExpected(gen, tok)
	_ = os.WriteFile(sPath, gen1, 0o600)
	if _, _, err := kc.LoadSession("s1", latest); err == nil {
		t.Fatal("expected rollback rejection")
	}
	keyPath := filepath.Join(dir, sha256Hex("acme-go")+".key")
	info, _ := os.Stat(keyPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 keyfile, got %#o", info.Mode().Perm())
	}
	_ = os.Chmod(keyPath, 0o644)
	if _, err := OpenKeyfileCustody(dir, cfg); err == nil {
		t.Fatal("expected permissive mode rejection")
	}
	// Traversal session id stays strictly inside custody dir.
	gTrav, _ := NewSealedStateGuard()
	if _, err := kc.SaveSession("../escape", alice, gTrav); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.sealed")); err == nil {
		t.Fatal("path traversal escaped custody directory")
	}
}

func TestSocks5Atyp03Proxy(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = targetLn.Close() }()
	tPort := targetLn.Addr().(*net.TCPAddr).Port
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		body := `{"seq":"1"}`
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyLn.Close() }()
	pPort := proxyLn.Addr().(*net.TCPAddr).Port
	sawAtyp03 := make(chan bool, 1)
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		greet := make([]byte, 3)
		_, _ = io.ReadFull(c, greet)
		_, _ = c.Write([]byte{0x05, 0x00})
		hdr := make([]byte, 4)
		_, _ = io.ReadFull(c, hdr)
		saw := hdr[3] == 0x03
		if saw {
			l := make([]byte, 1)
			_, _ = io.ReadFull(c, l)
			_, _ = io.CopyN(io.Discard, c, int64(l[0])+2)
		}
		sawAtyp03 <- saw
		up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tPort))
		if err != nil {
			return
		}
		defer func() { _ = up.Close() }()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(up, c) }()
		_, _ = io.Copy(c, up)
	}()

	cfg, _ := NewNamespaceConfig("org.example.go-proxy/v1", "", "")
	sec, _ := GenerateRoomSecret()
	mbx, err := NewMailboxClient(MailboxOptions{
		BaseURL: fmt.Sprintf("http://hidden.example.invalid:%d", tPort),
		Config:  cfg,
		Secret:  sec,
		Token:   "preset",
		Proxy:   &ProxyConfig{URL: fmt.Sprintf("socks5://127.0.0.1:%d", pPort)},
	})
	if err != nil {
		t.Fatal(err)
	}
	seq, err := mbx.DepositJSON(context.Background(), map[string]any{"via": "socks5"})
	if err != nil || seq != "1" {
		t.Fatalf("deposit failed: seq=%q err=%v", seq, err)
	}
	if !<-sawAtyp03 {
		t.Fatal("expected SOCKS5 ATYP=0x03 domain framing")
	}
}

func TestTransportAndCustodyHardeningGo(t *testing.T) {
	// Proxy requires IpPrivacyWsOnly unless AllowProxyWithRtc is explicitly true.
	cfg, _ := NewNamespaceConfig("org.example.go-reg/v1", "", "")
	sec, _ := GenerateRoomSecret()
	id, _ := GenerateHybridIdentity(cfg)
	_, err := ConnectRoom(context.Background(), RoomOptions{
		WsURL:    "ws://127.0.0.1:1/ws",
		Config:   cfg,
		Secret:   sec,
		Identity: id,
		Proxy:    &ProxyConfig{URL: "socks5://127.0.0.1:9050"},
	})
	if err == nil || !strings.Contains(err.Error(), "IpPrivacyWsOnly") {
		t.Fatalf("expected proxy fail-closed error, got %v", err)
	}
	// Identity not consumed on validation failure.
	if _, err := id.Fingerprint(); err != nil {
		t.Fatalf("identity unexpectedly consumed: %v", err)
	}

	// Unknown WS scheme rejected instead of silent plaintext.
	if _, err := dialWS(context.Background(), "ftp://example.invalid/ws", "", "", nil); err == nil {
		t.Fatal("expected unsupported scheme error")
	}

	// Server-masked WS frame rejected.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	go func() {
		_, _ = c2.Write([]byte{0x81, 0x80, 0, 0, 0, 0})
	}()
	wc := &wsClient{conn: c1, br: bufio.NewReader(c1)}
	if _, err := wc.ReadText(); err == nil {
		t.Fatal("expected masked server frame rejection")
	}

	// Empty proxy URL fails closed instead of dialing direct.
	if _, err := dialWithProxy(context.Background(), "127.0.0.1:1", &ProxyConfig{URL: ""}); err == nil {
		t.Fatal("expected empty proxy URL error")
	}
	if _, err := ConnectRoom(context.Background(), RoomOptions{
		WsURL:  "ws://127.0.0.1:1/ws",
		Config: cfg,
		Secret: sec,
		Proxy:  &ProxyConfig{URL: "   "},
	}); err == nil {
		t.Fatal("expected empty proxy URL error from ConnectRoom")
	}

	// Non-object or trailing-garbage LimitsJSON must return an error instead of panicking.
	for _, bad := range []string{"null", `{"max_unverified_peers":4} junk`} {
		if _, err := ConnectRoom(context.Background(), RoomOptions{
			WsURL:        "ws://127.0.0.1:1/ws",
			Config:       cfg,
			Secret:       sec,
			LimitsJSON:   bad,
			CoverTraffic: &CoverTrafficOptions{IntervalMs: 500},
		}); err == nil || !strings.Contains(err.Error(), "JSON object") {
			t.Fatalf("expected non-object limits_json error for %q, got %v", bad, err)
		}
	}
}

func TestWasmResetInvalidatesStaleHandles(t *testing.T) {
	oldSecret, err := GenerateRoomSecret()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := wasm.Default()
	if err != nil {
		t.Fatal(err)
	}
	eng.ResetForTest()

	newSecret, err := GenerateRoomSecret()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = newSecret.Close() }()

	if _, err := oldSecret.ToBase64Url(); err == nil {
		t.Fatal("expected stale handle error after wasm engine reset, got aliasing success")
	}
	if _, err := newSecret.ToBase64Url(); err != nil {
		t.Fatalf("new handle after reset failed: %v", err)
	}
}
