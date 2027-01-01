package ap2p

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const proxyHandshakeTimeout = 30 * time.Second

func validateNoCtl(s, label string) error {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return fmt.Errorf("%s contains forbidden control character", label)
		}
	}
	return nil
}

// ProxyConfig configures optional SOCKS5 (ATYP=0x03) or HTTP CONNECT tunneling.
type ProxyConfig struct {
	URL string
}

func (p ProxyConfig) String() string   { return "ProxyConfig{<redacted>}" }
func (p ProxyConfig) GoString() string { return p.String() }

func dialWithProxy(ctx context.Context, addr string, proxy *ProxyConfig) (net.Conn, error) {
	d := net.Dialer{Timeout: proxyHandshakeTimeout}
	if proxy == nil {
		return d.DialContext(ctx, "tcp", addr)
	}
	if strings.TrimSpace(proxy.URL) == "" {
		return nil, errors.New("proxy URL must not be empty")
	}
	pu, err := url.Parse(proxy.URL)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if err := validateNoCtl(host, "target host"); err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port: %q", portStr)
	}
	pHost := pu.Hostname()
	if pHost == "" {
		return nil, errors.New("proxy URL missing host")
	}
	if err := validateNoCtl(pHost, "proxy host"); err != nil {
		return nil, err
	}
	pPort := pu.Port()
	scheme := strings.ToLower(pu.Scheme)
	if pPort == "" {
		switch scheme {
		case "socks5", "socks5h":
			pPort = "1080"
		case "http":
			pPort = "8080"
		default:
			return nil, fmt.Errorf("unsupported proxy scheme: %s", scheme)
		}
	} else {
		pp, err := strconv.Atoi(pPort)
		if err != nil || pp < 1 || pp > 65535 {
			return nil, fmt.Errorf("invalid proxy port: %q", pPort)
		}
	}
	var user, pass string
	hasAuth := false
	if pu.User != nil {
		user = pu.User.Username()
		pass, _ = pu.User.Password()
		hasAuth = user != ""
		if err := validateNoCtl(user, "proxy username"); err != nil {
			return nil, err
		}
		if err := validateNoCtl(pass, "proxy password"); err != nil {
			return nil, err
		}
	}

	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(pHost, pPort))
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(proxyHandshakeTimeout))
	switch scheme {
	case "socks5", "socks5h":
		if err := socks5Handshake(conn, host, uint16(port), hasAuth, user, pass); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http":
		if err := httpConnectHandshake(conn, host, uint16(port), hasAuth, user, pass); err != nil {
			_ = conn.Close()
			return nil, err
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported proxy scheme: %s", scheme)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5Handshake(conn net.Conn, host string, port uint16, hasAuth bool, user, pass string) error {
	if hasAuth {
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("SOCKS5 credentials exceed 255 bytes")
		}
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		return err
	}
	if greet[0] != 0x05 {
		return fmt.Errorf("invalid SOCKS5 greeting version: %d", greet[0])
	}
	switch greet[1] {
	case 0x00:
	case 0x02:
		if !hasAuth {
			return errors.New("SOCKS5 proxy requires username/password auth")
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, []byte(user)...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, []byte(pass)...)
		if _, err := conn.Write(authReq); err != nil {
			return err
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			return err
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			return errors.New("SOCKS5 username/password authentication failed")
		}
	default:
		return fmt.Errorf("SOCKS5 rejected auth methods: %v", greet)
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	bare := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(bare); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(bare) == 0 || len(bare) > 255 {
			return errors.New("SOCKS5 hostname length must be 1..255")
		}
		req = append(req, 0x03, byte(len(bare))) // ATYP = 0x03 domain name
		req = append(req, []byte(bare)...)
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], port)
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("SOCKS5 connect failed: %d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		_, err := io.CopyN(io.Discard, conn, 6)
		return err
	case 0x04:
		_, err := io.CopyN(io.Discard, conn, 18)
		return err
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		_, err := io.CopyN(io.Discard, conn, int64(l[0])+2)
		return err
	default:
		return fmt.Errorf("SOCKS5 unknown ATYP: %d", hdr[3])
	}
}

func httpConnectHandshake(conn net.Conn, host string, port uint16, hasAuth bool, user, pass string) error {
	target := net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), strconv.Itoa(int(port)))
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if hasAuth {
		tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", tok)
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return err
	}
	r := bufio.NewReader(io.LimitReader(conn, 16384))
	statusLine, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	parts := strings.Fields(statusLine)
	if len(parts) < 2 {
		return fmt.Errorf("HTTP CONNECT malformed: %q", statusLine)
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil || code < 200 || code >= 300 {
		return fmt.Errorf("HTTP CONNECT rejected: %q", strings.TrimSpace(statusLine))
	}
	return nil
}
