package ap2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBlobChunkSize       uint32 = 65536
	MinBlobChunkSize           uint32 = 4096
	MaxBlobChunkSize           uint32 = 1048576
	DefaultMaxCarBytes         int    = 64 * 1024 * 1024
	MaxBlobBytes               int    = 256 * 1024 * 1024
	maxBlobChunks              int    = 16384
	MaxBlockResponseBytes      int    = 1052672
	DefaultMaxStreamBlobBytes  uint64 = 64 * 1024 * 1024
	DefaultStreamWindowChunks         = 8
	DefaultMaxConcurrentXfers         = 8
	DefaultChunkedConcurrency         = 4
	pinMetaTimeout                    = 30 * time.Second
	pinMinTransferTimeout             = 30 * time.Second
	pinCallHeadroom                   = 15 * time.Second
	pinMinBytesPerSec                 = 65536
	pinBlockMinBytesPerSec            = 1024
)

type PinTransferMode string

const (
	PinTransferAuto    PinTransferMode = "auto"
	PinTransferCar     PinTransferMode = "car"
	PinTransferChunked PinTransferMode = "chunked"
)

type PinTransferOptions struct {
	ChunkSize    uint32
	TransferMode PinTransferMode
	Concurrency  int
	// KeyB64URL is a resume-only 44-byte base64url blob key. MUST only be
	// reused when retrying or resuming the exact same plaintext; reusing a key
	// across different plaintexts breaks ChaCha20-Poly1305 nonce uniqueness.
	KeyB64URL string
	MaxBytes  int
}

func pinTransferTimeout(numBytes int) time.Duration {
	secs := 0
	if numBytes > 0 {
		secs = (numBytes + pinMinBytesPerSec - 1) / pinMinBytesPerSec
	}
	if secs < 30 {
		secs = 30
	}
	return time.Duration(secs)*time.Second + pinCallHeadroom
}

func pinBlockTimeout(numBytes int) time.Duration {
	secs := 0
	if numBytes > 0 {
		secs = (numBytes + pinBlockMinBytesPerSec - 1) / pinBlockMinBytesPerSec
	}
	if secs < 30 {
		secs = 30
	}
	return time.Duration(secs)*time.Second + pinCallHeadroom
}

func estimatedCarBytes(size uint64, chunkSize uint32) uint64 {
	if chunkSize < MinBlobChunkSize {
		chunkSize = MinBlobChunkSize
	}
	n := uint64(1)
	if size > 0 {
		n = (size + uint64(chunkSize) - 1) / uint64(chunkSize)
	}
	return size + n*128 + 256
}

func ap2bMerkleRoot(encChunks [][]byte) [32]byte {
	if len(encChunks) == 0 {
		return sha256.Sum256([]byte("ap2b-v1-empty"))
	}
	level := make([][32]byte, len(encChunks))
	for i, ct := range encChunks {
		h := sha256.New()
		h.Write([]byte{0x00})
		h.Write(ct)
		h.Sum(level[i][:0])
	}
	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, 0, nextLen)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				h := sha256.New()
				h.Write([]byte{0x01})
				h.Write(level[i][:])
				h.Write(level[i+1][:])
				var out [32]byte
				h.Sum(out[:0])
				next = append(next, out)
			} else {
				next = append(next, level[i])
			}
		}
		level = next
	}
	return level[0]
}

type pinStatusError struct {
	status  int
	code    string
	msg     string
	missing []string
}

func (e *pinStatusError) Error() string { return e.msg }

func newPinStatusError(op string, status int, body []byte) error {
	var dto struct {
		Error   string   `json:"error"`
		Missing []string `json:"missing"`
	}
	_ = json.Unmarshal(body, &dto)
	msg := fmt.Sprintf("%s returned status %d", op, status)
	if dto.Error != "" {
		msg = fmt.Sprintf("%s returned status %d (%s)", op, status, dto.Error)
	}
	return &pinStatusError{status: status, code: dto.Error, msg: msg, missing: dto.Missing}
}

func isTransportPinErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "redirect") || strings.Contains(msg, "exceeded") || strings.Contains(msg, "digest") || strings.Contains(msg, "merkle") || strings.Contains(msg, "size limit") {
		return false
	}
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") || strings.Contains(msg, "connection reset") || strings.Contains(msg, "broken pipe") || strings.Contains(msg, "connection refused") || strings.Contains(msg, "eof")
}

func isCarFallbackErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var pe *pinStatusError
	if errors.As(err, &pe) {
		return pe.status == 408 || pe.status == 413 || pe.status == 502 || pe.status == 503 || pe.status == 504
	}
	return isTransportPinErr(err)
}

func isTransientPinErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var pe *pinStatusError
	if errors.As(err, &pe) {
		return pe.status == 408 || pe.status == 429 || pe.status == 500 || pe.status == 502 || pe.status == 503 || pe.status == 504
	}
	return isTransportPinErr(err)
}

func pinRetryBackoff(status int, attempt int) time.Duration {
	secs := 1 << attempt
	if status == 429 {
		if secs > 32 {
			secs = 32
		}
	} else if secs > 4 {
		secs = 4
	}
	return time.Duration(secs) * time.Second
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func encryptBlobChunk(keyB64URL string, chunkSize uint32, totalSize uint64, index uint32, isLast bool, plaintext []byte) ([]byte, error) {
	raw, err := invoke("blob_encrypt_chunk", map[string]any{
		"key_b64url": keyB64URL,
		"chunk_size": chunkSize,
		"total_size": totalSize,
		"index":      index,
		"is_last":    isLast,
		"plaintext":  base64.StdEncoding.EncodeToString(plaintext),
	}, false)
	if err != nil {
		return nil, err
	}
	var b64s string
	if err := json.Unmarshal(raw, &b64s); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(b64s)
}

func DecryptBlobChunk(keyB64URL string, chunkSize uint32, totalSize uint64, index uint32, isLast bool, ciphertext []byte) ([]byte, error) {
	raw, err := invoke("blob_decrypt_chunk", map[string]any{
		"key_b64url": keyB64URL,
		"chunk_size": chunkSize,
		"total_size": totalSize,
		"index":      index,
		"is_last":    isLast,
		"ciphertext": base64.StdEncoding.EncodeToString(ciphertext),
	}, false)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, errors.New("chunk decryption failed")
	}
	var b64s string
	if err := json.Unmarshal(raw, &b64s); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(b64s)
}

func buildCanonicalManifest(cs uint32, totalSize uint64, rootB64u string, chunkCIDs []string) (string, []byte, error) {
	expected, err := CanonicalManifestCID(cs, totalSize, rootB64u, chunkCIDs)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, `{"v":1,"chunk_size":%d,"size":%d,"merkle_root":"%s","chunks":[`, cs, totalSize, rootB64u)
	for i, c := range chunkCIDs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('"')
		sb.WriteString(c)
		sb.WriteByte('"')
	}
	sb.WriteString("]}")
	raw := []byte(sb.String())
	cidBytes, err := Cidv1RawFromBytes(raw)
	if err != nil {
		return "", nil, err
	}
	actual, err := Cidv1ToBase32(cidBytes)
	if err != nil {
		return "", nil, err
	}
	if actual != expected {
		return "", nil, errors.New("manifest canonical CID mismatch")
	}
	return actual, raw, nil
}

// BlobDescriptor matches the wire capability descriptor carried over Room or Mailbox.
type BlobDescriptor struct {
	V          uint8  `json:"v"`
	CID        string `json:"cid"`
	Key        string `json:"key"`
	Size       uint64 `json:"size"`
	MerkleRoot string `json:"merkle_root"`
	ChunkSize  uint32 `json:"chunk_size"`
	URL        string `json:"url,omitempty"`
}

func (d BlobDescriptor) String() string {
	return fmt.Sprintf("BlobDescriptor{CID:%q, Size:%d, Key:<redacted>}", d.CID, d.Size)
}

func readLimitedBodyMax(r io.Reader, maxBytes int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBytes {
		return nil, errors.New("HTTP response exceeded size limit")
	}
	return b, nil
}

// Pure WASM-backed AP2B/CIDv1/CARv1/AP2F helpers.

func GenerateBlobKey() (string, error) {
	raw, err := invoke("blob_key_generate", map[string]any{}, true)
	if err != nil {
		return "", err
	}
	var k string
	if err := json.Unmarshal(raw, &k); err != nil {
		return "", err
	}
	return k, nil
}

func PackEncryptedBlobToCar(plaintext []byte, keyB64URL string, chunkSize uint32) (BlobDescriptor, []byte, error) {
	raw, err := invoke("blob_pack_car", map[string]any{
		"plaintext":  base64.StdEncoding.EncodeToString(plaintext),
		"key_b64url": keyB64URL,
		"chunk_size": chunkSize,
	}, false)
	if err != nil {
		return BlobDescriptor{}, nil, err
	}
	var resp struct {
		DescriptorJSON string `json:"descriptor_json"`
		CarB64         string `json:"car_b64"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return BlobDescriptor{}, nil, err
	}
	var desc BlobDescriptor
	if err := json.Unmarshal([]byte(resp.DescriptorJSON), &desc); err != nil {
		return BlobDescriptor{}, nil, err
	}
	carBytes, err := base64.StdEncoding.DecodeString(resp.CarB64)
	if err != nil {
		return BlobDescriptor{}, nil, err
	}
	return desc, carBytes, nil
}

func UnpackAndDecryptCar(carBytes []byte, desc BlobDescriptor, maxCarBytes int) ([]byte, error) {
	descJSON, err := json.Marshal(desc)
	if err != nil {
		return nil, err
	}
	raw, err := invoke("blob_unpack_car", map[string]any{
		"car_bytes":       base64.StdEncoding.EncodeToString(carBytes),
		"descriptor_json": string(descJSON),
		"max_car_bytes":   uint32(maxCarBytes),
	}, false)
	if err != nil {
		return nil, err
	}
	var b64 string
	if err := json.Unmarshal(raw, &b64); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(b64)
}

func VerifyBlobPlaintext(desc BlobDescriptor, plaintext []byte) bool {
	descJSON, err := json.Marshal(desc)
	if err != nil {
		return false
	}
	raw, err := invoke("blob_verify_plaintext", map[string]any{
		"descriptor_json": string(descJSON),
		"plaintext":       base64.StdEncoding.EncodeToString(plaintext),
	}, false)
	if err != nil {
		return false
	}
	var ok bool
	_ = json.Unmarshal(raw, &ok)
	return ok
}

func Cidv1RawFromBytes(data []byte) ([]byte, error) {
	raw, err := invoke("cidv1_raw_from_bytes", map[string]any{
		"data": base64.StdEncoding.EncodeToString(data),
	}, false)
	if err != nil {
		return nil, err
	}
	var b64 string
	if err := json.Unmarshal(raw, &b64); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(b64)
}

func Cidv1ToBase32(cidBytes []byte) (string, error) {
	raw, err := invoke("cidv1_to_base32", map[string]any{
		"cid_bytes": base64.StdEncoding.EncodeToString(cidBytes),
	}, false)
	if err != nil {
		return "", err
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func Cidv1FromBase32(cidStr string) ([]byte, error) {
	raw, err := invoke("cidv1_from_base32", map[string]any{
		"cid_str": cidStr,
	}, false)
	if err != nil {
		return nil, err
	}
	var b64 string
	if err := json.Unmarshal(raw, &b64); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(b64)
}

func Cidv1VerifyBytes(cidBytes, data []byte) bool {
	raw, err := invoke("cidv1_verify_bytes", map[string]any{
		"cid_bytes": base64.StdEncoding.EncodeToString(cidBytes),
		"data":      base64.StdEncoding.EncodeToString(data),
	}, false)
	if err != nil {
		return false
	}
	var ok bool
	_ = json.Unmarshal(raw, &ok)
	return ok
}

func VerifyBlobMerkleProof(leaf, proof, expectedRoot []byte) bool {
	raw, err := invoke("blob_verify_merkle_proof", map[string]any{
		"leaf_bytes":    base64.StdEncoding.EncodeToString(leaf),
		"proof_bytes":   base64.StdEncoding.EncodeToString(proof),
		"expected_root": base64.StdEncoding.EncodeToString(expectedRoot),
	}, false)
	if err != nil {
		return false
	}
	var ok bool
	_ = json.Unmarshal(raw, &ok)
	return ok
}

type Ap2fFrame struct {
	Kind       uint8
	TransferID []byte
	Index      uint32
	Total      uint32
	TargetPeer string
	Body       []byte
}

func EncodeAp2fFrame(f Ap2fFrame) ([]byte, error) {
	args := map[string]any{
		"kind":        uint32(f.Kind),
		"transfer_id": base64.StdEncoding.EncodeToString(f.TransferID),
		"index":       f.Index,
		"total":       f.Total,
		"body":        base64.StdEncoding.EncodeToString(f.Body),
	}
	if f.TargetPeer != "" {
		args["target_peer"] = f.TargetPeer
	}
	raw, err := invoke("ap2f_encode", args, false)
	if err != nil {
		return nil, err
	}
	var b64 string
	if err := json.Unmarshal(raw, &b64); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(b64)
}

func DecodeAp2fFrame(data []byte) (*Ap2fFrame, error) {
	raw, err := invoke("ap2f_decode", map[string]any{
		"bytes": base64.StdEncoding.EncodeToString(data),
	}, false)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, nil
	}
	var dto struct {
		Kind          uint8   `json:"kind"`
		TransferIDB64 string  `json:"transfer_id_b64"`
		Index         uint32  `json:"index"`
		Total         uint32  `json:"total"`
		TargetPeer    *string `json:"target_peer"`
		BodyB64       string  `json:"body_b64"`
	}
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	tid, err := base64.StdEncoding.DecodeString(dto.TransferIDB64)
	if err != nil {
		return nil, err
	}
	body, err := base64.StdEncoding.DecodeString(dto.BodyB64)
	if err != nil {
		return nil, err
	}
	tp := ""
	if dto.TargetPeer != nil {
		tp = *dto.TargetPeer
	}
	return &Ap2fFrame{Kind: dto.Kind, TransferID: tid, Index: dto.Index, Total: dto.Total, TargetPeer: tp, Body: body}, nil
}

// PinClient

type PinEndpoint struct {
	BaseURL      string
	Token        string
	HostHeader   string
	OriginHeader string
	Proxy        *ProxyConfig
}

func (e PinEndpoint) String() string   { return fmt.Sprintf("PinEndpoint{BaseURL:%q, <redacted>}", e.BaseURL) }
func (e PinEndpoint) GoString() string { return e.String() }

type PinClientOptions struct {
	BaseURL      string
	Endpoints    []PinEndpoint
	Token        string
	HostHeader   string
	OriginHeader string
	Proxy        *ProxyConfig
	AllowWireURL bool
}

func ValidateBlobURL(raw string) bool {
	res, err := invoke("blob_validate_url", map[string]any{"url": raw}, false)
	if err != nil {
		return false
	}
	var ok bool
	if err := json.Unmarshal(res, &ok); err != nil {
		return false
	}
	return ok
}

func ValidateBlobDescriptorJSON(raw []byte, maxSize uint64, allowURL bool) (string, bool) {
	res, err := invoke("blob_validate_descriptor_json", map[string]any{
		"bytes":     base64.StdEncoding.EncodeToString(raw),
		"max_size":  maxSize,
		"allow_url": allowURL,
	}, false)
	if err != nil || string(res) == "null" {
		return "", false
	}
	var s string
	if err := json.Unmarshal(res, &s); err != nil {
		return "", false
	}
	return s, true
}

func CanonicalManifestCID(chunkSize uint32, totalSize uint64, merkleRoot string, chunkCIDs []string) (string, error) {
	cidsJSON, err := json.Marshal(chunkCIDs)
	if err != nil {
		return "", err
	}
	res, err := invoke("blob_canonical_manifest_cid", map[string]any{
		"chunk_size":      chunkSize,
		"total_size":      totalSize,
		"merkle_root":     merkleRoot,
		"chunk_cids_json": string(cidsJSON),
	}, false)
	if err != nil {
		return "", err
	}
	var cid string
	if err := json.Unmarshal(res, &cid); err != nil {
		return "", err
	}
	return cid, nil
}

type pinEndpointState struct {
	mu             sync.Mutex
	baseURL        string
	hostHeader     string
	originHeader   string
	httpClient     *http.Client
	token          string
	tokenExpiresMs int64
}

type PinClient struct {
	endpoints    []*pinEndpointState
	allowWireURL bool
}

func (c *PinClient) String() string   { return "PinClient{<redacted>}" }
func (c *PinClient) GoString() string { return c.String() }

func NewPinClient(opts PinClientOptions) (*PinClient, error) {
	var rawEps []PinEndpoint
	if len(opts.Endpoints) > 0 {
		multi := len(opts.Endpoints) > 1
		rawEps = make([]PinEndpoint, len(opts.Endpoints))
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
			if ep.Proxy == nil {
				ep.Proxy = opts.Proxy
			}
			rawEps[i] = ep
		}
	} else if opts.BaseURL != "" {
		rawEps = []PinEndpoint{{
			BaseURL:      opts.BaseURL,
			Token:        opts.Token,
			HostHeader:   opts.HostHeader,
			OriginHeader: opts.OriginHeader,
			Proxy:        opts.Proxy,
		}}
	} else {
		return nil, errors.New("at least one pin endpoint is required")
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
			return nil, errors.New("pin endpoint BaseURL must not be empty")
		}
		if !ValidateBlobURL(ep.BaseURL) {
			return nil, errors.New("pin endpoint BaseURL must be https:// (or http:// for .onion or loopback) without userinfo")
		}
		if isOnionURL(ep.BaseURL) && ep.Proxy == nil {
			return nil, errors.New(".onion pin endpoint requires a proxy")
		}
		if anyProxy && ep.Proxy == nil {
			return nil, errors.New("cannot mix proxied and direct pin endpoints")
		}
	}

	states := make([]*pinEndpointState, 0, len(rawEps))
	for _, ep := range rawEps {
		if err := validateNoCtl(ep.HostHeader, "Host header"); err != nil {
			return nil, err
		}
		if err := validateNoCtl(ep.OriginHeader, "Origin header"); err != nil {
			return nil, err
		}
		if err := validateNoCtl(ep.Token, "pin token"); err != nil {
			return nil, err
		}
		clean := strings.TrimRight(ep.BaseURL, "/")
		p := ep.Proxy
		tr := &http.Transport{
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: pinMetaTimeout,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialWithProxy(ctx, addr, p)
			},
		}
		var exp int64
		if ep.Token != "" {
			exp = 1<<62 - 1
		}
		states = append(states, &pinEndpointState{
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
		})
	}
	return &PinClient{endpoints: states, allowWireURL: opts.AllowWireURL}, nil
}

func (c *PinClient) doPinRequest(ctx context.Context, ep *pinEndpointState, method, targetURL, token, contentType string, body []byte, timeout time.Duration, maxRespBytes int) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if ep.hostHeader != "" {
		req.Host = ep.hostHeader
	}
	if ep.originHeader != "" {
		req.Header.Set("Origin", ep.originHeader)
	}
	resp, err := ep.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if maxRespBytes <= 0 {
		return resp.StatusCode, nil, nil
	}
	respBody, err := readLimitedBodyMax(resp.Body, maxRespBytes)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, respBody, nil
}

func (c *PinClient) ensureToken(ctx context.Context, ep *pinEndpointState) (string, error) {
	nowMs := time.Now().UnixMilli()
	ep.mu.Lock()
	if ep.token != "" && nowMs+30_000 < ep.tokenExpiresMs {
		tok := ep.token
		ep.mu.Unlock()
		return tok, nil
	}
	ep.mu.Unlock()
	status, body, err := c.doPinRequest(ctx, ep, http.MethodGet, ep.baseURL+"/pin-credentials", "", "", nil, pinMetaTimeout, 65536)
	if err != nil {
		return "", err
	}
	if status != 200 {
		return "", fmt.Errorf("pin-credentials returned status %d", status)
	}
	var parsed struct {
		Token string `json:"token"`
		TTL   int64  `json:"ttl"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", err
	}
	if strings.TrimSpace(parsed.Token) == "" {
		return "", errors.New("pin-credentials returned empty token")
	}
	ttl := parsed.TTL
	if ttl <= 0 {
		ttl = 3600
	}
	ep.mu.Lock()
	ep.token = parsed.Token
	ep.tokenExpiresMs = nowMs + ttl*1000
	ep.mu.Unlock()
	return parsed.Token, nil
}

func (c *PinClient) invalidateToken(ep *pinEndpointState, used string) bool {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.tokenExpiresMs == 1<<62-1 {
		return false
	}
	if ep.token == used {
		ep.token = ""
		ep.tokenExpiresMs = 0
	}
	return true
}

type pinChunk struct {
	cid  string
	data []byte
}

func prepareChunkedBlob(plaintext []byte, key string, cs uint32) (BlobDescriptor, []byte, []pinChunk, error) {
	totalSize := uint64(len(plaintext))
	count := 1
	if totalSize > 0 {
		count = int((totalSize + uint64(cs) - 1) / uint64(cs))
	}
	chunks := make([]pinChunk, 0, count)
	encOnly := make([][]byte, 0, count)
	cids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		var slice []byte
		if totalSize > 0 {
			start := i * int(cs)
			end := start + int(cs)
			if end > len(plaintext) {
				end = len(plaintext)
			}
			slice = plaintext[start:end]
		}
		ct, err := encryptBlobChunk(key, cs, totalSize, uint32(i), i+1 == count, slice)
		if err != nil {
			return BlobDescriptor{}, nil, nil, err
		}
		cb, err := Cidv1RawFromBytes(ct)
		if err != nil {
			return BlobDescriptor{}, nil, nil, err
		}
		cidStr, err := Cidv1ToBase32(cb)
		if err != nil {
			return BlobDescriptor{}, nil, nil, err
		}
		chunks = append(chunks, pinChunk{cid: cidStr, data: ct})
		encOnly = append(encOnly, ct)
		cids = append(cids, cidStr)
	}
	root := ap2bMerkleRoot(encOnly)
	rootB64u := base64.RawURLEncoding.EncodeToString(root[:])
	manifestCID, manifestBytes, err := buildCanonicalManifest(cs, totalSize, rootB64u, cids)
	if err != nil {
		return BlobDescriptor{}, nil, nil, err
	}
	desc := BlobDescriptor{
		V:          1,
		CID:        manifestCID,
		Key:        key,
		Size:       totalSize,
		MerkleRoot: rootB64u,
		ChunkSize:  cs,
	}
	return desc, manifestBytes, chunks, nil
}

func firstRealBatchErr(errs []error) error {
	var fallback error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if !errors.Is(err, context.Canceled) {
			return err
		}
		if fallback == nil {
			fallback = err
		}
	}
	return fallback
}

func (c *PinClient) putBlockOn(ctx context.Context, ep *pinEndpointState, cidStr string, data []byte) error {
	var lastErr error
	refreshed := false
	for attempt := 0; attempt < 7; {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			return err
		}
		status, body, err := c.doPinRequest(ctx, ep, http.MethodPut, ep.baseURL+"/pins/v1/blocks/"+cidStr, tok, "application/octet-stream", data, pinBlockTimeout(len(data)), 65536)
		if err == nil && (status == 200 || status == 201) {
			return nil
		}
		if err == nil && status == 401 && !refreshed && c.invalidateToken(ep, tok) {
			refreshed = true
			continue
		}
		if err == nil {
			pe := newPinStatusError("PUT /pins/v1/blocks", status, body)
			if status == 429 && attempt < 6 {
				lastErr = pe
				if serr := sleepCtx(ctx, pinRetryBackoff(429, attempt)); serr != nil {
					return serr
				}
				attempt++
				continue
			}
			if isTransientPinErr(pe) && attempt < 2 {
				lastErr = pe
				if serr := sleepCtx(ctx, pinRetryBackoff(status, attempt)); serr != nil {
					return serr
				}
				attempt++
				continue
			}
			return pe
		}
		if !isTransientPinErr(err) || attempt >= 2 {
			return err
		}
		lastErr = err
		if serr := sleepCtx(ctx, pinRetryBackoff(0, attempt)); serr != nil {
			return serr
		}
		attempt++
	}
	return lastErr
}

func (c *PinClient) hasBlockOn(ctx context.Context, ep *pinEndpointState, cidStr string) bool {
	tok, err := c.ensureToken(ctx, ep)
	if err != nil {
		return false
	}
	status, _, err := c.doPinRequest(ctx, ep, http.MethodHead, ep.baseURL+"/pins/v1/blocks/"+cidStr, tok, "", nil, pinMetaTimeout, 0)
	return err == nil && status == 200
}

func (c *PinClient) commitManifestOn(ctx context.Context, ep *pinEndpointState, rootCID string, manifestBytes []byte) error {
	var lastErr error
	refreshed := false
	for attempt := 0; attempt < 7; {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			return err
		}
		status, body, err := c.doPinRequest(ctx, ep, http.MethodPost, ep.baseURL+"/pins/v1/pins/"+rootCID, tok, "application/octet-stream", manifestBytes, pinBlockTimeout(len(manifestBytes)), 262144)
		if err != nil {
			return err
		}
		if status == 200 || status == 201 {
			return nil
		}
		if status == 401 && !refreshed && c.invalidateToken(ep, tok) {
			refreshed = true
			continue
		}
		pe := newPinStatusError("POST /pins/v1/pins", status, body)
		if status == 429 && attempt < 6 {
			lastErr = pe
			if serr := sleepCtx(ctx, pinRetryBackoff(429, attempt)); serr != nil {
				return serr
			}
			attempt++
			continue
		}
		return pe
	}
	return lastErr
}

func (c *PinClient) CommitManifest(ctx context.Context, rootCID string, manifestBytes []byte) error {
	expected, err := Cidv1FromBase32(rootCID)
	if err != nil {
		return err
	}
	if !Cidv1VerifyBytes(expected, manifestBytes) {
		return errors.New("manifest bytes do not match rootCID")
	}
	ok := 0
	var lastErr error
	for _, ep := range c.endpoints {
		if err := c.commitManifestOn(ctx, ep, rootCID, manifestBytes); err != nil {
			lastErr = err
		} else {
			ok++
		}
	}
	if ok > 0 {
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("CommitManifest failed")
	}
	return lastErr
}

func (c *PinClient) uploadChunkedTo(ctx context.Context, ep *pinEndpointState, rootCID string, manifestBytes []byte, chunks []pinChunk, conc int, probeFirst bool) error {
	if conc < 1 {
		conc = 1
	} else if conc > 8 {
		conc = 8
	}
	seen := make(map[string]bool, len(chunks))
	unique := make([]pinChunk, 0, len(chunks))
	for _, ch := range chunks {
		if !seen[ch.cid] {
			seen[ch.cid] = true
			unique = append(unique, ch)
		}
	}
	confirmed := make(map[string]bool, len(unique))
	for repair := 0; repair <= 1; repair++ {
		todo := make([]pinChunk, 0, len(unique))
		for _, ch := range unique {
			if !confirmed[ch.cid] {
				todo = append(todo, ch)
			}
		}
		doProbe := probeFirst || repair > 0
		for off := 0; off < len(todo); off += conc {
			end := off + conc
			if end > len(todo) {
				end = len(todo)
			}
			batch := todo[off:end]
			batchCtx, cancel := context.WithCancel(ctx)
			errs := make([]error, len(batch))
			var wg sync.WaitGroup
			for i, blk := range batch {
				wg.Add(1)
				go func(idx int, b pinChunk) {
					defer wg.Done()
					if doProbe && c.hasBlockOn(batchCtx, ep, b.cid) {
						return
					}
					if err := c.putBlockOn(batchCtx, ep, b.cid, b.data); err != nil {
						errs[idx] = err
						cancel()
					}
				}(i, blk)
			}
			wg.Wait()
			cancel()
			if err := firstRealBatchErr(errs); err != nil {
				return err
			}
			for i := range batch {
				confirmed[batch[i].cid] = true
			}
		}
		err := c.commitManifestOn(ctx, ep, rootCID, manifestBytes)
		if err == nil {
			return nil
		}
		var pe *pinStatusError
		if repair == 0 && errors.As(err, &pe) && pe.status == 400 && pe.code == "missing_blocks" {
			if len(pe.missing) == 0 {
				confirmed = make(map[string]bool, len(unique))
			} else {
				for _, m := range pe.missing {
					delete(confirmed, m)
				}
			}
			continue
		}
		return err
	}
	return errors.New("manifest commit failed after repair")
}

func (c *PinClient) PutBlob(ctx context.Context, plaintext []byte, chunkSize uint32) (BlobDescriptor, error) {
	return c.PutBlobWithOptions(ctx, plaintext, PinTransferOptions{ChunkSize: chunkSize, TransferMode: PinTransferAuto})
}

func (c *PinClient) PutBlobChunked(ctx context.Context, plaintext []byte, opts PinTransferOptions) (BlobDescriptor, error) {
	opts.TransferMode = PinTransferChunked
	return c.PutBlobWithOptions(ctx, plaintext, opts)
}

func (c *PinClient) PutBlobWithOptions(ctx context.Context, plaintext []byte, opts PinTransferOptions) (BlobDescriptor, error) {
	if len(plaintext) > MaxBlobBytes {
		return BlobDescriptor{}, errors.New("blob exceeds 256 MiB limit")
	}
	cs := opts.ChunkSize
	if cs == 0 {
		cs = DefaultBlobChunkSize
	}
	if cs < MinBlobChunkSize || cs > MaxBlobChunkSize {
		return BlobDescriptor{}, errors.New("chunkSize must be between 4096 and 1048576")
	}
	chunkCount := 1
	if len(plaintext) > 0 {
		chunkCount = (len(plaintext) + int(cs) - 1) / int(cs)
	}
	if chunkCount > maxBlobChunks {
		return BlobDescriptor{}, errors.New("blob exceeds maximum chunk count (16384); increase chunkSize")
	}
	mode := opts.TransferMode
	if mode == "" {
		mode = PinTransferAuto
	}
	trimmedKey := strings.TrimSpace(opts.KeyB64URL)
	callerKey := trimmedKey != ""
	key := trimmedKey
	if key == "" {
		var err error
		key, err = GenerateBlobKey()
		if err != nil {
			return BlobDescriptor{}, err
		}
	}
	estCar := estimatedCarBytes(uint64(len(plaintext)), cs)
	tryCar := mode == PinTransferCar || (mode == PinTransferAuto && estCar <= uint64(DefaultMaxCarBytes))
	var carDesc BlobDescriptor
	var carBytes []byte
	haveCar := false
	if tryCar {
		d, cb, err := PackEncryptedBlobToCar(plaintext, key, cs)
		if err != nil {
			return BlobDescriptor{}, err
		}
		if len(cb) <= DefaultMaxCarBytes {
			carDesc = d
			carBytes = cb
			haveCar = true
		} else if mode == PinTransferCar {
			return BlobDescriptor{}, errors.New("CAR exceeds 64 MiB limit")
		}
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = DefaultChunkedConcurrency
	}
	var chDesc BlobDescriptor
	var chManifest []byte
	var chBlocks []pinChunk
	haveChunked := false
	okCount := 0
	var lastErr error
	for _, ep := range c.endpoints {
		fallback := false
		epHandled := false
		if haveCar {
			refreshed := false
			for attempt := 0; attempt < 2; attempt++ {
				tok, err := c.ensureToken(ctx, ep)
				if err != nil {
					lastErr = err
					epHandled = true
					break
				}
				status, body, err := c.doPinRequest(
					ctx, ep, http.MethodPost, ep.baseURL+"/pins/v1/car",
					tok, "application/vnd.ipld.car", carBytes,
					pinTransferTimeout(len(carBytes)), 1<<20,
				)
				if err == nil && (status == 200 || status == 201) {
					okCount++
					epHandled = true
					break
				}
				if err == nil && status == 401 && !refreshed && c.invalidateToken(ep, tok) {
					refreshed = true
					continue
				}
				if err == nil {
					err = newPinStatusError("POST /pins/v1/car", status, body)
				}
				if mode == PinTransferAuto && isCarFallbackErr(err) {
					fallback = true
				} else {
					lastErr = err
					epHandled = true
				}
				break
			}
			if epHandled {
				continue
			}
		}
		if !haveChunked {
			var err error
			chDesc, chManifest, chBlocks, err = prepareChunkedBlob(plaintext, key, cs)
			if err != nil {
				return BlobDescriptor{}, err
			}
			haveChunked = true
		}
		effConc := conc
		if fallback {
			effConc = 1
		}
		if err := c.uploadChunkedTo(ctx, ep, chDesc.CID, chManifest, chBlocks, effConc, fallback || callerKey); err != nil {
			lastErr = err
		} else {
			okCount++
		}
	}
	if okCount == 0 {
		if lastErr == nil {
			lastErr = errors.New("all pin endpoints failed")
		}
		return BlobDescriptor{}, lastErr
	}
	if haveChunked {
		return chDesc, nil
	}
	return carDesc, nil
}

func (c *PinClient) getBlockOn(ctx context.Context, ep *pinEndpointState, cidStr string, maxBytes int) ([]byte, error) {
	expectedCid, err := Cidv1FromBase32(cidStr)
	if err != nil {
		return nil, err
	}
	var lastErr error
	refreshed := false
	for attempt := 0; attempt < 7; {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			return nil, err
		}
		status, body, err := c.doPinRequest(ctx, ep, http.MethodGet, ep.baseURL+"/pins/v1/blocks/"+cidStr, tok, "", nil, pinBlockTimeout(maxBytes), maxBytes)
		if err == nil && status == 200 {
			if !Cidv1VerifyBytes(expectedCid, body) {
				return nil, errors.New("block digest mismatch")
			}
			return body, nil
		}
		if err == nil && status == 401 && !refreshed && c.invalidateToken(ep, tok) {
			refreshed = true
			continue
		}
		if err == nil {
			pe := newPinStatusError("GET /pins/v1/blocks", status, body)
			if status == 429 && attempt < 6 {
				lastErr = pe
				if serr := sleepCtx(ctx, pinRetryBackoff(429, attempt)); serr != nil {
					return nil, serr
				}
				attempt++
				continue
			}
			if isTransientPinErr(pe) && attempt < 2 {
				lastErr = pe
				if serr := sleepCtx(ctx, pinRetryBackoff(status, attempt)); serr != nil {
					return nil, serr
				}
				attempt++
				continue
			}
			return nil, pe
		}
		if !isTransientPinErr(err) || attempt >= 2 {
			return nil, err
		}
		lastErr = err
		if serr := sleepCtx(ctx, pinRetryBackoff(0, attempt)); serr != nil {
			return nil, serr
		}
		attempt++
	}
	return nil, lastErr
}

func (c *PinClient) downloadChunkedFrom(ctx context.Context, ep *pinEndpointState, desc BlobDescriptor, conc int) ([]byte, error) {
	if conc < 1 {
		conc = 1
	} else if conc > 8 {
		conc = 8
	}
	manifestBytes, err := c.getBlockOn(ctx, ep, desc.CID, MaxBlockResponseBytes)
	if err != nil {
		return nil, err
	}
	var m struct {
		V          int      `json:"v"`
		ChunkSize  uint32   `json:"chunk_size"`
		Size       uint64   `json:"size"`
		MerkleRoot string   `json:"merkle_root"`
		Chunks     []string `json:"chunks"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, err
	}
	if m.V != 1 || m.ChunkSize != desc.ChunkSize || m.Size != desc.Size || m.MerkleRoot != desc.MerkleRoot {
		return nil, errors.New("manifest does not match descriptor")
	}
	expectedCount := 1
	if desc.Size > 0 {
		expectedCount = int((desc.Size + uint64(desc.ChunkSize) - 1) / uint64(desc.ChunkSize))
	}
	if len(m.Chunks) != expectedCount {
		return nil, errors.New("manifest chunk count mismatch")
	}
	canonCID, err := CanonicalManifestCID(desc.ChunkSize, desc.Size, desc.MerkleRoot, m.Chunks)
	if err != nil {
		return nil, err
	}
	if canonCID != desc.CID {
		return nil, errors.New("manifest CID does not match descriptor")
	}
	maxChunkBytes := int(desc.ChunkSize) + 16
	encChunks := make([][]byte, expectedCount)
	for off := 0; off < expectedCount; off += conc {
		end := off + conc
		if end > expectedCount {
			end = expectedCount
		}
		batchCtx, cancel := context.WithCancel(ctx)
		errs := make([]error, end-off)
		var wg sync.WaitGroup
		for i := off; i < end; i++ {
			wg.Add(1)
			go func(idx int, cid string) {
				defer wg.Done()
				b, err := c.getBlockOn(batchCtx, ep, cid, maxChunkBytes)
				if err != nil {
					errs[idx-off] = err
					cancel()
					return
				}
				encChunks[idx] = b
			}(i, m.Chunks[i])
		}
		wg.Wait()
		cancel()
		if err := firstRealBatchErr(errs); err != nil {
			return nil, err
		}
	}
	// Fail-closed: verify full Merkle root BEFORE decrypting any chunk.
	expectedRoot, err := base64.RawURLEncoding.DecodeString(desc.MerkleRoot)
	if err != nil || len(expectedRoot) != 32 {
		return nil, errors.New("invalid descriptor merkle_root")
	}
	computedRoot := ap2bMerkleRoot(encChunks)
	if subtle.ConstantTimeCompare(computedRoot[:], expectedRoot) != 1 {
		return nil, errors.New("blob merkle_root mismatch")
	}
	out := make([]byte, 0, desc.Size)
	for i, ct := range encChunks {
		pt, err := DecryptBlobChunk(desc.Key, desc.ChunkSize, desc.Size, uint32(i), i+1 == expectedCount, ct)
		if err != nil {
			return nil, err
		}
		out = append(out, pt...)
	}
	if uint64(len(out)) != desc.Size {
		return nil, errors.New("decrypted blob size mismatch")
	}
	return out, nil
}

func (c *PinClient) GetBlob(ctx context.Context, desc BlobDescriptor, maxCarBytes int) ([]byte, error) {
	return c.GetBlobWithOptions(ctx, desc, PinTransferOptions{MaxBytes: maxCarBytes, TransferMode: PinTransferAuto})
}

func (c *PinClient) GetBlobChunked(ctx context.Context, desc BlobDescriptor, opts PinTransferOptions) ([]byte, error) {
	opts.TransferMode = PinTransferChunked
	return c.GetBlobWithOptions(ctx, desc, opts)
}

func (c *PinClient) GetBlobWithOptions(ctx context.Context, desc BlobDescriptor, opts PinTransferOptions) ([]byte, error) {
	clean := desc
	if !c.allowWireURL {
		clean.URL = ""
	}
	if _, err := Cidv1FromBase32(clean.CID); err != nil {
		return nil, err
	}
	effMax := MaxBlobBytes
	if opts.MaxBytes > 0 && opts.MaxBytes < MaxBlobBytes {
		effMax = opts.MaxBytes
	}
	if clean.V != 1 || clean.ChunkSize < MinBlobChunkSize || clean.ChunkSize > MaxBlobChunkSize || clean.Size > uint64(effMax) {
		return nil, errors.New("invalid blob descriptor or size exceeds maxBytes")
	}
	carCap := effMax
	if carCap > DefaultMaxCarBytes {
		carCap = DefaultMaxCarBytes
	}
	estCar := estimatedCarBytes(clean.Size, clean.ChunkSize)
	mode := opts.TransferMode
	if mode == "" {
		mode = PinTransferAuto
	}
	tryCar := mode == PinTransferCar || (mode == PinTransferAuto && estCar <= uint64(carCap))
	carTimeoutBytes := int(estCar + 65536)
	if carTimeoutBytes > carCap || carTimeoutBytes <= 0 {
		carTimeoutBytes = carCap
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = DefaultChunkedConcurrency
	}
	var lastErr error
	for _, ep := range c.endpoints {
		fallback := false
		epHandled := false
		if tryCar {
			refreshed := false
			for attempt := 0; attempt < 2; attempt++ {
				tok, err := c.ensureToken(ctx, ep)
				if err != nil {
					lastErr = err
					epHandled = true
					break
				}
				status, body, err := c.doPinRequest(
					ctx, ep, http.MethodGet, ep.baseURL+"/pins/v1/car/"+url.PathEscape(clean.CID),
					tok, "", nil, pinTransferTimeout(carTimeoutBytes), carCap,
				)
				if err == nil && status == 200 {
					pt, uerr := UnpackAndDecryptCar(body, clean, carCap)
					if uerr != nil {
						lastErr = uerr
						epHandled = true
						break
					}
					return pt, nil
				}
				if err == nil && status == 401 && !refreshed && c.invalidateToken(ep, tok) {
					refreshed = true
					continue
				}
				if err == nil {
					err = newPinStatusError("GET /pins/v1/car", status, body)
				}
				if mode == PinTransferAuto && isCarFallbackErr(err) {
					fallback = true
				} else {
					lastErr = err
					epHandled = true
				}
				break
			}
		}
		if epHandled || (!fallback && mode == PinTransferCar) {
			continue
		}
		effConc := conc
		if fallback {
			effConc = 1
		}
		pt, err := c.downloadChunkedFrom(ctx, ep, clean, effConc)
		if err == nil {
			return pt, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("blob not found on any pin endpoint")
	}
	return nil, lastErr
}

func (c *PinClient) PutBlock(ctx context.Context, data []byte) (string, error) {
	cidBytes, err := Cidv1RawFromBytes(data)
	if err != nil {
		return "", err
	}
	cidStr, err := Cidv1ToBase32(cidBytes)
	if err != nil {
		return "", err
	}
	okCount := 0
	var lastErr error
	for _, ep := range c.endpoints {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			lastErr = err
			continue
		}
		status, _, err := c.doPinRequest(
			ctx, ep, http.MethodPut, ep.baseURL+"/pins/v1/blocks/"+cidStr,
			tok, "application/octet-stream", data,
			pinBlockTimeout(len(data)), 65536,
		)
		if err != nil {
			lastErr = err
			continue
		}
		if status == 200 || status == 201 {
			okCount++
		} else {
			lastErr = fmt.Errorf("PUT /pins/v1/blocks returned status %d", status)
		}
	}
	if okCount == 0 {
		if lastErr == nil {
			lastErr = errors.New("all pin endpoints failed")
		}
		return "", lastErr
	}
	return cidStr, nil
}

func (c *PinClient) GetBlock(ctx context.Context, cidStr string) ([]byte, error) {
	expectedCid, err := Cidv1FromBase32(cidStr)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ep := range c.endpoints {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			lastErr = err
			continue
		}
		status, body, err := c.doPinRequest(
			ctx, ep, http.MethodGet, ep.baseURL+"/pins/v1/blocks/"+cidStr,
			tok, "", nil, pinBlockTimeout(MaxBlockResponseBytes), MaxBlockResponseBytes,
		)
		if err != nil {
			lastErr = err
			continue
		}
		if status != 200 {
			lastErr = fmt.Errorf("GET /pins/v1/blocks returned status %d", status)
			continue
		}
		if !Cidv1VerifyBytes(expectedCid, body) {
			lastErr = errors.New("block digest mismatch")
			continue
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = errors.New("block not found on any pin endpoint")
	}
	return nil, lastErr
}

func (c *PinClient) HasBlock(ctx context.Context, cidStr string) (bool, error) {
	if _, err := Cidv1FromBase32(cidStr); err != nil {
		return false, err
	}
	for _, ep := range c.endpoints {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			continue
		}
		status, _, err := c.doPinRequest(
			ctx, ep, http.MethodHead, ep.baseURL+"/pins/v1/blocks/"+cidStr,
			tok, "", nil, pinMetaTimeout, 0,
		)
		if err == nil && status == 200 {
			return true, nil
		}
	}
	return false, nil
}

func (c *PinClient) DeletePin(ctx context.Context, cidStr string) error {
	if _, err := Cidv1FromBase32(cidStr); err != nil {
		return err
	}
	ok := false
	var lastErr error
	for _, ep := range c.endpoints {
		tok, err := c.ensureToken(ctx, ep)
		if err != nil {
			lastErr = err
			continue
		}
		status, _, err := c.doPinRequest(
			ctx, ep, http.MethodDelete, ep.baseURL+"/pins/v1/pins/"+cidStr,
			tok, "", nil, pinMetaTimeout, 65536,
		)
		if err != nil {
			lastErr = err
			continue
		}
		if status == 200 || status == 204 {
			ok = true
		} else {
			lastErr = fmt.Errorf("DELETE /pins/v1/pins returned status %d", status)
		}
	}
	if !ok {
		if lastErr == nil {
			lastErr = errors.New("DeletePin failed")
		}
		return lastErr
	}
	return nil
}

// Resumable AP2F v1 live DataChannel streaming

type BlobSender struct {
	TransferID    []byte
	TransferIDHex string
	TargetPeer    string
	Descriptor    BlobDescriptor
	encChunks     [][]byte
	proofs        [][]byte
	windowChunks     int
	nextToSend       uint32
	rangeEnd         uint32
	acked            uint32
	highWaterSent    uint32
	rangeRequests    int
	maxRangeRequests int
}

func NewBlobSender(targetPeer string, plaintext []byte, chunkSize uint32, windowChunks int) (*BlobSender, error) {
	if chunkSize == 0 {
		chunkSize = DefaultBlobChunkSize
	}
	if windowChunks < 1 {
		windowChunks = DefaultStreamWindowChunks
	}
	key, err := GenerateBlobKey()
	if err != nil {
		return nil, err
	}
	tid := make([]byte, 16)
	if _, err := rand.Read(tid); err != nil {
		return nil, err
	}
	totalSize := uint64(len(plaintext))
	count := 1
	if totalSize > 0 {
		count = int((totalSize + uint64(chunkSize) - 1) / uint64(chunkSize))
	}
	encChunks := make([][]byte, count)
	leavesB64 := make([]string, count)
	chunkCIDs := make([]string, count)
	for i := 0; i < count; i++ {
		var slice []byte
		if totalSize > 0 {
			start := i * int(chunkSize)
			end := start + int(chunkSize)
			if end > len(plaintext) {
				end = len(plaintext)
			}
			slice = plaintext[start:end]
		}
		raw, err := invoke("blob_encrypt_chunk", map[string]any{
			"key_b64url": key,
			"chunk_size": chunkSize,
			"total_size": totalSize,
			"index":      uint32(i),
			"is_last":    i+1 == count,
			"plaintext":  base64.StdEncoding.EncodeToString(slice),
		}, false)
		if err != nil {
			return nil, err
		}
		var ctB64 string
		if err := json.Unmarshal(raw, &ctB64); err != nil {
			return nil, err
		}
		ct, err := base64.StdEncoding.DecodeString(ctB64)
		if err != nil {
			return nil, err
		}
		encChunks[i] = ct
		leavesB64[i] = ctB64
		cidBytes, err := Cidv1RawFromBytes(ct)
		if err != nil {
			return nil, err
		}
		cidStr, err := Cidv1ToBase32(cidBytes)
		if err != nil {
			return nil, err
		}
		chunkCIDs[i] = cidStr
	}
	leavesJSON, _ := json.Marshal(leavesB64)
	rootRaw, err := invoke("blob_merkle_root", map[string]any{"leaves_json": string(leavesJSON)}, false)
	if err != nil {
		return nil, err
	}
	var rootB64 string
	_ = json.Unmarshal(rootRaw, &rootB64)
	rootBytes, _ := base64.StdEncoding.DecodeString(rootB64)
	rootURL := base64.RawURLEncoding.EncodeToString(rootBytes)

	mCidStr, err := CanonicalManifestCID(chunkSize, totalSize, rootURL, chunkCIDs)
	if err != nil {
		return nil, err
	}

	proofs := make([][]byte, count)
	for i := 0; i < count; i++ {
		prRaw, err := invoke("blob_merkle_proof", map[string]any{"leaves_json": string(leavesJSON), "index": uint32(i)}, false)
		if err != nil {
			return nil, err
		}
		var pB64 string
		_ = json.Unmarshal(prRaw, &pB64)
		proofs[i], _ = base64.StdEncoding.DecodeString(pB64)
	}
	maxRR := count * 2
	if maxRR < 16 {
		maxRR = 16
	}
	return &BlobSender{
		TransferID:    tid,
		TransferIDHex: hex.EncodeToString(tid),
		TargetPeer:    targetPeer,
		Descriptor: BlobDescriptor{
			V: 1, CID: mCidStr, Key: key, Size: totalSize, MerkleRoot: rootURL, ChunkSize: chunkSize,
		},
		encChunks:        encChunks,
		proofs:           proofs,
		windowChunks:     windowChunks,
		rangeEnd:         uint32(count),
		maxRangeRequests: maxRR,
	}, nil
}

func (s *BlobSender) OfferFrame() ([]byte, error) {
	body, err := json.Marshal(s.Descriptor)
	if err != nil {
		return nil, err
	}
	return EncodeAp2fFrame(Ap2fFrame{
		Kind: 0x01, TransferID: s.TransferID, Index: 0, Total: uint32(len(s.encChunks)), TargetPeer: s.TargetPeer, Body: body,
	})
}

func (s *BlobSender) HandleFrame(fromPeer string, raw []byte) [][]byte {
	if fromPeer != s.TargetPeer {
		return nil
	}
	f, err := DecodeAp2fFrame(raw)
	if err != nil || f == nil || hex.EncodeToString(f.TransferID) != s.TransferIDHex {
		return nil
	}
	if f.TargetPeer == "" || f.TargetPeer == s.TargetPeer {
		return nil
	}
	total := uint32(len(s.encChunks))
	if f.Kind == 0x02 && len(f.Body) == 8 {
		if s.rangeRequests >= s.maxRangeRequests {
			return nil
		}
		start := binary.BigEndian.Uint32(f.Body[0:4])
		end := binary.BigEndian.Uint32(f.Body[4:8])
		if end > total {
			end = total
		}
		if start >= end {
			return nil
		}
		s.rangeRequests++
		s.nextToSend = start
		s.rangeEnd = end
		s.acked = start
		if start > s.highWaterSent {
			s.highWaterSent = start
		}
		return s.drainWindow()
	}
	if f.Kind == 0x04 && len(f.Body) == 4 {
		next := binary.BigEndian.Uint32(f.Body[0:4])
		if next > s.highWaterSent || next <= s.acked {
			return nil
		}
		s.acked = next
		if s.acked == total && s.highWaterSent == total {
			done, err := EncodeAp2fFrame(Ap2fFrame{
				Kind: 0x05, TransferID: s.TransferID, Index: total, Total: total, TargetPeer: s.TargetPeer,
			})
			if err == nil {
				return [][]byte{done}
			}
			return nil
		}
		return s.drainWindow()
	}
	return nil
}

func (s *BlobSender) drainWindow() [][]byte {
	var out [][]byte
	total := uint32(len(s.encChunks))
	for s.nextToSend < s.rangeEnd && s.nextToSend >= s.acked && int(s.nextToSend-s.acked) < s.windowChunks && len(out) < s.windowChunks {
		i := s.nextToSend
		s.nextToSend++
		if s.nextToSend > s.highWaterSent {
			s.highWaterSent = s.nextToSend
		}
		proof := s.proofs[i]
		ct := s.encChunks[i]
		body := make([]byte, 2+len(proof)+len(ct))
		binary.BigEndian.PutUint16(body[0:2], uint16(len(proof)))
		copy(body[2:], proof)
		copy(body[2+len(proof):], ct)
		enc, err := EncodeAp2fFrame(Ap2fFrame{
			Kind: 0x03, TransferID: s.TransferID, Index: i, Total: total, TargetPeer: s.TargetPeer, Body: body,
		})
		if err == nil {
			out = append(out, enc)
		}
	}
	return out
}

type verifiedChunk struct {
	cid string
	pt  []byte
}

type incomingTransfer struct {
	fromPeer     string
	tidHex       string
	tid          []byte
	desc         BlobDescriptor
	expectedRoot []byte
	totalChunks  uint32
	chunks       map[uint32]verifiedChunk
	complete     bool
	seq          uint64
}

func (t *incomingTransfer) nextContiguous() uint32 {
	var n uint32
	for {
		if _, ok := t.chunks[n]; !ok {
			return n
		}
		n++
	}
}

type BlobReceiver struct {
	mu            sync.Mutex
	selfPeer      string
	maxBlobBytes  uint64
	maxConcurrent int
	nextSeq       uint64
	transfers     map[string]*incomingTransfer
}

func NewBlobReceiver(selfPeer string, maxBlobBytes uint64, maxConcurrent int) *BlobReceiver {
	if maxBlobBytes == 0 {
		maxBlobBytes = DefaultMaxStreamBlobBytes
	}
	if maxConcurrent < 1 {
		maxConcurrent = DefaultMaxConcurrentXfers
	}
	return &BlobReceiver{
		selfPeer:      selfPeer,
		maxBlobBytes:  maxBlobBytes,
		maxConcurrent: maxConcurrent,
		transfers:     make(map[string]*incomingTransfer),
	}
}

func (r *BlobReceiver) evictForPeerLocked(peer string) {
	evictFrom := func(targetPeer string) bool {
		var victimKey string
		var victimSeq uint64
		victimInc := false
		found := false
		for k, v := range r.transfers {
			if v.fromPeer != targetPeer {
				continue
			}
			inc := !v.complete
			if !found || (inc && !victimInc) || (inc == victimInc && v.seq < victimSeq) {
				victimKey = k
				victimSeq = v.seq
				victimInc = inc
				found = true
			}
		}
		if found {
			delete(r.transfers, victimKey)
			return true
		}
		return false
	}
	peerCnt := 0
	for _, v := range r.transfers {
		if v.fromPeer == peer {
			peerCnt++
		}
	}
	if peerCnt >= r.maxConcurrent {
		if evictFrom(peer) {
			return
		}
	}
	if len(r.transfers) >= r.maxConcurrent*8 {
		counts := make(map[string]int)
		for _, v := range r.transfers {
			counts[v.fromPeer]++
		}
		var heavy string
		maxCnt := 0
		for p, c := range counts {
			if c > maxCnt {
				heavy = p
				maxCnt = c
			}
		}
		if heavy != "" {
			evictFrom(heavy)
		}
	}
}

func (r *BlobReceiver) ResumeRequest(tidHex string) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var best *incomingTransfer
	for _, tr := range r.transfers {
		if tr.tidHex == tidHex && !tr.complete && (best == nil || tr.seq > best.seq) {
			best = tr
		}
	}
	if best == nil {
		return nil
	}
	start := best.nextContiguous()
	body := make([]byte, 8)
	binary.BigEndian.PutUint32(body[0:4], start)
	binary.BigEndian.PutUint32(body[4:8], best.totalChunks)
	enc, err := EncodeAp2fFrame(Ap2fFrame{
		Kind: 0x02, TransferID: best.tid, Index: start, Total: best.totalChunks, TargetPeer: best.fromPeer, Body: body,
	})
	if err != nil {
		return nil
	}
	return enc
}

func (r *BlobReceiver) TakeCompleted(tidHex string) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var bestKey string
	var best *incomingTransfer
	for k, tr := range r.transfers {
		if tr.tidHex == tidHex && tr.complete && (best == nil || tr.seq > best.seq) {
			bestKey = k
			best = tr
		}
	}
	if best == nil {
		return nil
	}
	delete(r.transfers, bestKey)
	out := make([]byte, 0, best.desc.Size)
	for i := uint32(0); i < best.totalChunks; i++ {
		part, exists := best.chunks[i]
		if !exists {
			return nil
		}
		out = append(out, part.pt...)
	}
	return out
}

func (r *BlobReceiver) HandleFrame(fromPeer string, raw []byte) ([][]byte, string) {
	if fromPeer == "" || fromPeer == r.selfPeer {
		return nil, ""
	}
	f, err := DecodeAp2fFrame(raw)
	if err != nil || f == nil {
		return nil, ""
	}
	if f.TargetPeer != r.selfPeer {
		return nil, ""
	}
	tidHex := hex.EncodeToString(f.TransferID)
	slotKey := fromPeer + "|" + tidHex
	r.mu.Lock()
	defer r.mu.Unlock()

	switch f.Kind {
	case 0x01:
		canonJSON, ok := ValidateBlobDescriptorJSON(f.Body, r.maxBlobBytes, false)
		if !ok {
			return nil, ""
		}
		var desc BlobDescriptor
		if err := json.Unmarshal([]byte(canonJSON), &desc); err != nil {
			return nil, ""
		}
		if ex, ok := r.transfers[slotKey]; ok {
			if ex.complete {
				return nil, ""
			}
			start := ex.nextContiguous()
			body := make([]byte, 8)
			binary.BigEndian.PutUint32(body[0:4], start)
			binary.BigEndian.PutUint32(body[4:8], ex.totalChunks)
			if enc, err := EncodeAp2fFrame(Ap2fFrame{Kind: 0x02, TransferID: ex.tid, Index: start, Total: ex.totalChunks, TargetPeer: fromPeer, Body: body}); err == nil {
				return [][]byte{enc}, ""
			}
			return nil, ""
		}
		r.evictForPeerLocked(fromPeer)
		root, err := base64.RawURLEncoding.DecodeString(desc.MerkleRoot)
		if err != nil || len(root) != 32 {
			return nil, ""
		}
		totalChunks := uint32(1)
		if desc.Size > 0 {
			totalChunks = uint32((desc.Size + uint64(desc.ChunkSize) - 1) / uint64(desc.ChunkSize))
		}
		r.nextSeq++
		r.transfers[slotKey] = &incomingTransfer{
			fromPeer:     fromPeer,
			tidHex:       tidHex,
			tid:          f.TransferID,
			desc:         desc,
			expectedRoot: root,
			totalChunks:  totalChunks,
			chunks:       make(map[uint32]verifiedChunk),
			seq:          r.nextSeq,
		}
		body := make([]byte, 8)
		binary.BigEndian.PutUint32(body[0:4], 0)
		binary.BigEndian.PutUint32(body[4:8], totalChunks)
		if enc, err := EncodeAp2fFrame(Ap2fFrame{Kind: 0x02, TransferID: f.TransferID, Index: 0, Total: totalChunks, TargetPeer: fromPeer, Body: body}); err == nil {
			return [][]byte{enc}, ""
		}
	case 0x03:
		tr, ok := r.transfers[slotKey]
		if !ok || tr.complete || f.Index >= tr.totalChunks || len(f.Body) < 2 {
			return nil, ""
		}
		plen := int(binary.BigEndian.Uint16(f.Body[0:2]))
		if len(f.Body) < 2+plen {
			return nil, ""
		}
		proof := f.Body[2 : 2+plen]
		ct := f.Body[2+plen:]
		if !VerifyBlobMerkleProof(ct, proof, tr.expectedRoot) {
			return nil, ""
		}
		ptRaw, err := invoke("blob_decrypt_chunk", map[string]any{
			"key_b64url": tr.desc.Key,
			"chunk_size": tr.desc.ChunkSize,
			"total_size": tr.desc.Size,
			"index":      f.Index,
			"is_last":    f.Index+1 == tr.totalChunks,
			"ciphertext": base64.StdEncoding.EncodeToString(ct),
		}, false)
		if err != nil || string(ptRaw) == "null" {
			return nil, ""
		}
		var ptB64 string
		if err := json.Unmarshal(ptRaw, &ptB64); err != nil {
			return nil, ""
		}
		pt, err := base64.StdEncoding.DecodeString(ptB64)
		if err != nil {
			return nil, ""
		}
		if _, exists := tr.chunks[f.Index]; !exists {
			cidBytes, err := Cidv1RawFromBytes(ct)
			if err != nil {
				return nil, ""
			}
			cidStr, err := Cidv1ToBase32(cidBytes)
			if err != nil {
				return nil, ""
			}
			tr.chunks[f.Index] = verifiedChunk{cid: cidStr, pt: pt}
		}
		next := tr.nextContiguous()
		doneID := ""
		if next == tr.totalChunks {
			cids := make([]string, tr.totalChunks)
			for i := uint32(0); i < tr.totalChunks; i++ {
				cids[i] = tr.chunks[i].cid
			}
			expectedCid, err := CanonicalManifestCID(tr.desc.ChunkSize, tr.desc.Size, tr.desc.MerkleRoot, cids)
			if err != nil || expectedCid != tr.desc.CID {
				delete(r.transfers, slotKey)
				return nil, ""
			}
			tr.complete = true
			doneID = tidHex
		}
		ackBody := make([]byte, 4)
		binary.BigEndian.PutUint32(ackBody, next)
		if enc, err := EncodeAp2fFrame(Ap2fFrame{Kind: 0x04, TransferID: tr.tid, Index: next, Total: tr.totalChunks, TargetPeer: fromPeer, Body: ackBody}); err == nil {
			return [][]byte{enc}, doneID
		}
	case 0x06:
		delete(r.transfers, slotKey)
	}
	return nil, ""
}
