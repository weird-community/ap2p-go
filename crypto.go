package ap2p

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/weird-community/ap2p-go/internal/wasm"
)

// ErrDisposed is returned when a closed/disposed handle is used.
var ErrDisposed = errors.New("handle disposed")

// ErrPeerNotFound is matched via errors.Is for unicast sends to absent/unverified peers.
var ErrPeerNotFound = errors.New("peer not found")

// PeerNotFoundError is returned when a unicast send targets an absent or unverified peer.
type PeerNotFoundError struct {
	PeerID string
}

func (e *PeerNotFoundError) Error() string { return "peer not found: " + e.PeerID }
func (e *PeerNotFoundError) Unwrap() error { return ErrPeerNotFound }

func parsePeerError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "PEER_NOT_FOUND:") {
		return &PeerNotFoundError{PeerID: strings.TrimPrefix(msg, "PEER_NOT_FOUND:")}
	}
	return err
}

func invoke(op string, args map[string]any, needEntropy bool) (json.RawMessage, error) {
	eng, err := wasm.Default()
	if err != nil {
		return nil, err
	}
	return eng.Invoke(op, args, needEntropy)
}

func invokeHandle(op string, args map[string]any, needEntropy bool) (uint32, error) {
	raw, err := invoke(op, args, needEntropy)
	if err != nil {
		return 0, err
	}
	var out struct {
		Handle uint32 `json:"handle"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, err
	}
	return out.Handle, nil
}

func freeHandle(id uint32) {
	if id == 0 {
		return
	}
	_, _ = invoke("handle_free", map[string]any{"handle": id}, false)
}

func b64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func unb64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// Fingerprint holds machine hex and 4-emoji human identity fingerprints.
type Fingerprint struct {
	Hex   string `json:"hex"`
	Emoji string `json:"emoji"`
}

// PeerPublicKeys holds a verified peer's Ed25519 and ML-DSA-65 public keys
// (plus optional root keys when authenticated via delegation).
type PeerPublicKeys struct {
	Ed25519            []byte
	MLDSA65            []byte
	Ed25519B64URL      string
	MLDSA65B64URL      string
	RootEd25519        []byte
	RootMLDSA65        []byte
	RootEd25519B64URL  string
	RootMLDSA65B64URL  string
}

func (p PeerPublicKeys) EffectiveEd25519() []byte {
	if len(p.RootEd25519) > 0 {
		return p.RootEd25519
	}
	return p.Ed25519
}

func (p PeerPublicKeys) EffectiveMLDSA65() []byte {
	if len(p.RootMLDSA65) > 0 {
		return p.RootMLDSA65
	}
	return p.MLDSA65
}

func parsePeerPublicKeysJSON(raw json.RawMessage) (*PeerPublicKeys, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var dto struct {
		EdPub       string `json:"ed_pub"`
		MldsaPub    string `json:"mldsa_pub"`
		RootEdPub   string `json:"root_ed_pub"`
		RootMldsaPub string `json:"root_mldsa_pub"`
	}
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	ed, err := base64.RawURLEncoding.DecodeString(dto.EdPub)
	if err != nil {
		return nil, err
	}
	ml, err := base64.RawURLEncoding.DecodeString(dto.MldsaPub)
	if err != nil {
		return nil, err
	}
	out := &PeerPublicKeys{
		Ed25519:       ed,
		MLDSA65:       ml,
		Ed25519B64URL: dto.EdPub,
		MLDSA65B64URL: dto.MldsaPub,
	}
	if dto.RootEdPub != "" {
		red, err := base64.RawURLEncoding.DecodeString(dto.RootEdPub)
		if err != nil {
			return nil, err
		}
		out.RootEd25519 = red
		out.RootEd25519B64URL = dto.RootEdPub
	}
	if dto.RootMldsaPub != "" {
		rml, err := base64.RawURLEncoding.DecodeString(dto.RootMldsaPub)
		if err != nil {
			return nil, err
		}
		out.RootMLDSA65 = rml
		out.RootMLDSA65B64URL = dto.RootMldsaPub
	}
	return out, nil
}

// PeerIdentityInfo combines a verified peer's fingerprint, public keys, and delegation info.
type PeerIdentityInfo struct {
	Fingerprint Fingerprint
	PublicKeys  PeerPublicKeys
	Delegation  *PeerDelegationInfo
}

// PeerTransport reports whether traffic to a verified peer flows over signaling,
// relayed WebRTC (TURN), or direct WebRTC.
type PeerTransport string

const (
	PeerTransportSignaling  PeerTransport = "signaling"
	PeerTransportRelayedRTC PeerTransport = "relayed_rtc"
	PeerTransportDirectRTC  PeerTransport = "direct_rtc"
)

// RoomConnectionStatus describes a Room's live connection state.
type RoomConnectionStatus struct {
	State           string // "connecting" | "joined" | "reconnecting" | "closed"
	ActiveEndpoints int
	TotalEndpoints  int
	Attempt         int
	Reason          string
}

const (
	CapRoom    uint32 = 0x01
	CapSession uint32 = 0x02
	CapMailbox uint32 = 0x04
	CapAll     uint32 = CapRoom | CapSession | CapMailbox
)

// PeerDelegationInfo carries verified single-hop delegation metadata.
type PeerDelegationInfo struct {
	Root         Fingerprint `json:"root"`
	Device       Fingerprint `json:"device"`
	DeviceLabel  string      `json:"device_label"`
	Serial       uint64      `json:"serial"`
	IssuedAt     uint64      `json:"issued_at"`
	ExpiresAt    uint64      `json:"expires_at"`
	Capabilities uint32      `json:"capabilities"`
}

// IpPrivacyMode controls peer-to-peer IP exposure.
type IpPrivacyMode string

const (
	IpPrivacyWsOnly        IpPrivacyMode = "ws_only"
	IpPrivacyTurnOnly      IpPrivacyMode = "turn_only"
	IpPrivacyTrustedDirect IpPrivacyMode = "trusted_direct"
	IpPrivacyDirect        IpPrivacyMode = "direct"
)

// MailboxRotation configures time-bucketed mailbox room rotation.
type MailboxRotation struct {
	Mode         string
	LookbackDays uint32
}

// DefaultMailboxRotation returns daily_utc with a 7-day lookback.
func DefaultMailboxRotation() MailboxRotation {
	return MailboxRotation{Mode: "daily_utc", LookbackDays: 7}
}

// SealedExport holds an encrypted anti-rollback session snapshot.
type SealedExport struct {
	Blob       []byte
	Generation uint64
	SaveToken  []byte
}

// SessionOpenOutcome represents the result of opening a 0x03 session envelope.
type SessionOpenOutcome struct {
	Status    string // "opened" | "again" | "drop"
	Plaintext []byte
}

// NamespaceConfig defines the caller-supplied white-label domain separator.
type NamespaceConfig struct {
	mu     sync.Mutex
	handle uint32
}

// NewNamespaceConfig validates and creates a NamespaceConfig.
func NewNamespaceConfig(namespace, channelLabel, storagePrefix string) (*NamespaceConfig, error) {
	args := map[string]any{"namespace": namespace}
	if channelLabel != "" {
		args["channel_label"] = channelLabel
	}
	if storagePrefix != "" {
		args["storage_prefix"] = storagePrefix
	}
	h, err := invokeHandle("config_new", args, false)
	if err != nil {
		return nil, err
	}
	return &NamespaceConfig{handle: h}, nil
}

func (c *NamespaceConfig) getHandle() (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.handle == 0 {
		return 0, ErrDisposed
	}
	return c.handle, nil
}

func (c *NamespaceConfig) info() (map[string]string, error) {
	h, err := c.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("config_info", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	return out, json.Unmarshal(raw, &out)
}

func (c *NamespaceConfig) Namespace() (string, error) {
	m, err := c.info()
	return m["namespace"], err
}

func (c *NamespaceConfig) ChannelLabel() (string, error) {
	m, err := c.info()
	return m["channel_label"], err
}

func (c *NamespaceConfig) StoragePrefix() (string, error) {
	m, err := c.info()
	return m["storage_prefix"], err
}

func (c *NamespaceConfig) Close() error {
	c.mu.Lock()
	h := c.handle
	c.handle = 0
	c.mu.Unlock()
	freeHandle(h)
	return nil
}

func (c *NamespaceConfig) String() string   { return "<redacted>" }
func (c *NamespaceConfig) GoString() string { return "<redacted>" }

// RoomSecret wraps a secret room admission key with redacted formatting.
type RoomSecret struct {
	mu     sync.Mutex
	handle uint32
}

func GenerateRoomSecret() (*RoomSecret, error) {
	h, err := invokeHandle("secret_generate", nil, true)
	if err != nil {
		return nil, err
	}
	return &RoomSecret{handle: h}, nil
}

func RoomSecretFromBytes(b []byte) (*RoomSecret, error) {
	h, err := invokeHandle("secret_from_bytes", map[string]any{"bytes": b64(b)}, false)
	if err != nil {
		return nil, err
	}
	return &RoomSecret{handle: h}, nil
}

func RoomSecretFromBase64Url(s string) (*RoomSecret, error) {
	h, err := invokeHandle("secret_from_b64url", map[string]any{"b64url": s}, false)
	if err != nil {
		return nil, err
	}
	return &RoomSecret{handle: h}, nil
}

func (s *RoomSecret) getHandle() (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return 0, ErrDisposed
	}
	return s.handle, nil
}

func (s *RoomSecret) ToBase64Url() (string, error) {
	h, err := s.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("secret_to_b64url", map[string]any{"handle": h}, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func (s *RoomSecret) Bytes() ([]byte, error) {
	h, err := s.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("secret_as_bytes", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

func (s *RoomSecret) Close() error {
	s.mu.Lock()
	h := s.handle
	s.handle = 0
	s.mu.Unlock()
	freeHandle(h)
	return nil
}

func (s *RoomSecret) String() string   { return "<redacted>" }
func (s *RoomSecret) GoString() string { return "<redacted>" }

// HybridIdentity holds an Ed25519 + ML-DSA-65 identity keypair.
type HybridIdentity struct {
	mu     sync.Mutex
	handle uint32
}

func GenerateHybridIdentity(cfg *NamespaceConfig) (*HybridIdentity, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	h, err := invokeHandle("identity_generate", map[string]any{"config": ch}, true)
	if err != nil {
		return nil, err
	}
	return &HybridIdentity{handle: h}, nil
}

func HybridIdentityFromSeedBase64Url(seedB64 string, cfg *NamespaceConfig) (*HybridIdentity, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	h, err := invokeHandle("identity_from_seed_b64url", map[string]any{"seed_b64url": seedB64, "config": ch}, false)
	if err != nil {
		return nil, err
	}
	return &HybridIdentity{handle: h}, nil
}

// HybridIdentityFromSeed derives a HybridIdentity from a 32-byte seed and namespace config.
func HybridIdentityFromSeed(seed []byte, cfg *NamespaceConfig) (*HybridIdentity, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	h, err := invokeHandle("identity_from_seed", map[string]any{"seed": b64(seed), "config": ch}, false)
	if err != nil {
		return nil, err
	}
	return &HybridIdentity{handle: h}, nil
}

// HybridIdentityFromKeySeeds imports raw 32-byte Ed25519 and ML-DSA-65 signing key seeds.
func HybridIdentityFromKeySeeds(edSeed, mldsaSeed []byte) (*HybridIdentity, error) {
	h, err := invokeHandle("identity_from_key_seeds", map[string]any{
		"ed_seed":    b64(edSeed),
		"mldsa_seed": b64(mldsaSeed),
	}, false)
	if err != nil {
		return nil, err
	}
	return &HybridIdentity{handle: h}, nil
}

// HybridIdentityFromKeySeedsBase64Url imports base64url-encoded 32-byte Ed25519 and ML-DSA-65 seeds.
func HybridIdentityFromKeySeedsBase64Url(edSeedB64URL, mldsaSeedB64URL string) (*HybridIdentity, error) {
	h, err := invokeHandle("identity_from_key_seeds_b64url", map[string]any{
		"ed_seed_b64url":    edSeedB64URL,
		"mldsa_seed_b64url": mldsaSeedB64URL,
	}, false)
	if err != nil {
		return nil, err
	}
	return &HybridIdentity{handle: h}, nil
}

// EdPub returns the identity's 32-byte Ed25519 public key.
func (id *HybridIdentity) EdPub() ([]byte, error) {
	h, err := id.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("identity_ed_pub", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

// MLDSAPub returns the identity's 1952-byte ML-DSA-65 public key.
func (id *HybridIdentity) MLDSAPub() ([]byte, error) {
	h, err := id.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("identity_mldsa_pub", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

func (id *HybridIdentity) getHandle() (uint32, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.handle == 0 {
		return 0, ErrDisposed
	}
	return id.handle, nil
}

func (id *HybridIdentity) takeHandle() (uint32, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.handle == 0 {
		return 0, ErrDisposed
	}
	h := id.handle
	id.handle = 0
	return h, nil
}

func (id *HybridIdentity) AssertForRoom(cfg *NamespaceConfig, roomID, peerID, rkB64Url string) (string, error) {
	ih, err := id.getHandle()
	if err != nil {
		return "", err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("identity_assert_for_room", map[string]any{
		"handle":     ih,
		"config":     ch,
		"room_id":    roomID,
		"peer_id":    peerID,
		"rk_b64url":  rkB64Url,
	}, true)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func currentUnixS() uint64 {
	t := time.Now().Unix()
	if t < 0 {
		return 0
	}
	return uint64(t)
}

func VerifyIdentityAssertionAt(cfg *NamespaceConfig, roomID, peerID, rkB64Url, assertionJSON string, nowUnixS *uint64, rev *RevocationStore) (*Fingerprint, *PeerDelegationInfo, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, nil, err
	}
	effNow := currentUnixS()
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{
		"config":         ch,
		"room_id":        roomID,
		"peer_id":        peerID,
		"rk_b64url":      rkB64Url,
		"assertion_json": assertionJSON,
		"now_unix_s":     effNow,
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return nil, nil, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("verify_identity_assertion_at", args, false)
	if err != nil {
		return nil, nil, err
	}
	if string(raw) == "null" {
		return nil, nil, nil
	}
	var out struct {
		Identity   Fingerprint         `json:"identity"`
		Delegation *PeerDelegationInfo `json:"delegation"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, err
	}
	return &out.Identity, out.Delegation, nil
}

func VerifyIdentityAssertion(cfg *NamespaceConfig, roomID, peerID, rkB64Url, assertionJSON string) (*Fingerprint, error) {
	fp, _, err := VerifyIdentityAssertionAt(cfg, roomID, peerID, rkB64Url, assertionJSON, nil, nil)
	return fp, err
}

func (id *HybridIdentity) Fingerprint() (Fingerprint, error) {
	h, err := id.getHandle()
	if err != nil {
		return Fingerprint{}, err
	}
	raw, err := invoke("identity_fingerprint", map[string]any{"handle": h}, false)
	if err != nil {
		return Fingerprint{}, err
	}
	var fp Fingerprint
	return fp, json.Unmarshal(raw, &fp)
}

func (id *HybridIdentity) EffectiveFingerprint() (Fingerprint, error) {
	h, err := id.getHandle()
	if err != nil {
		return Fingerprint{}, err
	}
	raw, err := invoke("identity_effective_fingerprint", map[string]any{"handle": h}, false)
	if err != nil {
		return Fingerprint{}, err
	}
	var fp Fingerprint
	return fp, json.Unmarshal(raw, &fp)
}

func (id *HybridIdentity) DelegationJSON() (string, error) {
	h, err := id.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("identity_delegation", map[string]any{"handle": h}, false)
	if err != nil {
		return "", err
	}
	if string(raw) == "null" {
		return "", nil
	}
	return string(raw), nil
}

func (id *HybridIdentity) WithDelegationJSON(cfg *NamespaceConfig, certJSON string) (*HybridIdentity, error) {
	ih, err := id.getHandle()
	if err != nil {
		return nil, err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	nh, err := invokeHandle("identity_with_delegation", map[string]any{
		"handle":    ih,
		"config":    ch,
		"cert_json": certJSON,
	}, false)
	if err != nil {
		return nil, err
	}
	return &HybridIdentity{handle: nh}, nil
}

func (id *HybridIdentity) CreateDeviceLinkRequestJSON(cfg *NamespaceConfig, deviceLabel string) (string, error) {
	ih, err := id.getHandle()
	if err != nil {
		return "", err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("identity_create_device_link_request", map[string]any{
		"handle":       ih,
		"config":       ch,
		"device_label": deviceLabel,
	}, true)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (id *HybridIdentity) IssueDelegationCertJSON(cfg *NamespaceConfig, reqJSON string, serial, issuedAt, expiresAt uint64, capabilities uint32) (string, error) {
	ih, err := id.getHandle()
	if err != nil {
		return "", err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("identity_issue_delegation_cert", map[string]any{
		"handle":       ih,
		"config":       ch,
		"req_json":     reqJSON,
		"serial":       serial,
		"issued_at":    issuedAt,
		"expires_at":   expiresAt,
		"capabilities": capabilities,
	}, true)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (id *HybridIdentity) IssueRevocationTombstoneJSON(cfg *NamespaceConfig, revSeq, issuedAt uint64, revokedDeviceHex string, revokedSerial uint64, minValidSerial uint64) (string, error) {
	ih, err := id.getHandle()
	if err != nil {
		return "", err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return "", err
	}
	args := map[string]any{
		"handle":           ih,
		"config":           ch,
		"rev_seq":          revSeq,
		"issued_at":        issuedAt,
		"min_valid_serial": minValidSerial,
	}
	if revokedDeviceHex != "" {
		args["revoked_device_hex"] = revokedDeviceHex
	}
	if revokedSerial > 0 {
		args["revoked_serial"] = revokedSerial
	}
	raw, err := invoke("identity_issue_revocation_tombstone", args, true)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// RevocationStore holds verified monotonic revocation tombstones with flood protection.
type RevocationStore struct {
	mu     sync.Mutex
	handle uint32
}

func NewRevocationStore() (*RevocationStore, error) {
	h, err := invokeHandle("revocations_new", nil, false)
	if err != nil {
		return nil, err
	}
	return &RevocationStore{handle: h}, nil
}

func RevocationStoreFromJSON(cfg *NamespaceConfig, storeJSON string) (*RevocationStore, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	h, err := invokeHandle("revocations_from_json", map[string]any{"config": ch, "store_json": storeJSON}, false)
	if err != nil {
		return nil, err
	}
	return &RevocationStore{handle: h}, nil
}

func (rs *RevocationStore) getHandle() (uint32, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.handle == 0 {
		return 0, ErrDisposed
	}
	return rs.handle, nil
}

func (rs *RevocationStore) ToJSON() (string, error) {
	h, err := rs.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("revocations_to_json", map[string]any{"handle": h}, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) PinRoot(rootFpHex string) error {
	h, err := rs.getHandle()
	if err != nil {
		return err
	}
	_, err = invoke("revocations_pin_root", map[string]any{"handle": h, "root_fp_hex": rootFpHex}, false)
	return err
}

func (rs *RevocationStore) UnpinRoot(rootFpHex string) error {
	h, err := rs.getHandle()
	if err != nil {
		return err
	}
	_, err = invoke("revocations_unpin_root", map[string]any{"handle": h, "root_fp_hex": rootFpHex}, false)
	return err
}

func (rs *RevocationStore) IsPinned(rootFpHex string) (bool, error) {
	h, err := rs.getHandle()
	if err != nil {
		return false, err
	}
	raw, err := invoke("revocations_is_pinned", map[string]any{"handle": h, "root_fp_hex": rootFpHex}, false)
	if err != nil {
		return false, err
	}
	var out bool
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) IngestJSON(cfg *NamespaceConfig, tombstoneJSON string) (bool, error) {
	h, err := rs.getHandle()
	if err != nil {
		return false, err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return false, err
	}
	raw, err := invoke("revocations_ingest", map[string]any{"handle": h, "config": ch, "tombstone_json": tombstoneJSON}, false)
	if err != nil {
		return false, err
	}
	var out bool
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) IngestTrackedJSON(cfg *NamespaceConfig, tombstoneJSON string) (bool, error) {
	h, err := rs.getHandle()
	if err != nil {
		return false, err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return false, err
	}
	raw, err := invoke("revocations_ingest_tracked", map[string]any{"handle": h, "config": ch, "tombstone_json": tombstoneJSON}, false)
	if err != nil {
		return false, err
	}
	var out bool
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) ObserveRoot(rootFpHex string) error {
	h, err := rs.getHandle()
	if err != nil {
		return err
	}
	_, err = invoke("revocations_observe_root", map[string]any{"handle": h, "root_fp_hex": rootFpHex}, false)
	return err
}

func (rs *RevocationStore) IsCertRevokedJSON(cfg *NamespaceConfig, certJSON string) (bool, error) {
	h, err := rs.getHandle()
	if err != nil {
		return false, err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return false, err
	}
	raw, err := invoke("revocations_is_cert_revoked", map[string]any{"handle": h, "config": ch, "cert_json": certJSON}, false)
	if err != nil {
		return false, err
	}
	var out bool
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) Generation() (uint64, error) {
	h, err := rs.getHandle()
	if err != nil {
		return 0, err
	}
	raw, err := invoke("revocations_generation", map[string]any{"handle": h}, false)
	if err != nil {
		return 0, err
	}
	var out uint64
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) MinValidSerial(rootFpHex string) (uint64, error) {
	h, err := rs.getHandle()
	if err != nil {
		return 0, err
	}
	raw, err := invoke("revocations_min_valid_serial", map[string]any{"handle": h, "root_fp_hex": rootFpHex}, false)
	if err != nil {
		return 0, err
	}
	var out uint64
	return out, json.Unmarshal(raw, &out)
}

func (rs *RevocationStore) Close() error {
	rs.mu.Lock()
	h := rs.handle
	rs.handle = 0
	rs.mu.Unlock()
	freeHandle(h)
	return nil
}

func (rs *RevocationStore) String() string   { return "<redacted>" }
func (rs *RevocationStore) GoString() string { return "<redacted>" }

func PairingSafetyNumber(cfg *NamespaceConfig, rootEdPub, rootMldsaPub []byte, reqJSON string) ([]string, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("pairing_safety_number", map[string]any{
		"config":         ch,
		"root_ed_pub":    b64(rootEdPub),
		"root_mldsa_pub": b64(rootMldsaPub),
		"req_json":       reqJSON,
	}, false)
	if err != nil {
		return nil, err
	}
	var out []string
	return out, json.Unmarshal(raw, &out)
}

func VerifyDelegationCertJSON(cfg *NamespaceConfig, certJSON string, requiredCap uint32, nowUnixS *uint64, rev *RevocationStore) (*PeerDelegationInfo, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	args := map[string]any{"config": ch, "cert_json": certJSON, "required_cap": requiredCap}
	if nowUnixS != nil {
		args["now_unix_s"] = *nowUnixS
	} else {
		args["now_unix_s"] = currentUnixS()
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return nil, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("verify_delegation_cert", args, false)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, nil
	}
	var info PeerDelegationInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

func VerifyRevocationTombstoneJSON(cfg *NamespaceConfig, tombstoneJSON string) (*Fingerprint, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("verify_revocation_tombstone", map[string]any{"config": ch, "tombstone_json": tombstoneJSON}, false)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, nil
	}
	var fp Fingerprint
	if err := json.Unmarshal(raw, &fp); err != nil {
		return nil, err
	}
	return &fp, nil
}

func (id *HybridIdentity) Close() error {
	id.mu.Lock()
	h := id.handle
	id.handle = 0
	id.mu.Unlock()
	freeHandle(h)
	return nil
}

func (id *HybridIdentity) String() string   { return "<redacted>" }
func (id *HybridIdentity) GoString() string { return "<redacted>" }

// PrivateBundle holds X25519 + X-Wing + ML-KEM-1024 long-term session keys.
type PrivateBundle struct {
	mu     sync.Mutex
	handle uint32
}

func GeneratePrivateBundle() (*PrivateBundle, error) {
	h, err := invokeHandle("bundle_generate", nil, true)
	if err != nil {
		return nil, err
	}
	return &PrivateBundle{handle: h}, nil
}

func PrivateBundleFromSeeds(kx, xw, mk []byte) (*PrivateBundle, error) {
	h, err := invokeHandle("bundle_from_seeds", map[string]any{"kx": b64(kx), "xw": b64(xw), "mk": b64(mk)}, false)
	if err != nil {
		return nil, err
	}
	return &PrivateBundle{handle: h}, nil
}

func (b *PrivateBundle) getHandle() (uint32, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.handle == 0 {
		return 0, ErrDisposed
	}
	return b.handle, nil
}

func (b *PrivateBundle) PublicBundleJSON(bundleIDJSON string) (string, error) {
	h, err := b.getHandle()
	if err != nil {
		return "", err
	}
	args := map[string]any{"handle": h}
	if bundleIDJSON != "" {
		args["bundle_id_json"] = bundleIDJSON
	}
	raw, err := invoke("bundle_public_json", args, false)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (b *PrivateBundle) PublicBundleBase64Url(bundleIDJSON string) (string, error) {
	h, err := b.getHandle()
	if err != nil {
		return "", err
	}
	args := map[string]any{"handle": h}
	if bundleIDJSON != "" {
		args["bundle_id_json"] = bundleIDJSON
	}
	raw, err := invoke("bundle_public_b64url", args, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func (b *PrivateBundle) SignWithIdentity(id *HybridIdentity, cfg *NamespaceConfig) (string, error) {
	bh, err := b.getHandle()
	if err != nil {
		return "", err
	}
	ih, err := id.getHandle()
	if err != nil {
		return "", err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("bundle_sign_with_identity", map[string]any{"handle": bh, "identity": ih, "config": ch}, true)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (b *PrivateBundle) Close() error {
	b.mu.Lock()
	h := b.handle
	b.handle = 0
	b.mu.Unlock()
	freeHandle(h)
	return nil
}

func (b *PrivateBundle) String() string   { return "<redacted>" }
func (b *PrivateBundle) GoString() string { return "<redacted>" }

// SealedStateGuard enforces monotonic anti-rollback generation counters.
type SealedStateGuard struct {
	mu     sync.Mutex
	handle uint32
}

func NewSealedStateGuard() (*SealedStateGuard, error) {
	h, err := invokeHandle("guard_new", nil, false)
	if err != nil {
		return nil, err
	}
	return &SealedStateGuard{handle: h}, nil
}

func NewSealedStateGuardForSlot(slot string) (*SealedStateGuard, error) {
	h, err := invokeHandle("guard_for_slot", map[string]any{"slot": slot}, false)
	if err != nil {
		return nil, err
	}
	return &SealedStateGuard{handle: h}, nil
}

func (g *SealedStateGuard) SetSlot(slot string) error {
	h, err := g.getHandle()
	if err != nil {
		return err
	}
	_, err = invoke("guard_set_slot", map[string]any{"handle": h, "slot": slot}, false)
	return err
}

func (g *SealedStateGuard) Slot() (string, bool, error) {
	h, err := g.getHandle()
	if err != nil {
		return "", false, err
	}
	raw, err := invoke("guard_slot", map[string]any{"handle": h}, false)
	if err != nil {
		return "", false, err
	}
	var out *string
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", false, err
	}
	if out == nil {
		return "", false, nil
	}
	return *out, true, nil
}

func NewSealedStateGuardWithExpected(generation uint64, saveToken []byte) (*SealedStateGuard, error) {
	h, err := invokeHandle("guard_with_expected", map[string]any{"generation": generation, "save_token": b64(saveToken)}, false)
	if err != nil {
		return nil, err
	}
	return &SealedStateGuard{handle: h}, nil
}

func (g *SealedStateGuard) getHandle() (uint32, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.handle == 0 {
		return 0, ErrDisposed
	}
	return g.handle, nil
}

func (g *SealedStateGuard) LastGeneration() (uint64, bool, error) {
	h, err := g.getHandle()
	if err != nil {
		return 0, false, err
	}
	raw, err := invoke("guard_last_generation", map[string]any{"handle": h}, false)
	if err != nil {
		return 0, false, err
	}
	var out *uint64
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, false, err
	}
	if out == nil {
		return 0, false, nil
	}
	return *out, true, nil
}

func (g *SealedStateGuard) LastSaveToken() ([]byte, error) {
	h, err := g.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("guard_last_save_token", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, err
	}
	var out *string
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return nil, err
	}
	return unb64(*out)
}

func (g *SealedStateGuard) Close() error {
	g.mu.Lock()
	h := g.handle
	g.handle = 0
	g.mu.Unlock()
	freeHandle(h)
	return nil
}

func (g *SealedStateGuard) String() string   { return "<redacted>" }
func (g *SealedStateGuard) GoString() string { return "<redacted>" }

// Session wraps a 1:1 post-quantum sealed double-ratchet session.
type Session struct {
	mu          sync.Mutex
	handle      uint32
	revocations *RevocationStore
}

func BeginSessionAt(cfg *NamespaceConfig, me *PrivateBundle, theirBundleJSON, context, myIDJSON string, nowUnixS *uint64, rev *RevocationStore) (*Session, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, err
	}
	mh, err := me.getHandle()
	if err != nil {
		return nil, err
	}
	effNow := uint64(time.Now().Unix())
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{"config": ch, "me": mh, "their_bundle_json": theirBundleJSON, "context": context, "now_unix_s": effNow}
	if myIDJSON != "" {
		args["my_id_json"] = myIDJSON
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return nil, err
		}
		args["revocations"] = rh
	}
	h, err := invokeHandle("session_begin", args, true)
	if err != nil {
		return nil, err
	}
	return &Session{handle: h, revocations: rev}, nil
}

func BeginSession(cfg *NamespaceConfig, me *PrivateBundle, theirBundleJSON, context, myIDJSON string) (*Session, error) {
	now := currentUnixS()
	return BeginSessionAt(cfg, me, theirBundleJSON, context, myIDJSON, &now, nil)
}

func AcceptSessionAt(cfg *NamespaceConfig, me *PrivateBundle, envelope []byte, context, myIDJSON string, nowUnixS *uint64, rev *RevocationStore) (*Session, []byte, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, nil, err
	}
	mh, err := me.getHandle()
	if err != nil {
		return nil, nil, err
	}
	effNow := uint64(time.Now().Unix())
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{"config": ch, "me": mh, "envelope": b64(envelope), "context": context, "now_unix_s": effNow}
	if myIDJSON != "" {
		args["my_id_json"] = myIDJSON
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return nil, nil, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("session_accept", args, false)
	if err != nil {
		return nil, nil, err
	}
	if string(raw) == "null" {
		return nil, nil, nil
	}
	var out struct {
		Handle       uint32 `json:"handle"`
		PlaintextB64 string `json:"plaintext_b64"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, err
	}
	pt, err := unb64(out.PlaintextB64)
	if err != nil {
		return nil, nil, err
	}
	return &Session{handle: out.Handle, revocations: rev}, pt, nil
}

func AcceptSession(cfg *NamespaceConfig, me *PrivateBundle, envelope []byte, context, myIDJSON string) (*Session, []byte, error) {
	now := currentUnixS()
	return AcceptSessionAt(cfg, me, envelope, context, myIDJSON, &now, nil)
}

func (s *Session) getHandle() (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return 0, ErrDisposed
	}
	return s.handle, nil
}

func (s *Session) PrepareResponderTurn() error {
	h, err := s.getHandle()
	if err != nil {
		return err
	}
	_, err = invoke("session_prepare_turn", map[string]any{"handle": h}, true)
	return err
}

func (s *Session) Seal(plaintext []byte, theirBundleJSON, context string) ([]byte, error) {
	now := currentUnixS()
	return s.SealAt(plaintext, theirBundleJSON, context, &now, nil)
}

func (s *Session) SealAt(plaintext []byte, theirBundleJSON, context string, nowUnixS *uint64, rev *RevocationStore) ([]byte, error) {
	h, err := s.getHandle()
	if err != nil {
		return nil, err
	}
	effNow := uint64(time.Now().Unix())
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{"handle": h, "plaintext": b64(plaintext), "now_unix_s": effNow}
	if theirBundleJSON != "" && context != "" {
		args["their_bundle_json"] = theirBundleJSON
		args["context"] = context
	}
	if rev == nil {
		rev = s.revocations
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return nil, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("session_seal", args, true)
	if err != nil {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

func (s *Session) Open(envelope []byte) (SessionOpenOutcome, error) {
	now := currentUnixS()
	return s.OpenAt(envelope, &now, nil)
}

func (s *Session) OpenAt(envelope []byte, nowUnixS *uint64, rev *RevocationStore) (SessionOpenOutcome, error) {
	h, err := s.getHandle()
	if err != nil {
		return SessionOpenOutcome{Status: "drop"}, err
	}
	effNow := uint64(time.Now().Unix())
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{"handle": h, "envelope": b64(envelope), "now_unix_s": effNow}
	if rev == nil {
		rev = s.revocations
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return SessionOpenOutcome{Status: "drop"}, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("session_open", args, true)
	if err != nil {
		return SessionOpenOutcome{Status: "drop"}, err
	}
	var dto struct {
		Status       string `json:"status"`
		PlaintextB64 string `json:"plaintext_b64"`
	}
	if err := json.Unmarshal(raw, &dto); err != nil {
		return SessionOpenOutcome{Status: "drop"}, err
	}
	if dto.Status == "opened" {
		pt, err := unb64(dto.PlaintextB64)
		return SessionOpenOutcome{Status: "opened", Plaintext: pt}, err
	}
	return SessionOpenOutcome{Status: dto.Status}, nil
}

func (s *Session) PeerDelegationValid(nowUnixS *uint64, rev *RevocationStore) (bool, error) {
	h, err := s.getHandle()
	if err != nil {
		return false, err
	}
	effNow := currentUnixS()
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{"handle": h, "now_unix_s": effNow}
	if rev == nil {
		rev = s.revocations
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return false, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("session_peer_delegation_valid", args, false)
	if err != nil {
		return false, err
	}
	var out bool
	return out, json.Unmarshal(raw, &out)
}

func (s *Session) MatchesHeaderTag(envelope []byte) (bool, error) {
	h, err := s.getHandle()
	if err != nil {
		return false, err
	}
	raw, err := invoke("session_matches_header_tag", map[string]any{"handle": h, "envelope": b64(envelope)}, false)
	if err != nil {
		return false, err
	}
	var out bool
	return out, json.Unmarshal(raw, &out)
}

func (s *Session) SafetyNumber() (string, error) {
	h, err := s.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("session_safety_number", map[string]any{"handle": h}, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func (s *Session) SessionHash() ([]byte, error) {
	h, err := s.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("session_hash_b64", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

func (s *Session) PeerIdentity() (*Fingerprint, error) {
	h, err := s.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("session_peer_identity", map[string]any{"handle": h}, false)
	if err != nil || string(raw) == "null" {
		return nil, err
	}
	var fp Fingerprint
	return &fp, json.Unmarshal(raw, &fp)
}

func (s *Session) PeerDelegation() (*PeerDelegationInfo, error) {
	h, err := s.getHandle()
	if err != nil {
		return nil, err
	}
	raw, err := invoke("session_peer_delegation", map[string]any{"handle": h}, false)
	if err != nil || string(raw) == "null" {
		return nil, err
	}
	var info PeerDelegationInfo
	return &info, json.Unmarshal(raw, &info)
}

func (s *Session) ExportSealed(storageKey []byte, guard *SealedStateGuard) (SealedExport, error) {
	sh, err := s.getHandle()
	if err != nil {
		return SealedExport{}, err
	}
	gh, err := guard.getHandle()
	if err != nil {
		return SealedExport{}, err
	}
	raw, err := invoke("session_export_sealed", map[string]any{"handle": sh, "storage_key": b64(storageKey), "guard": gh}, true)
	if err != nil {
		return SealedExport{}, err
	}
	var dto struct {
		BlobB64      string `json:"blob_b64"`
		Generation   uint64 `json:"generation"`
		SaveTokenB64 string `json:"save_token_b64"`
	}
	if err := json.Unmarshal(raw, &dto); err != nil {
		return SealedExport{}, err
	}
	blob, err := unb64(dto.BlobB64)
	if err != nil {
		return SealedExport{}, err
	}
	tok, err := unb64(dto.SaveTokenB64)
	return SealedExport{Blob: blob, Generation: dto.Generation, SaveToken: tok}, err
}

func ImportSealedSession(cfg *NamespaceConfig, storageKey, blob []byte, expected *SealedStateGuard) (*Session, *SealedStateGuard, error) {
	now := currentUnixS()
	return ImportSealedSessionAt(cfg, storageKey, blob, expected, &now, nil)
}

func ImportSealedSessionAt(cfg *NamespaceConfig, storageKey, blob []byte, expected *SealedStateGuard, nowUnixS *uint64, rev *RevocationStore) (*Session, *SealedStateGuard, error) {
	ch, err := cfg.getHandle()
	if err != nil {
		return nil, nil, err
	}
	eh, err := expected.getHandle()
	if err != nil {
		return nil, nil, err
	}
	effNow := uint64(time.Now().Unix())
	if nowUnixS != nil {
		effNow = *nowUnixS
	}
	args := map[string]any{
		"config":         ch,
		"storage_key":    b64(storageKey),
		"blob":           b64(blob),
		"expected_guard": eh,
		"now_unix_s":     effNow,
	}
	if rev != nil {
		rh, err := rev.getHandle()
		if err != nil {
			return nil, nil, err
		}
		args["revocations"] = rh
	}
	raw, err := invoke("session_import_sealed", args, false)
	if err != nil {
		return nil, nil, err
	}
	var out struct {
		Session uint32 `json:"session"`
		Guard   uint32 `json:"guard"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, err
	}
	return &Session{handle: out.Session, revocations: rev}, &SealedStateGuard{handle: out.Guard}, nil
}

func (s *Session) Close() error {
	s.mu.Lock()
	h := s.handle
	s.handle = 0
	s.mu.Unlock()
	freeHandle(h)
	return nil
}

func (s *Session) String() string   { return "<redacted>" }
func (s *Session) GoString() string { return "<redacted>" }

// Helper functions.
func GeneratePeerID() (string, error) {
	raw, err := invoke("generate_peer_id", nil, true)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func DeriveRoomID(secret *RoomSecret, cfg *NamespaceConfig) (string, error) {
	sh, err := secret.getHandle()
	if err != nil {
		return "", err
	}
	ch, err := cfg.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("derive_room_id", map[string]any{"secret": sh, "config": ch}, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func ParsePublicBundleBase64Url(b64url string) (string, bool) {
	raw, err := invoke("parse_public_bundle_b64url", map[string]any{"b64url": b64url}, false)
	if err != nil || string(raw) == "null" {
		return "", false
	}
	return string(raw), true
}

func ScrubIceCandidate(candidate string, allowDirect bool) (string, bool) {
	raw, err := invoke("scrub_ice_candidate", map[string]any{"candidate": candidate, "allow_direct": allowDirect}, false)
	if err != nil || string(raw) == "null" {
		return "", false
	}
	var out string
	if json.Unmarshal(raw, &out) != nil {
		return "", false
	}
	return out, true
}

func SanitizeAndValidateSdp(sdp string, allowDirect bool) (string, bool) {
	raw, err := invoke("sanitize_and_validate_sdp", map[string]any{"sdp": sdp, "allow_direct": allowDirect}, false)
	if err != nil || string(raw) == "null" {
		return "", false
	}
	var out string
	if json.Unmarshal(raw, &out) != nil {
		return "", false
	}
	return out, true
}

// InvokeRaw exposes raw WASM ops for tests inside this module.
func invokeOp(op string, args map[string]any, needEntropy bool) (json.RawMessage, error) {
	return invoke(op, args, needEntropy)
}
