package ap2p

import (
	"encoding/json"
	"errors"
	"runtime"
	"sync"
)

// SFrameKidParts represents an unpacked 64-bit SFrame KID.
type SFrameKidParts struct {
	Epoch       []byte
	RatchetStep uint32
	StreamSlot  uint8
}

// SFrameHeader represents a decoded canonical minimal RFC 9605 header.
type SFrameHeader struct {
	KidHex     string
	CtrHex     string
	EncodedLen int
}

// DerivedSFrameKey holds derived RFC 9605 AES_256_GCM_SHA512_128 material for a KID.
type DerivedSFrameKey struct {
	KidHex string
	Key    []byte
	Salt   []byte
}

// MediaRtcPolicy describes whether media WebRTC is permitted and whether it must use relay-only ICE.
type MediaRtcPolicy struct {
	Allowed   bool `json:"allowed"`
	RelayOnly bool `json:"relay_only"`
}

func MakeSFrameKid(epoch []byte, ratchetStep uint32, streamSlot uint8) (string, error) {
	raw, err := invoke("sframe_make_kid", map[string]any{
		"epoch":        b64(epoch),
		"ratchet_step": ratchetStep,
		"stream_slot":  uint32(streamSlot),
	}, false)
	if err != nil {
		return "", err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	return out, nil
}

func SplitSFrameKid(kidHex string) (SFrameKidParts, error) {
	raw, err := invoke("sframe_split_kid", map[string]any{"kid_hex": kidHex}, false)
	if err != nil {
		return SFrameKidParts{}, err
	}
	var res struct {
		EpochB64    string `json:"epoch_b64"`
		RatchetStep uint32 `json:"ratchet_step"`
		StreamSlot  uint8  `json:"stream_slot"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return SFrameKidParts{}, err
	}
	ep, err := unb64(res.EpochB64)
	if err != nil {
		return SFrameKidParts{}, err
	}
	return SFrameKidParts{Epoch: ep, RatchetStep: res.RatchetStep, StreamSlot: res.StreamSlot}, nil
}

func EncodeSFrameHeader(kidHex, ctrHex string) ([]byte, error) {
	raw, err := invoke("sframe_encode_header", map[string]any{
		"kid_hex": kidHex,
		"ctr_hex": ctrHex,
	}, false)
	if err != nil {
		return nil, err
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return unb64(s)
}

func DecodeSFrameHeader(data []byte) (*SFrameHeader, error) {
	raw, err := invoke("sframe_decode_header", map[string]any{"bytes": b64(data)}, false)
	if err != nil || string(raw) == "null" {
		return nil, err
	}
	var res struct {
		KidHex     string `json:"kid_hex"`
		CtrHex     string `json:"ctr_hex"`
		EncodedLen int    `json:"encoded_len"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	return &SFrameHeader{KidHex: res.KidHex, CtrHex: res.CtrHex, EncodedLen: res.EncodedLen}, nil
}

// MediaEpochKey wraps a redacted WASM MediaEpochKey handle.
type MediaEpochKey struct {
	mu     sync.Mutex
	handle uint32
}

func newMediaEpochKey(h uint32) *MediaEpochKey {
	k := &MediaEpochKey{handle: h}
	runtime.SetFinalizer(k, func(obj *MediaEpochKey) { _ = obj.Close() })
	return k
}

func (k *MediaEpochKey) getHandle() (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.handle == 0 {
		return 0, ErrDisposed
	}
	return k.handle, nil
}

func (k *MediaEpochKey) Info() (epoch []byte, gen uint64, senderPeerID string, err error) {
	h, err := k.getHandle()
	if err != nil {
		return nil, 0, "", err
	}
	raw, err := invoke("media_key_info", map[string]any{"handle": h}, false)
	if err != nil {
		return nil, 0, "", err
	}
	var res struct {
		EpochB64     string `json:"epoch_b64"`
		Gen          uint64 `json:"gen"`
		SenderPeerID string `json:"sender_peer_id"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, 0, "", err
	}
	ep, err := unb64(res.EpochB64)
	return ep, res.Gen, res.SenderPeerID, err
}

func (k *MediaEpochKey) DeriveStepKey(ratchetStep uint32, streamSlot uint8) (DerivedSFrameKey, error) {
	h, err := k.getHandle()
	if err != nil {
		return DerivedSFrameKey{}, err
	}
	raw, err := invoke("media_key_derive_step", map[string]any{
		"handle":       h,
		"ratchet_step": ratchetStep,
		"stream_slot":  uint32(streamSlot),
	}, false)
	if err != nil {
		return DerivedSFrameKey{}, err
	}
	var res struct {
		KidHex  string `json:"kid_hex"`
		KeyB64  string `json:"key_b64"`
		SaltB64 string `json:"salt_b64"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return DerivedSFrameKey{}, err
	}
	key, err := unb64(res.KeyB64)
	if err != nil {
		return DerivedSFrameKey{}, err
	}
	salt, err := unb64(res.SaltB64)
	if err != nil {
		return DerivedSFrameKey{}, err
	}
	return DerivedSFrameKey{KidHex: res.KidHex, Key: key, Salt: salt}, nil
}

func (k *MediaEpochKey) Close() error {
	k.mu.Lock()
	h := k.handle
	k.handle = 0
	k.mu.Unlock()
	freeHandle(h)
	return nil
}

func (k *MediaEpochKey) String() string   { return "<redacted>" }
func (k *MediaEpochKey) GoString() string { return "<redacted>" }

// SFrameSender is a stateful per-track encryptor backed by ap2p-core.
type SFrameSender struct {
	mu     sync.Mutex
	handle uint32
}

func NewSFrameSender(epochKey *MediaEpochKey, streamSlot uint8) (*SFrameSender, error) {
	args := map[string]any{"stream_slot": uint32(streamSlot)}
	if epochKey != nil {
		kh, err := epochKey.getHandle()
		if err != nil {
			return nil, err
		}
		args["epoch_key"] = kh
	}
	h, err := invokeHandle("sframe_sender_new", args, false)
	if err != nil {
		return nil, err
	}
	s := &SFrameSender{handle: h}
	runtime.SetFinalizer(s, func(obj *SFrameSender) { _ = obj.Close() })
	return s, nil
}

func (s *SFrameSender) InstallEpoch(epochKey *MediaEpochKey) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return "", ErrDisposed
	}
	kh, err := epochKey.getHandle()
	if err != nil {
		return "", err
	}
	raw, err := invoke("sframe_sender_install_epoch", map[string]any{"handle": s.handle, "epoch_key": kh}, false)
	if err != nil {
		return "", err
	}
	var kid string
	return kid, json.Unmarshal(raw, &kid)
}

func (s *SFrameSender) RatchetForward() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return "", ErrDisposed
	}
	raw, err := invoke("sframe_sender_ratchet", map[string]any{"handle": s.handle}, false)
	if err != nil {
		return "", err
	}
	var kid string
	return kid, json.Unmarshal(raw, &kid)
}

func (s *SFrameSender) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return ErrDisposed
	}
	_, err := invoke("sframe_sender_clear", map[string]any{"handle": s.handle}, false)
	return err
}

func (s *SFrameSender) Seal(frame, metadata []byte, unencryptedPrefixBytes uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return nil, ErrDisposed
	}
	raw, err := invoke("sframe_sender_seal", map[string]any{
		"handle":                   s.handle,
		"frame":                    b64(frame),
		"metadata":                 b64(metadata),
		"unencrypted_prefix_bytes": unencryptedPrefixBytes,
	}, false)
	if err != nil {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

func (s *SFrameSender) Close() error {
	s.mu.Lock()
	h := s.handle
	s.handle = 0
	s.mu.Unlock()
	freeHandle(h)
	return nil
}

func (s *SFrameSender) String() string   { return "<redacted>" }
func (s *SFrameSender) GoString() string { return "<redacted>" }

// SFrameReceiver is a stateful per-peer decryptor backed by ap2p-core.
type SFrameReceiver struct {
	mu     sync.Mutex
	handle uint32
}

func NewSFrameReceiver(senderPeerID string) (*SFrameReceiver, error) {
	h, err := invokeHandle("sframe_receiver_new", map[string]any{"sender_peer_id": senderPeerID}, false)
	if err != nil {
		return nil, err
	}
	r := &SFrameReceiver{handle: h}
	runtime.SetFinalizer(r, func(obj *SFrameReceiver) { _ = obj.Close() })
	return r, nil
}

func (r *SFrameReceiver) InstallEpoch(epochKey *MediaEpochKey, nowMs uint64, purgePrior bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handle == 0 {
		return false, ErrDisposed
	}
	if epochKey == nil {
		return false, errors.New("nil epoch key")
	}
	kh, err := epochKey.getHandle()
	if err != nil {
		return false, err
	}
	raw, err := invoke("sframe_receiver_install_epoch", map[string]any{
		"handle":      r.handle,
		"epoch_key":   kh,
		"now_ms":      nowMs,
		"purge_prior": purgePrior,
	}, false)
	if err != nil {
		return false, err
	}
	var ok bool
	return ok, json.Unmarshal(raw, &ok)
}

func (r *SFrameReceiver) PurgePriorEpochs() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handle == 0 {
		return ErrDisposed
	}
	_, err := invoke("sframe_receiver_purge_prior", map[string]any{"handle": r.handle}, false)
	return err
}

func (r *SFrameReceiver) Clear() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handle == 0 {
		return ErrDisposed
	}
	_, err := invoke("sframe_receiver_clear", map[string]any{"handle": r.handle}, false)
	return err
}

func (r *SFrameReceiver) Open(nowMs uint64, frame, metadata []byte, unencryptedPrefixBytes uint32) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handle == 0 {
		return nil, ErrDisposed
	}
	raw, err := invoke("sframe_receiver_open", map[string]any{
		"handle":                   r.handle,
		"now_ms":                   nowMs,
		"frame":                    b64(frame),
		"metadata":                 b64(metadata),
		"unencrypted_prefix_bytes": unencryptedPrefixBytes,
	}, false)
	if err != nil || string(raw) == "null" {
		return nil, err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return unb64(out)
}

func (r *SFrameReceiver) Close() error {
	r.mu.Lock()
	h := r.handle
	r.handle = 0
	r.mu.Unlock()
	freeHandle(h)
	return nil
}

func (r *SFrameReceiver) String() string   { return "<redacted>" }
func (r *SFrameReceiver) GoString() string { return "<redacted>" }
