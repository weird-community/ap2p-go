package ap2p

import "sync"

type IceCandidatePayload struct {
	Candidate     string
	SdpMid        *string
	SdpMLineIndex *uint32
}

type RtcCallbacks struct {
	OnLocalOffer        func(sdp string)
	OnLocalAnswer       func(sdp string)
	OnLocalIceCandidate func(cand *IceCandidatePayload)
	OnDcOpen            func()
	OnDcClosed          func()
	OnDcText            func(text string)
	OnDcBinary          func(data []byte)
}

type RtcPeerAdapter interface {
	CreateOffer()
	CreateAnswer(remoteSdp string)
	SetRemoteAnswer(remoteSdp string)
	AddIceCandidate(cand *IceCandidatePayload)
	SendText(text string)
	SendBinary(data []byte)
	Close()
}

type RtcFactory func(peerID, channelLabel string, relayOnly, iceRestart bool, cbs RtcCallbacks) RtcPeerAdapter

// LoopbackRtcRegistry records relayOnly flags for testing trusted_direct isolation.
type LoopbackRtcRegistry struct {
	mu       sync.Mutex
	recorded map[string]bool
}

func NewLoopbackRtcRegistry() *LoopbackRtcRegistry {
	return &LoopbackRtcRegistry{recorded: make(map[string]bool)}
}

func (r *LoopbackRtcRegistry) FactoryFor(owner string) RtcFactory {
	return func(remote, _ string, relayOnly, _ bool, _ RtcCallbacks) RtcPeerAdapter {
		r.mu.Lock()
		r.recorded[owner+"->"+remote] = relayOnly
		r.mu.Unlock()
		return dummyRtcAdapter{}
	}
}

func (r *LoopbackRtcRegistry) RecordedRelayOnly(owner, remote string) (bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.recorded[owner+"->"+remote]
	return v, ok
}

type dummyRtcAdapter struct{}

func (dummyRtcAdapter) CreateOffer()                             {}
func (dummyRtcAdapter) CreateAnswer(string)                      {}
func (dummyRtcAdapter) SetRemoteAnswer(string)                   {}
func (dummyRtcAdapter) AddIceCandidate(*IceCandidatePayload)     {}
func (dummyRtcAdapter) SendText(string)                          {}
func (dummyRtcAdapter) SendBinary([]byte)                        {}
func (dummyRtcAdapter) Close()                                   {}
