package ap2p

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBlobMerkleVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("spec", "vectors", "blob-merkle.json"))
	if os.IsNotExist(err) {
		raw, err = os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "blob-merkle.json"))
	}
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ChunkSize       uint32         `json:"chunk_size"`
		KeyB64URL       string         `json:"key_b64url"`
		PlaintextHex    string         `json:"plaintext_hex"`
		Descriptor      BlobDescriptor `json:"descriptor"`
		CarLen          int            `json:"car_len"`
		MerkleRootB64   string         `json:"merkle_root_b64url"`
		Chunk1CTB64     string         `json:"chunk_1_ct_b64"`
		Chunk1ProofHex  string         `json:"chunk_1_proof_hex"`
		SampleRawCIDB32 string         `json:"sample_raw_cid_base32"`
		SampleRawCIDHex string         `json:"sample_raw_cid_hex"`
		Ap2fSampleHex   string         `json:"ap2f_sample_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pt, _ := hex.DecodeString(v.PlaintextHex)
	desc, carBytes, err := PackEncryptedBlobToCar(pt, v.KeyB64URL, v.ChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if desc != v.Descriptor {
		t.Fatalf("descriptor mismatch: %+v != %+v", desc, v.Descriptor)
	}
	if len(carBytes) != v.CarLen {
		t.Fatalf("car len mismatch: %d != %d", len(carBytes), v.CarLen)
	}
	round, err := UnpackAndDecryptCar(carBytes, desc, DefaultMaxCarBytes)
	if err != nil || !bytes.Equal(round, pt) {
		t.Fatalf("roundtrip failed: %v", err)
	}
	if !VerifyBlobPlaintext(desc, pt) {
		t.Fatal("verify plaintext should succeed")
	}
	if VerifyBlobPlaintext(desc, make([]byte, len(pt))) {
		t.Fatal("verify wrong plaintext should fail")
	}
	sampleCid, err := Cidv1RawFromBytes([]byte("ap2p-merkle-vector"))
	if err != nil || hex.EncodeToString(sampleCid) != v.SampleRawCIDHex {
		t.Fatalf("sample cid hex mismatch: %v", err)
	}
	b32, err := Cidv1ToBase32(sampleCid)
	if err != nil || b32 != v.SampleRawCIDB32 {
		t.Fatalf("sample cid b32 mismatch: %s %v", b32, err)
	}
	ct1, _ := base64.StdEncoding.DecodeString(v.Chunk1CTB64)
	proof1, _ := hex.DecodeString(v.Chunk1ProofHex)
	root, _ := base64.RawURLEncoding.DecodeString(v.MerkleRootB64)
	if !VerifyBlobMerkleProof(ct1, proof1, root) {
		t.Fatal("merkle proof should verify")
	}
	if VerifyBlobMerkleProof([]byte("bad"), proof1, root) {
		t.Fatal("tampered merkle proof should fail")
	}
	ap2fBytes, _ := hex.DecodeString(v.Ap2fSampleHex)
	f, err := DecodeAp2fFrame(ap2fBytes)
	if err != nil || f == nil || f.Kind != 3 || f.Index != 1 || f.Total != 3 || f.TargetPeer != "0f1e2d3c4b5a69788796a5b4c3d2e1f0" {
		t.Fatalf("ap2f decode mismatch: %+v err=%v", f, err)
	}
}

func TestPinClientFailoverAndAp2fResume(t *testing.T) {
	makeSrv := func(tok string) (*httptest.Server, *bool) {
		var mu sync.Mutex
		cars := map[string][]byte{}
		blocks := map[string][]byte{}
		corrupt := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/pin-credentials" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"token":"` + tok + `","ttl":3600}`))
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+tok {
				w.WriteHeader(401)
				return
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == "POST" && r.URL.Path == "/pins/v1/car":
				cars["root"] = body
				w.WriteHeader(201)
			case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/pins/v1/car/"):
				d, ok := cars["root"]
				if !ok {
					w.WriteHeader(404)
					return
				}
				cp := append([]byte(nil), d...)
				if corrupt {
					corrupt = false
					cp[len(cp)-1] ^= 0xff
				}
				w.Header().Set("Content-Type", "application/vnd.ipld.car")
				_, _ = w.Write(cp)
			case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/pins/v1/blocks/"):
				blocks[strings.TrimPrefix(r.URL.Path, "/pins/v1/blocks/")] = body
				w.WriteHeader(201)
			case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/pins/v1/blocks/"):
				d, ok := blocks[strings.TrimPrefix(r.URL.Path, "/pins/v1/blocks/")]
				if !ok {
					w.WriteHeader(404)
					return
				}
				_, _ = w.Write(d)
			case r.Method == "HEAD" && strings.HasPrefix(r.URL.Path, "/pins/v1/blocks/"):
				if _, ok := blocks[strings.TrimPrefix(r.URL.Path, "/pins/v1/blocks/")]; ok {
					w.WriteHeader(200)
				} else {
					w.WriteHeader(404)
				}
			case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/pins/v1/pins/"):
				delete(cars, "root")
				w.WriteHeader(200)
			default:
				w.WriteHeader(404)
			}
		}))
		return srv, &corrupt
	}
	s1, corrupt1 := makeSrv("g1")
	defer s1.Close()
	s2, _ := makeSrv("g2")
	defer s2.Close()

	client, err := NewPinClient(PinClientOptions{
		Endpoints: []PinEndpoint{{BaseURL: s1.URL}, {BaseURL: s2.URL}},
	})
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 20000)
	for i := range data {
		data[i] = byte((i*23 + 9) & 0xff)
	}
	ctx := context.Background()
	desc, err := client.PutBlob(ctx, data, 4096)
	if err != nil {
		t.Fatal(err)
	}
	*corrupt1 = true
	got, err := client.GetBlob(ctx, desc, 0)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("failover get failed: %v", err)
	}
	cid, err := client.PutBlock(ctx, []byte("go-blk"))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := client.HasBlock(ctx, cid); !ok {
		t.Fatal("expected block present")
	}
	if blk, err := client.GetBlock(ctx, cid); err != nil || string(blk) != "go-blk" {
		t.Fatalf("get block failed: %v", err)
	}
	if err := client.DeletePin(ctx, desc.CID); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPinClient(PinClientOptions{BaseURL: "http://abc.onion"}); err == nil {
		t.Fatal("expected .onion without proxy rejection")
	}

	alice := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bob := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	mallory := "cccccccccccccccccccccccccccccccc"
	sender, err := NewBlobSender(bob, data, 4096, 3)
	if err != nil {
		t.Fatal(err)
	}
	recv := NewBlobReceiver(bob, 0, 0)
	offer, err := sender.OfferFrame()
	if err != nil {
		t.Fatal(err)
	}
	r0, _ := recv.HandleFrame(alice, offer)
	win := sender.HandleFrame(bob, r0[0])
	if len(win) != 3 {
		t.Fatalf("expected 3 frames, got %d", len(win))
	}
	forged := append([]byte(nil), win[0]...)
	forged[len(forged)-1] ^= 1
	if reps, _ := recv.HandleFrame(alice, forged); len(reps) != 0 {
		t.Fatal("forged chunk must be dropped")
	}
	if reps, _ := recv.HandleFrame(mallory, win[0]); len(reps) != 0 {
		t.Fatal("third-peer chunk must be dropped")
	}
	recv.HandleFrame(alice, win[0])
	resume := recv.ResumeRequest(sender.TransferIDHex)
	q := sender.HandleFrame(bob, resume)
	doneID := ""
	for len(q) > 0 {
		f := q[0]
		q = q[1:]
		acks, done := recv.HandleFrame(alice, f)
		if done != "" {
			doneID = done
		}
		for _, a := range acks {
			q = append(q, sender.HandleFrame(bob, a)...)
		}
	}
	if doneID != sender.TransferIDHex {
		t.Fatalf("expected completion, got %q", doneID)
	}
	gotStream := recv.TakeCompleted(sender.TransferIDHex)
	if !bytes.Equal(gotStream, data) {
		t.Fatal("reassembled payload mismatch")
	}
	if !VerifyBlobPlaintext(sender.Descriptor, gotStream) {
		t.Fatal("streamed descriptor failed canonical VerifyBlobPlaintext")
	}
	// Forged Ack(total) + RangeRequest(0, total) stays bounded by window (no wrap/stall).
	sw, err := NewBlobSender(bob, data, 4096, 3)
	if err != nil {
		t.Fatal(err)
	}
	totalChunks := uint32((len(data) + 4095) / 4096)
	ackBody := make([]byte, 4)
	binary.BigEndian.PutUint32(ackBody, totalChunks)
	fakeAck, _ := EncodeAp2fFrame(Ap2fFrame{Kind: 0x04, TransferID: sw.TransferID, Index: totalChunks, Total: totalChunks, TargetPeer: alice, Body: ackBody})
	if len(sw.HandleFrame(bob, fakeAck)) != 0 {
		t.Fatal("forged ack must be ignored")
	}
	rrBody := make([]byte, 8)
	binary.BigEndian.PutUint32(rrBody[4:8], totalChunks)
	rrFrame, _ := EncodeAp2fFrame(Ap2fFrame{Kind: 0x02, TransferID: sw.TransferID, Index: 0, Total: totalChunks, TargetPeer: alice, Body: rrBody})
	if n := len(sw.HandleFrame(bob, rrFrame)); n != 3 {
		t.Fatalf("expected 3 frames within window, got %d", n)
	}
	// Hostile Offers drop cleanly.
	for _, bad := range []string{"[]", "null"} {
		badOffer, _ := EncodeAp2fFrame(Ap2fFrame{Kind: 0x01, TransferID: bytes.Repeat([]byte{0x77}, 16), Index: 0, Total: 1, TargetPeer: bob, Body: []byte(bad)})
		if reps, _ := recv.HandleFrame(alice, badOffer); len(reps) != 0 {
			t.Fatal("hostile offer must drop")
		}
	}
}

func TestPinTransferTimeout(t *testing.T) {
	cases := []struct {
		n    int
		want time.Duration
	}{
		{-1, 45 * time.Second},
		{0, 45 * time.Second},
		{1, 45 * time.Second},
		{30 * 65536, 45 * time.Second},
		{30*65536 + 1, 46 * time.Second},
		{32 * 1024 * 1024, 527 * time.Second},
		{64 * 1024 * 1024, 1039 * time.Second},
	}
	for _, tc := range cases {
		if got := pinTransferTimeout(tc.n); got != tc.want {
			t.Fatalf("pinTransferTimeout(%d) = %v, want %v", tc.n, got, tc.want)
		}
	}
}
