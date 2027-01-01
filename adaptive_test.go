package ap2p

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var testB32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func testPackCar(rootCID string, blks []pinChunk) []byte {
	rootBytes, _ := testB32.DecodeString(strings.TrimPrefix(rootCID, "b"))
	hdr := append([]byte{0xa2, 0x65, 'r', 'o', 'o', 't', 's', 0x81, 0xd8, 42, 0x58, 37, 0x00}, rootBytes...)
	hdr = append(hdr, 0x67, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0x01)
	var out []byte
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(hdr)))
	out = append(out, tmp[:n]...)
	out = append(out, hdr...)
	for _, b := range blks {
		cb, _ := testB32.DecodeString(strings.TrimPrefix(b.cid, "b"))
		n = binary.PutUvarint(tmp[:], uint64(len(cb)+len(b.data)))
		out = append(out, tmp[:n]...)
		out = append(out, cb...)
		out = append(out, b.data...)
	}
	return out
}

func testUnpackCar(data []byte) (string, []pinChunk) {
	hlen, n := binary.Uvarint(data)
	off := n
	hdr := data[off : off+int(hlen)]
	root := "b" + testB32.EncodeToString(hdr[13:49])
	off += int(hlen)
	var blks []pinChunk
	for off < len(data) {
		slen, sn := binary.Uvarint(data[off:])
		off += sn
		cid := "b" + testB32.EncodeToString(data[off:off+36])
		body := append([]byte(nil), data[off+36:off+int(slen)]...)
		off += int(slen)
		blks = append(blks, pinChunk{cid: cid, data: body})
	}
	return root, blks
}

func TestAdaptivePinsCrossModeFallbackAndRepair(t *testing.T) {
	if got := pinTransferTimeout(0); got != 45*time.Second {
		t.Fatalf("pinTransferTimeout(0) = %v, want 45s", got)
	}
	if got := pinBlockTimeout(65536); got != 79*time.Second {
		t.Fatalf("pinBlockTimeout(65536) = %v, want 79s", got)
	}

	var mu sync.Mutex
	blocks := map[string][]byte{}
	pins := map[string][]string{}
	forceCarPost, forceCarGet := 0, 0
	force409, dropMissingOnce := false, false
	tamperCID := ""
	headProbes, carPosts, carGets, commits := 0, 0, 0, 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/pins/v1/car":
			carPosts++
			if forceCarPost != 0 {
				w.WriteHeader(forceCarPost)
				_, _ = w.Write([]byte(`{"error":"car_too_large"}`))
				return
			}
			root, blks := testUnpackCar(body)
			refs := make([]string, 0, len(blks))
			for _, b := range blks {
				blocks[b.cid] = b.data
				refs = append(refs, b.cid)
			}
			pins[root] = refs
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"cid":"` + root + `"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/pins/v1/car/"):
			carGets++
			if forceCarGet != 0 {
				w.WriteHeader(forceCarGet)
				_, _ = w.Write([]byte(`{"error":"car_too_large"}`))
				return
			}
			cid := strings.TrimPrefix(r.URL.Path, "/pins/v1/car/")
			refs, ok := pins[cid]
			if !ok {
				w.WriteHeader(404)
				return
			}
			var blks []pinChunk
			for _, c := range refs {
				blks = append(blks, pinChunk{cid: c, data: blocks[c]})
			}
			w.Header().Set("Content-Type", "application/vnd.ipld.car")
			_, _ = w.Write(testPackCar(cid, blks))
		case r.Method == http.MethodHead && strings.HasPrefix(r.URL.Path, "/pins/v1/blocks/"):
			headProbes++
			cid := strings.TrimPrefix(r.URL.Path, "/pins/v1/blocks/")
			if _, ok := blocks[cid]; ok {
				w.WriteHeader(200)
			} else {
				w.WriteHeader(404)
			}
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/pins/v1/blocks/"):
			cid := strings.TrimPrefix(r.URL.Path, "/pins/v1/blocks/")
			blocks[cid] = body
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"cid":"` + cid + `"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/pins/v1/blocks/"):
			cid := strings.TrimPrefix(r.URL.Path, "/pins/v1/blocks/")
			d, ok := blocks[cid]
			if !ok {
				w.WriteHeader(404)
				return
			}
			out := append([]byte(nil), d...)
			if tamperCID != "" && cid == tamperCID {
				out[len(out)-1] ^= 1
			}
			_, _ = w.Write(out)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/pins/v1/pins/"):
			commits++
			if force409 {
				w.WriteHeader(409)
				_, _ = w.Write([]byte(`{"error":"pin_exists"}`))
				return
			}
			cid := strings.TrimPrefix(r.URL.Path, "/pins/v1/pins/")
			var m struct {
				Chunks []string `json:"chunks"`
			}
			_ = json.Unmarshal(body, &m)
			if dropMissingOnce {
				dropMissingOnce = false
				delete(blocks, m.Chunks[0])
				w.WriteHeader(400)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "missing_blocks", "missing": []string{m.Chunks[0]}})
				return
			}
			var missing []string
			for _, c := range m.Chunks {
				if _, ok := blocks[c]; !ok {
					missing = append(missing, c)
				}
			}
			if len(missing) > 0 {
				w.WriteHeader(400)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "missing_blocks", "missing": missing})
				return
			}
			blocks[cid] = body
			seen := map[string]bool{}
			refs := []string{cid}
			for _, c := range m.Chunks {
				if !seen[c] {
					seen[c] = true
					refs = append(refs, c)
				}
			}
			pins[cid] = refs
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"cid":"` + cid + `","deduped":false}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	client, err := NewPinClient(PinClientOptions{BaseURL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 20000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	ctx := context.Background()

	dCar, err := client.PutBlob(ctx, payload, 4096)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.GetBlob(ctx, dCar, 0)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("CAR roundtrip failed: %v", err)
	}
	mu.Lock()
	if carPosts != 1 || carGets != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 CAR post/get, got %d/%d", carPosts, carGets)
	}
	mu.Unlock()

	dCh, err := client.PutBlobChunked(ctx, payload, PinTransferOptions{ChunkSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	got, err = client.GetBlob(ctx, dCh, 0)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("chunked->CAR failed: %v", err)
	}
	got, err = client.GetBlobChunked(ctx, dCar, PinTransferOptions{})
	if err != nil || string(got) != string(payload) {
		t.Fatalf("CAR->chunked failed: %v", err)
	}

	mu.Lock()
	forceCarPost, forceCarGet, dropMissingOnce = 413, 413, true
	mu.Unlock()
	dFb, err := client.PutBlob(ctx, payload, 4096)
	if err != nil {
		t.Fatal(err)
	}
	got, err = client.GetBlob(ctx, dFb, 0)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("fallback failed: %v", err)
	}
	mu.Lock()
	if headProbes == 0 || commits < 2 {
		mu.Unlock()
		t.Fatalf("expected head probes and commits, got %d / %d", headProbes, commits)
	}
	force409 = true
	mu.Unlock()

	if _, err := client.PutBlobChunked(ctx, payload, PinTransferOptions{ChunkSize: 4096}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 error, got %v", err)
	}

	mu.Lock()
	force409 = false
	tamperCID = pins[dCar.CID][1]
	mu.Unlock()
	if _, err := client.GetBlobChunked(ctx, dCar, PinTransferOptions{}); err == nil {
		t.Fatal("expected Merkle tamper failure")
	}
}

func TestMailboxAdaptivePollLimitFallback(t *testing.T) {
	var mu sync.Mutex
	var msgs []map[string]string
	var limits []int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPost {
			mu.Lock()
			seq := strconv.Itoa(len(msgs) + 1)
			msgs = append(msgs, map[string]string{"seq": seq, "payload": base64.StdEncoding.EncodeToString(body)})
			mu.Unlock()
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"seq":"` + seq + `"}`))
			return
		}
		if r.Method == http.MethodGet {
			after, _ := strconv.Atoi(r.URL.Query().Get("after"))
			lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			mu.Lock()
			limits = append(limits, lim)
			mu.Unlock()
			if lim > 5 {
				time.Sleep(350 * time.Millisecond)
				_, _ = w.Write([]byte(`{"messages":[],"has_more":false}`))
				return
			}
			mu.Lock()
			var filtered []map[string]string
			for _, m := range msgs {
				sn, _ := strconv.Atoi(m["seq"])
				if sn > after {
					filtered = append(filtered, m)
				}
			}
			hasMore := len(filtered) > lim
			if len(filtered) > lim {
				filtered = filtered[:lim]
			}
			oldest := "0"
			if len(msgs) > 0 {
				oldest = msgs[0]["seq"]
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"oldest_seq": oldest, "messages": filtered, "has_more": hasMore})
		}
	}))
	defer srv.Close()

	cfg, err := NewNamespaceConfig("app-a", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.Close()
	secBytes := make([]byte, 32)
	for i := range secBytes {
		secBytes[i] = 7
	}
	sec, err := RoomSecretFromBytes(secBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer sec.Close()
	mb, err := NewMailboxClient(MailboxOptions{
		BaseURL:     srv.URL,
		Config:      cfg,
		Secret:      sec,
		Token:       "tok",
		Rotation:    MailboxRotation{Mode: "daily_utc", LookbackDays: 0},
		PollTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close()
	ctx := context.Background()
	for i := 0; i < 7; i++ {
		if _, err := mb.DepositJSON(ctx, map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := mb.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 7 {
		t.Fatalf("expected 7 messages, got %d", len(got))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(limits) < 2 || limits[0] != 50 {
		t.Fatalf("unexpected limits seen: %v", limits)
	}
	for _, l := range limits[1:] {
		if l != 5 {
			t.Fatalf("expected fallback limit=5, got %v", limits)
		}
	}
}
