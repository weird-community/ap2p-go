package ap2p

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadVec(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("spec", "vectors", name))
	if os.IsNotExist(err) {
		b, err = os.ReadFile(filepath.Join("..", "..", "spec", "vectors", name))
	}
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return m
}

func decB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func decB64u(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func decHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustStr(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		panic(err)
	}
	return s
}

func TestPqCryptoKitVectors(t *testing.T) {
	v := loadVec(t, "pq-cryptokit.json")
	pub, err := invokeOp("xwing_public", map[string]any{"seed": v["xwing_seed"]}, false)
	if err != nil || mustStr(pub) != v["xwing_pub"].(string) {
		t.Fatalf("xwing_public mismatch: %v", err)
	}
	ss, err := invokeOp("xwing_decaps", map[string]any{"seed": v["xwing_seed"], "ct": v["xwing_ct"]}, false)
	if err != nil || mustStr(ss) != v["xwing_ss"].(string) {
		t.Fatalf("xwing_decaps mismatch: %v", err)
	}
	mpub, err := invokeOp("mlkem1024_public", map[string]any{"seed": v["mlkem1024_seed"]}, false)
	if err != nil || mustStr(mpub) != v["mlkem1024_pub"].(string) {
		t.Fatalf("mlkem1024_public mismatch: %v", err)
	}
	mss, err := invokeOp("mlkem1024_decaps", map[string]any{"seed": v["mlkem1024_seed"], "ct": v["mlkem1024_ct"]}, false)
	if err != nil || mustStr(mss) != v["mlkem1024_ss"].(string) {
		t.Fatalf("mlkem1024_decaps mismatch: %v", err)
	}
}

func TestPaddingVectors(t *testing.T) {
	v := loadVec(t, "padding.json")
	for _, ci := range v["cases"].([]any) {
		c := ci.(map[string]any)
		inLen := int(c["input_len"].(float64))
		wantLen := uint64(c["padded_len"].(float64))
		rawLen, err := invokeOp("padded_length", map[string]any{"input_len": inLen}, false)
		var gotLen uint64
		_ = json.Unmarshal(rawLen, &gotLen)
		if err != nil || gotLen != wantLen {
			t.Fatalf("padded_length(%d)=%d want %d", inLen, gotLen, wantLen)
		}
		if sample, ok := c["sample_hex"].(string); ok && sample != "" {
			data := make([]byte, inLen)
			for i := range data {
				data[i] = byte((0x31 + i) & 0xff)
			}
			padded, _ := invokeOp("pad", map[string]any{"data": b64(data)}, false)
			if hex.EncodeToString(decB64(mustStr(padded))) != sample {
				t.Fatalf("pad mismatch for len %d", inLen)
			}
			unp, _ := invokeOp("unpad", map[string]any{"buf": b64(decHex(sample))}, false)
			if !bytes.Equal(decB64(mustStr(unp)), data) {
				t.Fatalf("unpad mismatch for len %d", inLen)
			}
		}
	}
	for _, ni := range v["invalid_lengths"].([]any) {
		n := int(ni.(float64))
		buf := bytes.Repeat([]byte{0x80}, n)
		res, _ := invokeOp("unpad", map[string]any{"buf": b64(buf)}, false)
		if string(res) != "null" {
			t.Fatalf("expected null unpad for len %d", n)
		}
	}
}

func TestRoomAndReplayVectors(t *testing.T) {
	v := loadVec(t, "room.json")
	sec, err := RoomSecretFromBase64Url(v["secret_b64url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := sec.getHandle()
	seen := map[string]bool{}
	for _, di := range v["derivations"].([]any) {
		d := di.(map[string]any)
		cfg, _ := NewNamespaceConfig(d["namespace"].(string), "", "")
		ch, _ := cfg.getHandle()
		rid, _ := DeriveRoomID(sec, cfg)
		if rid != d["room_id"].(string) {
			t.Fatalf("room_id mismatch")
		}
		ps, _ := invokeOp("derive_pubsub_topic", map[string]any{"secret": sh, "config": ch}, false)
		if mustStr(ps) != d["pubsub_topic"].(string) {
			t.Fatalf("pubsub mismatch")
		}
		mbx, _ := invokeOp("derive_mailbox_room_id", map[string]any{"secret": sh, "config": ch, "bucket": "static"}, false)
		if mustStr(mbx) != d["mailbox_room_id_static"].(string) {
			t.Fatalf("mbx static mismatch")
		}
		ks, _ := invokeOp("derive_sig_key", map[string]any{"secret": sh, "config": ch, "peer_id": v["peer_a"]}, false)
		if hex.EncodeToString(decB64(mustStr(ks))) != d["k_sig_a_hex"].(string) {
			t.Fatalf("k_sig mismatch")
		}
		seen[rid] = true
	}
	if len(seen) != len(v["derivations"].([]any)) {
		t.Fatal("namespace collision")
	}
	c := v["control"].(map[string]any)
	cfg, _ := NewNamespaceConfig(c["namespace"].(string), "", "")
	ch, _ := cfg.getHandle()
	kSig, _ := invokeOp("derive_sig_key", map[string]any{"secret": sh, "config": ch, "peer_id": c["from"]}, false)
	rw, _ := invokeHandle("replay_new", nil, false)
	o1, _ := invokeOp("replay_open_control", map[string]any{"handle": rw, "config": ch, "room_id": c["room_id"], "from": c["from"], "to": c["to"], "k_sig": mustStr(kSig), "envelope_json": c["hello_envelope"], "max_json_depth": 32}, false)
	if string(o1) == "null" {
		t.Fatal("expected hello opened")
	}
	oDup, _ := invokeOp("replay_open_control", map[string]any{"handle": rw, "config": ch, "room_id": c["room_id"], "from": c["from"], "to": c["to"], "k_sig": mustStr(kSig), "envelope_json": c["hello_envelope"], "max_json_depth": 32}, false)
	if string(oDup) != "null" {
		t.Fatal("expected replay dropped")
	}
	o2, _ := invokeOp("replay_open_control", map[string]any{"handle": rw, "config": ch, "room_id": c["room_id"], "from": c["from"], "to": c["to"], "k_sig": mustStr(kSig), "envelope_json": c["restart_envelope"], "max_json_depth": 32}, false)
	if string(o2) == "null" {
		t.Fatal("expected restart opened")
	}
}

func TestSenderKeysVectors(t *testing.T) {
	v := loadVec(t, "sender-keys.json")
	cfg, _ := NewNamespaceConfig(v["namespace"].(string), "", "")
	ch, _ := cfg.getHandle()
	kem, _ := invokeHandle("kem_from_seed", map[string]any{"seed": b64(decB64u(v["receiver_rk_seed_b64url"].(string)))}, false)
	skeyBytes, _ := json.Marshal(v["skey"])
	rx, err := invokeHandle("skey_in_unwrap", map[string]any{"config": ch, "kem": kem, "room_id": v["room_id"], "from": v["from"], "to": v["to"], "skey_json": string(skeyBytes)}, false)
	if err != nil {
		t.Fatal(err)
	}
	openMsg := func(env string) string {
		r, _ := invokeOp("skey_in_open_json", map[string]any{"handle": rx, "config": ch, "room_id": v["room_id"], "from": v["from"], "envelope_json": env}, false)
		if string(r) == "null" {
			return ""
		}
		return string(decB64(mustStr(r)))
	}
	if openMsg(v["msg0_envelope"].(string)) != v["msg0_plaintext"].(string) {
		t.Fatal("msg0 mismatch")
	}
	if openMsg(v["msg3_envelope"].(string)) != v["msg3_plaintext"].(string) {
		t.Fatal("msg3 mismatch")
	}
	if openMsg(v["msg1_envelope"].(string)) != v["msg1_plaintext"].(string) {
		t.Fatal("msg1 mismatch")
	}
	if openMsg(v["msg1_envelope"].(string)) != "" {
		t.Fatal("msg1 replay accepted")
	}
	binRes, _ := invokeOp("skey_in_open_binary", map[string]any{"handle": rx, "config": ch, "room_id": v["room_id"], "from": v["from"], "frame": b64(decHex(v["bin_envelope_hex"].(string)))}, false)
	if hex.EncodeToString(decB64(mustStr(binRes))) != v["bin_plaintext_hex"].(string) {
		t.Fatal("bin mismatch")
	}
	lateBytes, _ := json.Marshal(v["late_skey"])
	late, _ := invokeHandle("skey_in_unwrap", map[string]any{"config": ch, "kem": kem, "room_id": v["room_id"], "from": v["from"], "to": v["to"], "skey_json": string(lateBytes)}, false)
	lr, _ := invokeOp("skey_in_open_json", map[string]any{"handle": late, "config": ch, "room_id": v["room_id"], "from": v["from"], "envelope_json": v["msg0_envelope"]}, false)
	if string(lr) != "null" {
		t.Fatal("late joiner decrypted msg0")
	}
}

func TestMailboxRotationVectors(t *testing.T) {
	v := loadVec(t, "mailbox-rotation.json")
	cfg, _ := NewNamespaceConfig(v["namespace"].(string), "", "")
	ch, _ := cfg.getHandle()
	sec, _ := RoomSecretFromBase64Url(v["secret_b64url"].(string))
	sh, _ := sec.getHandle()
	midday := uint64(v["midday_unix_s"].(float64))
	nearMid := uint64(v["near_midnight_unix_s"].(float64))
	b, _ := invokeOp("mailbox_bucket_for_write", map[string]any{"unix_epoch_s": midday, "mode": "daily_utc", "lookback_days": 3}, false)
	if mustStr(b) != v["daily_bucket"].(string) {
		t.Fatal("bucket mismatch")
	}
	mr, _ := invokeOp("mailbox_buckets_for_read", map[string]any{"unix_epoch_s": midday, "mode": "daily_utc", "lookback_days": 3}, false)
	wantMr, _ := json.Marshal(v["midday_read_buckets"])
	if string(mr) != string(wantMr) {
		t.Fatalf("midday read buckets mismatch: %s vs %s", mr, wantMr)
	}
	nr, _ := invokeOp("mailbox_buckets_for_read", map[string]any{"unix_epoch_s": nearMid, "mode": "daily_utc", "lookback_days": 2}, false)
	wantNr, _ := json.Marshal(v["midnight_read_buckets"])
	if string(nr) != string(wantNr) {
		t.Fatalf("midnight read buckets mismatch: %s vs %s", nr, wantNr)
	}
	bucket := v["daily_bucket"].(string)
	dRid, _ := invokeOp("derive_mailbox_room_id", map[string]any{"secret": sh, "config": ch, "bucket": bucket}, false)
	if mustStr(dRid) != v["daily_mailbox_room_id"].(string) {
		t.Fatal("daily mbx room id mismatch")
	}
	sRid, _ := invokeOp("derive_mailbox_room_id", map[string]any{"secret": sh, "config": ch, "bucket": "static"}, false)
	if mustStr(sRid) != v["static_mailbox_room_id"].(string) {
		t.Fatal("static mbx room id mismatch")
	}
	kMbx, _ := invokeOp("derive_mailbox_key", map[string]any{"secret": sh, "config": ch, "bucket": bucket}, false)
	blob, _ := invokeOp("seal_mailbox_blob", map[string]any{"config": ch, "mailbox_room_id": v["daily_mailbox_room_id"], "k_mbx": mustStr(kMbx), "random_iv": b64(decHex(v["iv_hex"].(string))), "inner_json": v["inner_json"]}, false)
	if hex.EncodeToString(decB64(mustStr(blob))) != v["blob_hex"].(string) {
		t.Fatal("blob mismatch")
	}
	opened, _ := invokeOp("open_mailbox_blob", map[string]any{"config": ch, "mailbox_room_id": v["daily_mailbox_room_id"], "k_mbx": mustStr(kMbx), "blob": mustStr(blob), "max_json_depth": 32}, false)
	if string(opened) == "null" {
		t.Fatal("open mailbox failed")
	}
}

func TestIdentityAndInvitesVectors(t *testing.T) {
	v := loadVec(t, "identity.json")
	cfg, _ := NewNamespaceConfig(v["namespace"].(string), "", "")
	ch, _ := cfg.getHandle()
	e64, _ := invokeOp("emoji64", nil, false)
	wantE, _ := json.Marshal(v["emoji64"])
	if string(e64) != string(wantE) {
		t.Fatal("emoji64 mismatch")
	}
	id, err := HybridIdentityFromSeedBase64Url(v["identity_seed_b64url"].(string), cfg)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := id.Fingerprint()
	if fp.Hex != v["fingerprint_hex"].(string) || fp.Emoji != v["fingerprint_emoji"].(string) {
		t.Fatalf("fp mismatch: %+v", fp)
	}
	aBytes, _ := json.Marshal(v["assertion"])
	ok, _ := invokeOp("verify_identity_assertion", map[string]any{"config": ch, "room_id": v["room_id"], "peer_id": v["peer_id"], "rk_b64url": v["rk_b64url"], "assertion_json": string(aBytes)}, false)
	if string(ok) == "null" {
		t.Fatal("assertion failed")
	}
	bad := map[string]any{}
	for k, val := range v["assertion"].(map[string]any) {
		bad[k] = val
	}
	bad["mldsa_sig"] = "AAAA" + bad["mldsa_sig"].(string)[4:]
	badBytes, _ := json.Marshal(bad)
	fail, _ := invokeOp("verify_identity_assertion", map[string]any{"config": ch, "room_id": v["room_id"], "peer_id": v["peer_id"], "rk_b64url": v["rk_b64url"], "assertion_json": string(badBytes)}, false)
	if string(fail) != "null" {
		t.Fatal("corrupt mldsa_sig accepted")
	}
	sec, _ := RoomSecretFromBase64Url(v["invite_secret_b64url"].(string))
	bare, _ := EncodeInviteFragment(sec, "")
	named, _ := EncodeInviteFragment(sec, "k")
	if bare != v["invite_bare"].(string) || named != v["invite_named_k"].(string) {
		t.Fatal("invite encode mismatch")
	}
	parsed, okP := ParseInviteFragment(named, "k")
	if !okP {
		t.Fatal("invite parse failed")
	}
	sVal, _ := parsed.ToBase64Url()
	if sVal != v["invite_secret_b64url"].(string) {
		t.Fatal("invite roundtrip mismatch")
	}
}

func TestChunkingVectors(t *testing.T) {
	v := loadVec(t, "chunking.json")
	plen := int(v["payload_len"].(float64))
	payload := make([]byte, plen)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	csRaw, _ := invokeOp("split_into_chunks", map[string]any{"enc": v["enc"], "payload": b64(payload), "slice_size": int(v["slice_size"].(float64))}, false)
	var chunks []map[string]any
	_ = json.Unmarshal(csRaw, &chunks)
	if len(chunks) != int(v["chunk_count"].(float64)) {
		t.Fatalf("chunk count mismatch: %d", len(chunks))
	}
	re, _ := invokeHandle("reassembler_new", map[string]any{"max_concurrent": 8, "max_bytes": 8 * 1024 * 1024, "max_age_ms": 60_000}, false)
	push := func(now uint64, obj map[string]any) map[string]any {
		cb, _ := json.Marshal(obj)
		res, _ := invokeOp("reassembler_push", map[string]any{"handle": re, "now_ms": now, "chunk_json": string(cb)}, false)
		var m map[string]any
		_ = json.Unmarshal(res, &m)
		return m
	}
	if push(1000, chunks[2])["status"] != "pending" {
		t.Fatal("expected pending")
	}
	if push(1001, chunks[2])["status"] != "duplicate" {
		t.Fatal("expected duplicate")
	}
	if push(1002, chunks[0])["status"] != "pending" {
		t.Fatal("expected pending")
	}
	done := push(1003, chunks[1])
	if done["status"] != "complete" || done["id"] != v["chunk_id"] || !bytes.Equal(decB64(done["payload_b64"].(string)), payload) {
		t.Fatal("chunk complete mismatch")
	}
	_ = push(1010, chunks[0])
	bad := map[string]any{"kind": chunks[0]["kind"], "id": chunks[0]["id"], "i": chunks[0]["i"], "n": chunks[0]["n"], "enc": chunks[0]["enc"], "d": b64([]byte("conflict"))}
	drop := push(1011, bad)
	if drop["status"] != "dropped" || drop["reason"] != "conflict" {
		t.Fatal("expected conflict drop")
	}
}

func TestIpPrivacyVectors(t *testing.T) {
	v := loadVec(t, "ip-privacy.json")
	c := v["candidates"].(map[string]any)
	_, okHost := ScrubIceCandidate("candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host", false)
	if !okHost != c["host_v4_dropped"].(bool) {
		t.Fatal("host drop mismatch")
	}
	_, okSrflx := ScrubIceCandidate("candidate:2 1 udp 1686052607 203.0.113.9 54322 typ srflx raddr 192.168.1.42 rport 54321", false)
	if !okSrflx != c["srflx_v4_dropped"].(bool) {
		t.Fatal("srflx drop mismatch")
	}
	r4, _ := ScrubIceCandidate(c["relay_v4_in"].(string), false)
	r6, _ := ScrubIceCandidate(c["relay_v6_in"].(string), false)
	if r4 != c["relay_v4_out"].(string) || r6 != c["relay_v6_out"].(string) {
		t.Fatal("relay scrub mismatch")
	}
	sdp := v["sdp"].(map[string]any)
	san, _ := SanitizeAndValidateSdp(sdp["raw"].(string), false)
	if san != sdp["sanitized_relay_only"].(string) {
		t.Fatal("sdp sanitize mismatch")
	}
	_, okWeak := SanitizeAndValidateSdp(strings.ReplaceAll(sdp["raw"].(string), "a=fingerprint:sha-256", "a=fingerprint:sha-1"), false)
	if !okWeak != sdp["weak_hash_rejected"].(bool) {
		t.Fatal("weak hash mismatch")
	}
	m := v["mesh"].(map[string]any)
	mems := m["members"].([]any)
	maxD := uint32(m["max_direct_peers"].(float64))
	r01, _ := invokeOp("allows_direct_in_mesh", map[string]any{"a": mems[0], "b": mems[1], "verified_members": mems, "max_direct_peers": maxD}, false)
	r02, _ := invokeOp("allows_direct_in_mesh", map[string]any{"a": mems[0], "b": mems[2], "verified_members": mems, "max_direct_peers": maxD}, false)
	var b01, b02 bool
	_ = json.Unmarshal(r01, &b01)
	_ = json.Unmarshal(r02, &b02)
	if b01 != m["pair_0_1_allowed"].(bool) || b02 != m["pair_0_2_allowed"].(bool) {
		t.Fatal("mesh mismatch")
	}
}

func TestSessionSealedVectors(t *testing.T) {
	v := loadVec(t, "session.json")
	cfg, _ := NewNamespaceConfig(v["namespace"].(string), "", "")
	bobB, _ := PrivateBundleFromSeeds(decB64u(v["bob_kx_seed_b64url"].(string)), decB64u(v["bob_xw_seed_b64url"].(string)), decB64u(v["bob_mk_seed_b64url"].(string)))
	bobIdBytes, _ := json.Marshal(v["bob_public_bundle"].(map[string]any)["id"])
	startEnv := decB64(v["start_envelope_b64"].(string))
	bob, pt, err := AcceptSession(cfg, bobB, startEnv, v["context"].(string), string(bobIdBytes))
	if err != nil || bob == nil || string(pt) != v["start_plaintext"].(string) {
		t.Fatalf("accept failed: %v", err)
	}
	sh, _ := bob.SessionHash()
	if hex.EncodeToString(sh) != v["session_hash_hex"].(string) {
		t.Fatal("session hash mismatch")
	}
	wantSN := make([]string, 0, 12)
	for _, g := range v["safety_number_ana"].([]any) {
		wantSN = append(wantSN, g.(string))
	}
	sn, _ := bob.SafetyNumber()
	if sn != strings.Join(wantSN, " ") {
		t.Fatal("safety number mismatch")
	}
	bad := append([]byte(nil), startEnv...)
	bad[50] ^= 0xff
	if sBad, _, _ := AcceptSession(cfg, bobB, bad, v["context"].(string), string(bobIdBytes)); sBad != nil {
		t.Fatal("corrupt pre_tag accepted")
	}
	storageKey := make([]byte, 32)
	for i := range storageKey {
		storageKey[i] = byte((0xaa + i) & 0xff)
	}
	gen := uint64(v["sealed_state_gen"].(float64))
	tok := decHex(v["sealed_state_token_hex"].(string))
	blob := decHex(v["sealed_state_hex"].(string))
	exp, _ := NewSealedStateGuardWithExpected(gen, tok)
	ana, _, err := ImportSealedSession(cfg, storageKey, blob, exp)
	if err != nil {
		t.Fatal(err)
	}
	ongoing := decB64(v["ongoing_envelope_b64"].(string))
	if ok, _ := ana.MatchesHeaderTag(ongoing); !ok {
		t.Fatal("header tag mismatch")
	}
	o1, _ := ana.Open(ongoing)
	if o1.Status != "opened" || string(o1.Plaintext) != v["ongoing_plaintext"].(string) {
		t.Fatalf("ongoing open failed: %+v", o1)
	}
	o2, _ := ana.Open(ongoing)
	if o2.Status != "again" {
		t.Fatalf("expected again, got %+v", o2)
	}
	higher, _ := NewSealedStateGuardWithExpected(gen+1, tok)
	if _, _, err := ImportSealedSession(cfg, storageKey, blob, higher); err == nil {
		t.Fatal("expected rollback rejection")
	}
}

func TestDelegationVectors(t *testing.T) {
	v := loadVec(t, "delegation.json")
	cfg, err := NewNamespaceConfig(v["namespace"].(string), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.Close()
	nowS := uint64(v["now_unix_s"].(float64))
	expS := uint64(v["expires_at"].(float64))
	req1, _ := json.Marshal(v["device1_link_request"])
	sn, err := PairingSafetyNumber(cfg, decB64u(v["root_ed_pub_b64url"].(string)), decB64u(v["root_mldsa_pub_b64url"].(string)), string(req1))
	if err != nil || len(sn) != 12 {
		t.Fatalf("pairing safety number failed: %v", err)
	}
	cert1, _ := json.Marshal(v["cert1"])
	cert2, _ := json.Marshal(v["cert2"])
	cert2Room, _ := json.Marshal(v["cert2_room_only"])
	rev1, _ := json.Marshal(v["revoke_device1"])
	revFloor, _ := json.Marshal(v["revoke_floor_3"])
	rootFP := v["root_fingerprint"].(map[string]any)
	dev1FP := v["device1_fingerprint"].(map[string]any)

	info, err := VerifyDelegationCertJSON(cfg, string(cert1), CapRoom, &nowS, nil)
	if err != nil || info == nil || info.Root.Hex != rootFP["hex"].(string) || info.Device.Hex != dev1FP["hex"].(string) {
		t.Fatalf("verify cert1 failed: %+v %v", info, err)
	}
	if bad, _ := VerifyDelegationCertJSON(cfg, string(cert1), CapRoom, &expS, nil); bad != nil {
		t.Fatal("expired cert accepted")
	}
	if bad, _ := VerifyDelegationCertJSON(cfg, string(cert2Room), CapSession, &nowS, nil); bad != nil {
		t.Fatal("room-only cert accepted for session")
	}
	rfp, err := VerifyRevocationTombstoneJSON(cfg, string(rev1))
	if err != nil || rfp == nil || rfp.Hex != rootFP["hex"].(string) {
		t.Fatalf("verify tombstone failed: %+v %v", rfp, err)
	}
	store, _ := NewRevocationStore()
	defer store.Close()
	if ch, err := store.IngestJSON(cfg, string(rev1)); err != nil || !ch {
		t.Fatalf("ingest rev1 failed: %v %v", ch, err)
	}
	if ch, _ := store.IngestJSON(cfg, string(rev1)); ch {
		t.Fatal("duplicate ingest reported change")
	}
	if rev, _ := store.IsCertRevokedJSON(cfg, string(cert1)); !rev {
		t.Fatal("cert1 should be revoked")
	}
	if rev, _ := store.IsCertRevokedJSON(cfg, string(cert2)); rev {
		t.Fatal("cert2 should not be revoked yet")
	}
	if ch, err := store.IngestJSON(cfg, string(revFloor)); err != nil || !ch {
		t.Fatalf("ingest floor failed: %v %v", ch, err)
	}
	if m, _ := store.MinValidSerial(rootFP["hex"].(string)); m != 3 {
		t.Fatalf("expected min_valid_serial=3, got %d", m)
	}
	if rev, _ := store.IsCertRevokedJSON(cfg, string(cert2)); !rev {
		t.Fatal("cert2 should be revoked by floor 3")
	}
	if ch, _ := store.IngestJSON(cfg, string(rev1)); ch {
		t.Fatal("stale rev1 should not mutate floor")
	}

	bobB, _ := PrivateBundleFromSeeds(decB64u(v["bob_kx_seed_b64url"].(string)), decB64u(v["bob_xw_seed_b64url"].(string)), decB64u(v["bob_mk_seed_b64url"].(string)))
	bobIdBytes, _ := json.Marshal(v["bob_public_bundle"].(map[string]any)["id"])
	startEnv := decB64(v["session_start_envelope_b64"].(string))
	bob, pt, err := AcceptSessionAt(cfg, bobB, startEnv, v["session_context"].(string), string(bobIdBytes), &nowS, nil)
	if err != nil || bob == nil || string(pt) != "hello delegated" {
		t.Fatalf("delegated accept failed: %v", err)
	}
	del, _ := bob.PeerDelegation()
	if del == nil || del.Device.Hex != dev1FP["hex"].(string) {
		t.Fatalf("unexpected peer delegation: %+v", del)
	}
	if bad, _, _ := AcceptSessionAt(cfg, bobB, startEnv, v["session_context"].(string), string(bobIdBytes), &nowS, store); bad != nil {
		t.Fatal("revoked delegated session accepted")
	}
	bob.Close()
	bobB.Close()
}

func TestSFrameMediaVectors(t *testing.T) {
	v := loadVec(t, "sframe-media.json")
	epoch, err := hex.DecodeString(v["epoch_hex"].(string))
	if err != nil {
		t.Fatalf("epoch hex: %v", err)
	}
	kidHex, err := MakeSFrameKid(epoch, 2, 7)
	if err != nil {
		t.Fatalf("MakeSFrameKid: %v", err)
	}
	parts, err := SplitSFrameKid(kidHex)
	if err != nil || hex.EncodeToString(parts.Epoch) != v["epoch_hex"].(string) || parts.RatchetStep != 2 || parts.StreamSlot != 7 {
		t.Fatalf("unexpected SplitSFrameKid: %+v %v", parts, err)
	}
	smallHdr, err := EncodeSFrameHeader("0000000000000003", "0000000000000005")
	if err != nil || hex.EncodeToString(smallHdr) != v["header_small_hex"].(string) {
		t.Fatalf("small header mismatch: %x %v", smallHdr, err)
	}
	largeHdr, err := EncodeSFrameHeader(kidHex, "0000000001000000")
	if err != nil || hex.EncodeToString(largeHdr) != v["header_large_hex"].(string) {
		t.Fatalf("large header mismatch: %x %v", largeHdr, err)
	}
	dec, err := DecodeSFrameHeader(largeHdr)
	if err != nil || dec == nil || dec.KidHex != kidHex || dec.CtrHex != "0000000001000000" {
		t.Fatalf("DecodeSFrameHeader mismatch: %+v %v", dec, err)
	}
	for _, bad := range [][]byte{{0x80, 0x03}, {0x90, 0x00, 0x08}, {0x08, 0x05}, {0x09, 0x00, 0x08}} {
		if h, _ := DecodeSFrameHeader(bad); h != nil {
			t.Fatalf("non-canonical header accepted: %x", bad)
		}
	}
}
