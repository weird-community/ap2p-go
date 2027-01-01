> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-go

Pure-Go (`CGO_ENABLED=0`) SDK for the white-label AP2P E2E v1 protocol, embedding
the reproducibly built `ap2p_core.wasm` artifact (`< 1 MiB`) via `wazero`.

## Highlights

- **Zero cgo:** trivial cross-compilation with `CGO_ENABLED=0`.
- **White-label only:** callers must supply an explicit `namespace`.
- **Hybrid post-quantum E2E:** `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-65`, 60-digit safety numbers, `HybridIdentityFromKeySeeds` raw seed import, verified peer public keys (`PeerPublicKeys` / `PeerIdentity`), pairwise unicast (`SendJSONTo` / `SendBinaryTo` / `SendBlob`), `Room` with auto-reconnect, `Wake()`, `relay_error`, `connection_status`, and `peer_transport_changed`, `Session`, and `MailboxClient` with persistent cursors, `(bucket, seq)` envelopes, paged `Replay()`, shared coalescing token providers (`OpenMintMailboxTokenProvider`, `CustomMailboxTokenProvider`), `OriginHeader`, and adaptive slow-link replay.
- **TURN credentials helper:** `TurnCredentialsProvider` fetches and caches time-limited `turn:`/`turns:` ICE servers with redacted formatting.
- **Private by default:** `IpPrivacyTrustedDirect` with default-deny `AllowsDirect == nil`, plus `IpPrivacyTurnOnly` and `IpPrivacyWsOnly`.
- **Sealed anti-rollback custody:** `KeyfileCustody` (`0600` POSIX permissions, atomic rename, `sync.Mutex`, `SealedStateGuard`).
- **Proxy support for `ws_only`:** SOCKS5 (RFC 1928 `ATYP=0x03`) and HTTP `CONNECT` via `ProxyConfig`.
- **Redacted formatting:** every secret and engine type returns `"<redacted>"` from `String()` and `GoString()`.
- **Multi-home striping & failover:** configure `Endpoints` (`[]RoomEndpoint`, `[]MailboxEndpoint`, `[]PinEndpoint`) plus `EncodeMultiInviteFragment` / `ParseMultiInviteFragment` across independent operators.
- **Encrypted blobs & CAR/CID pinning:** `PinClient` (`PutBlob`, `PutBlobChunked`, `GetBlob`, `GetBlobChunked`) with adaptive CARv1 (`<= 64 MiB`) and resumable block-by-block fallback (`<= 256 MiB`), plus DataChannel `BlobSender` / `BlobReceiver`.
- **Opt-in cover traffic:** `CoverTrafficOptions` emits padded AEAD-encrypted chaff frames driven by room ticks.
- **Multi-device delegation & revocation:** `PeerDelegationInfo` and `RevocationStore` supporting root-signed device delegation certificates and revocation tombstones.
- **Post-quantum E2E media (`SFrame`):** RFC 9605 `AES_256_GCM_SHA512_128` frame encryption hooks via `MediaEpochKey`, `SFrameSender`, and `SFrameReceiver`.

## Install & Test

```sh
go get github.com/weird-community/ap2p-go
CGO_ENABLED=0 go test -v ./...
```
