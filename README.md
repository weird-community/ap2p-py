> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-py

Python (`>= 3.11`, `asyncio`) SDK for the white-label AP2P E2E v1 protocol,
backed by `ap2p-ffi` (UniFFI bindings over `ap2p-core`) with zero third-party
Python runtime dependencies.

## Highlights

- **White-label only:** callers must supply an explicit `namespace`.
- **Hybrid post-quantum E2E:** `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-65`, 60-digit safety numbers, `HybridIdentity.from_key_seeds` raw seed import, verified peer public keys (`peer_public_keys` / `peer_identity`), pairwise unicast (`send_json_to` / `send_binary_to` / `send_blob`), `Room` with auto-reconnect, `wake()`, `relay_error`, `connection_status`, and `peer_transport_changed`, `Session`, and `MailboxClient` with persistent cursors, `(bucket, seq)` envelopes, paged `replay()`, shared coalescing token providers (`OpenMintMailboxTokenProvider`, `CustomMailboxTokenProvider`), `origin_header`, and adaptive slow-link replay.
- **TURN credentials helper:** `TurnCredentialsProvider` fetches and caches time-limited `turn:`/`turns:` ICE servers with redacted string formatting.
- **Private by default:** `ip_privacy="trusted_direct"` with default-deny `allows_direct`, plus `"turn_only"` and `"ws_only"`.
- **Sealed anti-rollback custody:** `KeyfileCustody` (`0600` POSIX permissions, atomic writes, `asyncio.Lock`, `SealedStateGuard`).
- **Proxy support for `ws_only`:** SOCKS5 (RFC 1928 `ATYP=0x03`) and HTTP `CONNECT` via `ProxyConfig`.
- **Redacted formatting:** every secret and engine class returns `"<redacted>"` from `__repr__` and `__str__`.
- **Multi-home striping & failover:** configure `RoomEndpoint`, `MailboxEndpoint`, or `PinEndpoint` lists plus `encode_multi_invite_fragment` / `parse_multi_invite_fragment` across independent operators.
- **Encrypted blobs & CAR/CID pinning:** `PinClient` (`put_blob`, `put_blob_chunked`, `get_blob`, `get_blob_chunked`) with adaptive CARv1 (`<= 64 MiB`) and resumable block-by-block fallback (`<= 256 MiB`), plus DataChannel `BlobSender` / `BlobReceiver`.
- **Opt-in cover traffic:** `CoverTrafficConfig` emits padded AEAD-encrypted chaff frames driven by room ticks.
- **Multi-device delegation & revocation:** root `HybridIdentity` delegation certificates, `pairing_safety_number`, `verify_delegation_cert`, `verify_revocation_tombstone`, and `RevocationStore`.
- **Post-quantum E2E media (`SFrame`):** RFC 9605 `AES_256_GCM_SHA512_128` frame encryption hooks via `MediaEpochKey`, `SFrameSender`, and `SFrameReceiver`.

## Notice

This package includes unmodified Mozilla UniFFI generated binding scaffolding (MPL-2.0) wrapping the Apache-2.0 `ap2p-core` Rust library.

## Build & Test

Build the local native library and run tests:

```sh
./scripts/build-native.sh && python3 -m unittest discover -s tests -v
```
