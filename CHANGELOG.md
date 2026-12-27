# Changelog

All notable changes to `qeli-ss-plugin` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Entries are kept on single lines on purpose: GitHub renders hard-wrapped
lines in release notes as line breaks, leaving the text narrow.

## [v1.0.4] — 2026-12-27

### Fixed

- Handshake no longer drops bytes read past the final handshake record: a PING/OPEN/DATA coalesced with the auth OK is now fed to the carrier instead of being lost (this could kill a fresh tunnel 2 s after authentication when a middlebox coalesced TCP segments).
- Keepalive is robust on slow links: the first PING is sent one full interval after the tunnel starts (never immediately, so it cannot be coalesced with the handshake), a PONG only counts when it echoes the live PING nonce, any other authenticated record from the peer also counts as liveness, and the PONG grace scales as 2×ping clamped to 2–5 s (dead-peer detection bound: `ping` + grace).
- PING/PONG frames ride a dedicated priority control channel, so keepalive never waits behind queued DATA.
- A slow or stalled stream consumer no longer blocks the shared reader: per-stream inbound queues are bounded (soft cap with a 5 s stall watchdog, hard cap with immediate eviction).

### Changed

- Writer batches already-queued frames into one write syscall (still one TLS record per frame — the wire format is unchanged), control frames first; a per-stream send window (`SEND_WINDOW = 8`) keeps one bulk stream from hogging the shared queue and adding latency to interactive streams.
- Reader decrypts records in place on a reused buffer and decodes DATA payloads into pooled buffers; payload buffers are recycled through a shared pool in both directions, removing a 16 KiB allocation per frame.
- Downlink combines already-queued chunks into one vectored write; local writes arm the stall timer only when the socket is actually Pending.
- `TcpStream::into_split` (owned halves) instead of a shared BiLock; synchronous `std::sync::Mutex` stream registry and inbox on the hot path.
- Documentation updated for the scaled keepalive grace (`ping` + grace, 2×ping clamped to 2–5 s).

## [v1.0.3] — 2026-12-27

### Changed

- Updated the pinned `qeli` core from v0.8.1 (`f84a78d`) to v0.8.7 (`b4bf048e`). The API used by the plugin and the fake-TLS wire format are unchanged, so existing clients and servers remain interoperable in both directions.
- Security fixes inherited from qeli 0.8.2–0.8.7:
  - `verify_server_auth_message` now rejects low-order static identity keys instead of deriving an all-zero shared secret from them;
  - `parse_client_hello` and `extract_client_mlkem_ek` now validate the whole ClientHello (exact lengths, duplicate extensions, key-share sizes; the X25519MLKEM768 share must be exactly 1216 bytes);
  - ML-KEM decapsulation keys and shared secrets are zeroized on drop;
  - `ml-kem` 0.3.2 → 0.3.8 (constant-time CBD sampling) and `ctutils` 0.4.2 → 0.4.9 (RUSTSEC-2026-0385);
  - `serde` 1.0.229 (yanked) → 1.0.230, plus `tokio` 1.55.0, `h2` 0.4.21, `sha2` 0.11.3, `rand` 0.10.5, `zeroize` 1.9.2 and other transitive bumps.

### Fixed

- The client key proof for a pinned `serverkey` now uses `derive_shared_checked` and fails on a low-order pinned key instead of deriving an all-zero shared secret.

## [v1.0.2] — 2026-09-20

### Added

- Client disconnect logging: tunnel deaths now record the cause (`PeerClosed`, `ReadError`, `WriteError`, `WireCorruption`, `BadFrame`, `KeepaliveTimeout`, `Killed`) and log one `INFO` line with the peer address and the number of closed streams; stream closes are logged at `DEBUG`.

## [v1.0.1] — 2026-09-20

### Fixed

- Linux release binaries are now fully static musl builds (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, via `cargo-zigbuild`), so they run on musl systems such as Keenetic Entware, OpenWrt and Alpine. CI fails the build if a Linux binary is dynamic.

## [v1.0.0] — 2026-09-20

### Added

- Initial release: SIP003 plugin for shadowsocks carrying all `ss-local` ↔ `ss-server` TCP traffic over one long-lived qeli fake-TLS tunnel (X25519 + ML-KEM-768 handshake, ChaCha20-Poly1305 AEAD records) with stream multiplexing (`OPEN`/`DATA`/`CLOSE`/`PING`/`PONG`), dead-peer detection, half-close propagation, SIP003 and standalone JSON modes, IPv4/IPv6, shared-password auth and optional server-key pinning.
