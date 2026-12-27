# Changelog

All notable changes to `qeli-ss-plugin` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Entries are kept on single lines on purpose: GitHub renders hard-wrapped
lines in release notes as line breaks, leaving the text narrow.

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
