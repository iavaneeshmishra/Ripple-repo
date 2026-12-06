# Changelog

All notable changes to Ripple are documented here.  Format follows
[Keep a Changelog](https://keepachangelog.com/).

## [1.0.2] — 2026-12-06

Security hardening release on top of 1.0.1 (versionCode 3). The wire protocol
remains v1 and stays compatible with v1.0.0/v1.0.1 nodes.

### Security

- **Replay window closed** — the seen cache now outlives the 72 h relay-store
  retention (`SEEN_TTL` 24 h → 96 h) and all routers reject timestamps at least
  `MAX_PAST_SKEW` (96 h) old, so a captured frame can no longer be replayed
  after its seen entry expires (Android, iOS, and the Node reference).
- **Peer-table pinning** — an ANNOUNCE can no longer replace the public key of
  a known node id (first-seen wins until key rotation lands in 2.0), and peer
  hop counts follow the latest ANNOUNCE instead of a running minimum, closing a
  spoofing vector for direct-neighbour status.
- **Store-and-forward fairness** — relay-store delivery state is keyed by link
  instead of peer id, so a link misidentified by a spoofed ANNOUNCE cannot
  starve the real peer of its queued packets.
- **On-curve validation** — Android now rejects imported P-256 points that are
  not on the curve before they reach ECDSA/ECDH (iOS CryptoKit and Node
  already did).
- **Flood cap enabled** — the per-source broadcast/SOS inbound rate limit
  (30 packets per source per minute) is now active in production on both
  platforms; direct end-to-end messages are never throttled.

## [1.0.1] — 2026-11-24

Android-only release (versionCode 2). The iOS app is not included in this release
while distribution certification is pending.

### Added

- **Guided field testing** — structured diagnostic export for field reports.
- **Safer identity exchange** — QR identity codes, 12-digit safety codes, and
  verified-peer pinning (manual QR display; no camera permission).
- **Encrypted identity backup** — passphrase-protected backup and restore that
  preserves the node ID across reinstall.
- **Accessibility and notifications** — notification deep links, unread badges,
  and improved screen-reader labels.

### Improved

- Hardened packet validation, replay protection, fragmentation limits, and
  Bluetooth/store-and-forward reliability. The wire protocol remains compatible
  with v1.0.0; queued messages expire after 72 hours.
- Kept release builds internet-free; the Android app does not request the
  `INTERNET` permission.

## [1.0.0] — 2026-09-07

First stable release.  Internet-free, phone-to-phone encrypted messaging over
Bluetooth LE mesh.

### Added

- **Multi-hop mesh** — flooding with seen-cache and TTL (up to 7 hops), works
  with any topology.
- **Store-and-forward** — messages for offline peers held for 72 h, persisted
  across restarts, delivered when the mesh reconnects.
- **Public channel** — broadcast messages reach every node in the mesh.
- **Direct messages** — ECIES end-to-end encrypted (P-256 ECDH → HKDF-SHA256 →
  AES-256-GCM); relays see only ciphertext.
- **Signed packets** — every packet ECDSA-signed by originator; forged or
  tampered packets dropped.
- **Delivery receipts** — ✓ sent → ✓✓ delivered, routed back through the mesh.
- **SOS beacons** — emergency broadcast with optional GPS, always relayed even
  by power-saver nodes, 72 h store-and-forward.
- **Battery profiles** — PERFORMANCE / BALANCED / POWER_SAVER; power-saver
  nodes relay only SOS and ANNOUNCE traffic.
- **Rate limiting** — per-source flood cap on broadcast/SOS traffic.
- **Background operation** — Android foreground service; iOS Bluetooth
  background modes with state restoration.
- **Hardware-backed identity** — Android Keystore (API 31+) / iOS Keychain;
  node ID derived from P-256 public key.
- **Simulated neighbourhood** — built-in loopback mesh (Asha + Ravi) for
  single-phone testing.
- **Diagnostics** — per-link table (role, RSSI, throughput, age), rolling event
  log, one-tap export.
- **One protocol, three implementations** — Kotlin, Swift, and Node reference
  with shared conformance vectors.
- **Field-test infrastructure** — checklist (`docs/FIELD_TESTING.md`), beta
  program (`docs/BETA_PROGRAM.md`), issue templates for field reports and beta
  feedback.
- **CI** — protocol conformance, Android unit + debug build, iOS unit tests;
  beta/release workflow builds APK and iOS archive on tag push.

### Known limitations (v1)

- Same P-256 key used for signing and ECDH (no key separation).
- No forward secrecy beyond per-message ephemeral keys.
- No replay protection beyond 24 h seen cache.
- Metadata (who talks to whom) visible to relays.
- 8-byte node IDs are not collision-proof against a determined attacker.
- iOS overflow-area discovery is slow when both sides are backgrounded.

### Protocol

- Version 1 (`0x01`).
- Spec: [`PROTOCOL.md`](PROTOCOL.md).
- Test vectors: [`protocol/test-vectors.json`](protocol/test-vectors.json).

---

*For the full release gate history see [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md).*
