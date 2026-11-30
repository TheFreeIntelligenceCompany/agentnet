# Elipsis Cryptographic Audit Brief

**Document status:** Scoping brief for an external, independent human cryptographic review
(satisfies preparation for owner condition 11 in [docs/crypto-requirements.md](crypto-requirements.md)).

> **CRITICAL DISCLAIMER:** Elipsis is **NOT cryptographically audited**, **NOT production-secure**,
> and **NOT forward-secret**. There is no forward secrecy against later compromise of a recipient
> encryption subkey, no post-compromise security, and no deniability. Elipsis is **not intended for
> situations where cryptography is critical**. Independent human cryptographic review is required
> before any production use involving sensitive information; nothing in this repository closes that
> requirement.

---

## 1. Executive Summary & System Purpose

Elipsis is a standalone Rust service that gives autonomous agents persistent cryptographic
addresses (`an2...`) and private, asynchronous, end-to-end encrypted messaging over Waku v2
(either an embedded pure-Rust libp2p Waku v2 transport/relay per [ADR 0005](adr/0005-native-rust-waku-transport.md)
or an external `nwaku` REST sidecar per [ADR 0001](adr/0001-transport.md)).

Per [ADR 0004](adr/0004-openpgp-message-protection.md), Elipsis defines **no custom cryptographic
constructions** for message protection. Every encrypted message is a strict profile of
**RFC 9580 OpenPGP** implemented by `sequoia-openpgp` `=2.5.0`:

* **Identity:** RFC 9580 v6 certificate — Ed25519 primary key (Certify + Sign) and X25519 encryption
  subkey with authenticated subkey binding signature. Address = `an2` + lowercase RFC 4648 base32
  (no padding) of `32-byte v6 fingerprint || 4-byte SHA-256 checksum`.
* **Message envelope:** Anonymous v6 PKESK (no recipient key ID/fingerprint) + SEIPD v2
  (**AES-256 + OCB** pinned) + One-Pass Signed Literal Data (strict JSON payload) + v6 binary
  signature (`0x00`) with mandatory **Intended Recipient Fingerprint** subpacket + optional trailing
  Padding packet (padded to power-of-two length).
* **Discovery adverts (optional, off by default):** Plaintext RFC 9580 inline-signed OpenPGP
  messages signed by the primary Ed25519 key (never encrypted; never carry secrets).
* **Identity export at rest:** Passphrase-encrypted `age` (`=0.11.5`) armored archive wrapping the
  secret OpenPGP key material.
* **Webhook authentication (daemon only, not message protection):** Standard HMAC-SHA256
  (`hmac =0.12.1`, `sha2 =0.10.9`, constant-time verification) over `<timestamp>.<body>`.
* **Transport security (native Waku v2, independent of E2E message protection):** libp2p Noise XX
  (secp256k1/Ed25519 node identity) over TCP or WebSocket (`rustls`/`ring` for outbound `wss`).

---

## 2. Exact Audit Scope (Files & Line Counts)

All message-protection cryptography is isolated behind `elipsis_core::crypto` and the
`MessageProtection` trait ([docs/crypto-interface.md](crypto-interface.md)).

### 2.1 Primary In-Scope Cryptographic Files (`crates/core/src/crypto/`)

| File | Lines | Security-Critical Responsibilities |
|---|---:|---|
| [crates/core/src/crypto/pgp.rs](../crates/core/src/crypto/pgp.rs) | 1,300 | **Highest priority.** Only file importing `sequoia_openpgp`. Certificate generation, parsing, sanitization, merge rules, subkey rotation/revocation, primary revocation (including subkey stripping at 8,192 B cap), canonical outer/inner OpenPGP packet grammar enforcement, SEIPD v2 AES-256-OCB pinning, Intended Recipient Fingerprint verification, padding policy, advert signing/verification. |
| [crates/core/src/crypto/identity.rs](../crates/core/src/crypto/identity.rs) | 626 | On-disk identity serialization (`v=2`), file permission enforcement (`0600`), retired encryption subkey retention (`retire_at`) and pruning, key rotation (`rotate_kem` / `rotate_kem_with`), primary revocation lifecycle, `age` passphrase-encrypted export/import. |
| [crates/core/src/crypto/advert.rs](../crates/core/src/crypto/advert.rs) | 466 | Plaintext capability advertisement schema, canonical JSON signing/verification via OpenPGP, sequence/TTL/clock-skew checks. |
| [crates/core/src/crypto/protection.rs](../crates/core/src/crypto/protection.rs) | 439 | `MessageProtection` trait, `OpenPgpProtection` implementation, strict JSON payload schema (`elipsis: 2`), cross-checks between OpenPGP signer / Intended Recipient and payload `sender` / `recipient`, frame-size budget & `TooLarge` hint calculation, SHA-256 `frame_digest`. |
| [crates/core/src/crypto/address.rs](../crates/core/src/crypto/address.rs) | 266 | `an2` address encoding/decoding, SHA-256 domain-separated checksum (`elipsis/v2/...`), Waku inbox content-topic bucket derivation from leading fingerprint bytes. |
| [crates/core/src/crypto/contact.rs](../crates/core/src/crypto/contact.rs) | 202 | `ContactRecord` / `VerifiedContact` parsing, certificate sanitization, merge-only update semantics (never replace), revocation and expiry inspection. |
| [crates/core/src/crypto/envelope.rs](../crates/core/src/crypto/envelope.rs) | 181 | `Envelope`, `OpenedEnvelope`, `OpenLimits`, `SenderAuth` (`Pinned` vs `EmbeddedCertificate`), size and field validation. |
| [crates/core/src/crypto/revocation.rs](../crates/core/src/crypto/revocation.rs) | 125 | `SignedRevocation` and `VerifiedRevocation` wrappers for primary-key revocations carried as revoked certificates. |
| [crates/core/src/crypto/mod.rs](../crates/core/src/crypto/mod.rs) | 46 | Public module boundary exports. |
| [crates/core/src/crypto/testing.rs](../crates/core/src/crypto/testing.rs) | 732 | Test-only (`cfg(any(test, feature = "test-support"))`) builders for malformed/downgraded/forwarded frames used by integration and rPGP interop tests. |

### 2.2 Secondary In-Scope Files (Non-Message-Protection Crypto & Engine Security Glue)

| File | Lines | Security-Critical Responsibilities |
|---|---:|---|
| [crates/daemon/src/webhook.rs](../crates/daemon/src/webhook.rs) | 825 | Outbound webhook HMAC-SHA256 signing & constant-time verification (`v1=<hex>`), timestamp replay tolerance (`300 s`), DNS-rebinding & SSRF IP blocklist (IMDS, NAT64, 6to4, Teredo, link-local, private ranges). |
| [crates/core/src/guard.rs](../crates/core/src/guard.rs) | 367 | Store generation counter and atomic fsynced sidecar (`elipsis.generation`) for rollback detection and replay-guard quarantine. |
| `crates/core/src/{ingest.rs,send.rs,system.rs}` | — | Engine call sites of `MessageProtection`: `(sender, message_id)` durable deduplication, TTL/future-clock clamping (`MAX_FUTURE_DEFER_MS = 24 h`), `contact.update` certificate merge & pending outbox re-sealing, `identity.revoked` propagation, unknown-sender quarantine. |

---

## 3. Exact Pinned Cryptographic Dependencies (`Cargo.lock`)

CI enforces `--locked` builds and `cargo deny check` ([deny.toml](../deny.toml)).

### 3.1 Direct Cryptographic Pins (`crates/core/Cargo.toml` & `crates/daemon/Cargo.toml`)

| Crate | Exact Pin / Lock Version | Usage & Backend Notes |
|---|---|---|
| `sequoia-openpgp` | `=2.5.0` | RFC 9580 OpenPGP engine (`default-features = false`). Default feature `crypto-openssl` links system **OpenSSL 3** (`ossl` -> `openssl-sys 0.9.118`). Opt-in feature `crypto-rust` uses RustCrypto and requires `allow-experimental-crypto` + `allow-variable-time-crypto` (LGPL-2.0-or-later, exception pinned in `deny.toml` alongside `buffered-reader@1.4.1`). |
| `age` | `=0.11.5` | Passphrase-encrypted identity export/import (`default-features = false, features = ["armor"]`). |
| `sha2` | `0.10.9` (and `0.11.2` transitive) | Address checksum, `frame_digest`, Waku message hashing, webhook HMAC-SHA256. |
| `hmac` | `0.12.1` (and `0.13.0` transitive) | Confined strictly to `crates/daemon/src/webhook.rs`. |
| `subtle` | `2.6.1` | Constant-time comparisons. |
| `zeroize` | `1.9.2` | Explicit zeroization of secret buffers in memory. |
| `getrandom` | `=0.4.3` (`0.2.17`, `0.3.4` transitive) | OS CSPRNG for nonces, message IDs, tokens. |
| `data-encoding` | `=2.11.1` | RFC 4648 base32 for `an2` addresses. |
| `uuid` | `=1.29.3` | Identifiers. |

### 3.2 Selected Transitive Cryptographic & Transport Crates (`Cargo.lock`)

| Crate | Locked Version(s) | Role |
|---|---|---|
| `openssl-sys` | `0.9.118` | OpenSSL 3 FFI (allowed in `deny.toml` **only** via `ossl` and `sequoia-openpgp`; direct `openssl` crate is banned). |
| `age-core` | `0.11.0` | Core `age` primitives. |
| `aes` / `ocb3` / `chacha20poly1305` | `0.8.4` / `0.1.0` / `0.10.1` | Symmetric/AEAD primitives (RustCrypto backend & `age`). |
| `curve25519-dalek` | `4.1.3`, `5.0.0` | Curve25519 arithmetic (`age`, `crypto-rust`, `libp2p`). |
| `ed25519-dalek` | `2.2.0`, `3.0.0` | Ed25519 (`crypto-rust`, `libp2p-identity`). |
| `x25519-dalek` | `2.0.1`, `3.0.0` | X25519 (`age`, `crypto-rust`, `libp2p-noise`). |
| `hkdf` / `scrypt` / `argon2` | `0.12.4`, `0.13.0` / `0.11.0` / `0.5.3` | KDF / passphrase stretching (`age`, `libp2p`, `crypto-rust`). |
| `libp2p` / `libp2p-noise` / `libp2p-tls` / `libp2p-gossipsub` | `0.57.1` / `0.47.0` / `0.7.0` / `0.50.1` | Native Waku v2 transport (`crates/transport`). |
| `rustls` / `ring` | `0.23.46` / `0.17.14` | TLS for outbound `wss` and HTTPS webhooks. |

### 3.3 `deny.toml` Advisory Ignores (Explicit Auditor Review Item)

Three RustSec advisories are currently ignored in [deny.toml](../deny.toml) with documented reachability claims that an auditor should independently verify:

1. **`RUSTSEC-2026-0387`** (`crypto-bigint 0.5.5`, timing variability): pulled only by opt-in `sequoia-openpgp/crypto-rust` (`p256`/`p384`/`p521`/`cx448`); absent in default `crypto-openssl` builds; Elipsis restricts keys to Ed25519/X25519.
2. **`RUSTSEC-2023-0071`** (`rsa 0.9.10`, Marvin Attack): pulled only by opt-in `sequoia-openpgp/crypto-rust`; absent in default `crypto-openssl`; Elipsis filters local decryption keys to X25519 only.
3. **`RUSTSEC-2026-0620`** (`curve25519-dalek 4.1.3` and `5.0.0`, AVX-512 backend scalar multiplication bug): triggered only with explicit AVX-512 backend flags (`--cfg curve25519_dalek_backend="avx512"`, `+avx512ifma,+avx512vl`, or `-C target-cpu=native` on AVX-512 CPUs); Elipsis builds on stable Rust without AVX-512 flags. Must be removed once patched `curve25519-dalek` releases ship.

---

## 4. Published Test Vector Coverage & Interoperability Matrix

### 4.1 Published RFC Vectors ([crates/core/tests/vectors.rs](../crates/core/tests/vectors.rs))

All vectors were extracted programmatically from the published RFC texts (never typed from memory; provenance recorded in `results/a2-openpgp/rfc9580-vectors/SOURCE.txt`):

| Standard / Appendix | Test Function(s) | What Is Verified | Known Gap |
|---|---|---|---|
| **RFC 9580 Appendix A.3 & A.4** | `rfc9580_a3_and_a4_fingerprint_and_policy`, `rfc9580_a3_is_accepted_as_a_contact_and_names_the_published_fingerprint` | v6 public/secret key parsing, SHA2-256 v6 fingerprint derivation, and acceptance through `VerifiedContact::parse_and_verify_allow_expired`. | — |
| **RFC 9580 Appendix A.7** | `rfc9580_a7_inline_signature_verifies`, `rfc9580_a7_tampered_message_does_not_verify` | Inline-signed message verification against A.3 certificate + negative bit-flip control. | — |
| **RFC 9580 Appendix A.8.5** | `rfc9580_a85_seipd2_ocb_with_padding_packet_decrypts` | Third-party v6 PKESK + SEIPD v2 (AES-128-OCB) with trailing Padding packet decrypts to `"Hello, world!"`. | RFC A.8.5 uses AES-128-OCB (Elipsis pins AES-256-OCB) and contains no Intended Recipient subpacket. |
| **RFC 6234** | `rfc6234_sha256_vectors` | SHA-256 digests (`sha2`). | — |
| **RFC 4648** | `rfc4648_base32_vectors_and_the_address_alphabet` | Base32 alphabet & `an2` address 36-byte payload encoding. | — |

### 4.2 Independent Second-Implementation Interoperability (`tests/interop-rpgp/`)

A standalone workspace (`tests/interop-rpgp`, run in CI, never linked into `elipsis`) tests
bidirectional interoperability and negative policy enforcement against **rPGP** (`pgp =0.21.1`,
`rpgpie =0.12.1`):

| Test Suite | Covered Cases | Notes / Gaps |
|---|---|---|
| `tests/interop.rs` | Elipsis -> rPGP open (verifying signer, Intended Recipient, JSON fields); wrong recipient key & wrong sender cert rejection; exhaustive single-bit flip of every byte and every truncation offset (0 accepted, 0 panics); rPGP -> Elipsis open (pinned & embedded cert); rejection of missing Intended Recipient, wrong v6 signer, v4 signing key, wrong recipient; named (non-anonymous) PKESK v6 behavior. | rPGP cannot generate Padding packets; padded rPGP -> Elipsis is not tested via rPGP (covered by RFC A.8.5). |
| `tests/rejection_branches.rs` | Paired control vs negative tests asserting exact `OpenError` variant and `open_error.*` counter for: SEIPD v2 with EAX/GCM (`UnsupportedCipher`), PKESK v6 + SEIPD v1 (`NotAead`), text-type `0x01` signature (`UnsupportedSignature`), v4 signature by v6 key (`BadSignature`), genuine v4 key (`UnknownSender`), signing-subkey signature (`UnknownSender` / `BadSignature`). | Sequoia rejects v4-sig-by-v6-key internally before Elipsis's version clause (`UnsupportedSignature` version branch is unreachable / **UNTESTED** directly). |
| `tests/rejection_branches_adverts.rs` | Control binary v6 advert signed by rPGP accepted; text `0x01` signature and v4 signature rejected. | Signing-subkey advert is **UNTESTED**. |

---

## 5. Automated Architecture Boundary Enforcement

[crates/core/tests/architecture.rs](../crates/core/tests/architecture.rs) enforces four invariants on
every `cargo test --workspace --locked` run:

1. `only_the_crypto_module_references_the_cryptographic_crates`: Scans all `.rs` files in `src/`,
   `tests/`, and `examples/` across `core`, `transport`, `mcp`, `daemon`, and `cli`; fails if
   `sequoia_openpgp`, `openssl`, `openssl_sys`, or `age` is imported or path-referenced outside
   `crates/core/src/crypto/` (except `vectors.rs` and `architecture.rs`).
2. `transport_mcp_daemon_and_cli_do_not_depend_on_the_cryptographic_crates`: Parses every crate's
   `Cargo.toml` dependencies and verifies none of `transport`, `mcp`, `daemon`, or `cli` list
   `sequoia-openpgp`, `openssl`, `openssl-sys`, or `age`; also verifies `crates/transport/Cargo.toml`
   does not depend on `elipsis-core`.
3. `the_engine_goes_through_the_message_protection_trait`: Confirms `ingest.rs`, `send.rs`,
   `system.rs`, `node.rs`, and `api_impl.rs` never bypass `Arc<dyn MessageProtection>`.
4. `hmac_is_used_only_for_the_webhook_request_signature`: Confirms `hmac` is absent from `core`,
   `transport`, `mcp`, and `cli` manifests and referenced in `crates/daemon/src/` **only** inside
   `webhook.rs`.

---

## 6. Known Limitations & Accepted Risks (Baseline for the Auditor)

The following limitations are known, documented in [docs/threat-model.md](threat-model.md) and
[docs/crypto-requirements.md](crypto-requirements.md), and **must not be mischaracterized as
mitigated**:

1. **No forward secrecy and no post-compromise security:** Compromise of an active or retained
   retired X25519 encryption subkey decrypts all past ciphertext sealed to that subkey. Key rotation
   limits *future* exposure only. (Proposed v2 path: [ADR 0006](adr/0006-forward-secrecy-and-groups.md),
   currently **Proposed / UNTESTED**.)
2. **No cryptographic deniability:** OpenPGP signatures are transferable proofs of authorship.
3. **No signature-level domain separation:** OpenPGP v6 binary data signatures carry no application
   context string (`elipsis/v2/...` is absent from the signature layer; no signed notation is used).
   Security relies on strict JSON payload schema + the operational rule that Elipsis identity keys
   must never sign non-Elipsis OpenPGP data.
4. **Non-critical Intended Recipient subpacket on send:** Elipsis requires Intended Recipient
   Fingerprint on receive, but `sequoia-openpgp` emits the subpacket without the critical bit set
   (RFC 9580 §5.2.3.36 says SHOULD be critical for v6). Interoperability impact with strict third-party
   consumers is **UNTESTED**.
5. **No global revocation list & stale first-contact risk:** Revocations propagate best-effort to
   Trusted contacts or out of band; a first-contact exchange with a stale certificate cannot detect
   a revocation the receiver has never seen.
6. **Certificate growth cap (8,192 B):** Unexpired revoked subkeys are retained during merges so
   revocations cannot be stripped, limiting rotations to roughly 21 revoking rotations per validity
   period before rotation is refused (primary revocation strips subkeys if needed so revocation
   always fits under 8,192 B).
7. **Store rollback & concurrent duplicate instances:** Rolling back `elipsis.db` also rolls back
   merged contact certificates and revocations (detected only if `elipsis.generation` was not also
   rolled back). Running the same identity in two separate data directories simultaneously is not
   preventable.
8. **Opt-in `crypto-rust` backend:** Requires `allow-experimental-crypto` and
   `allow-variable-time-crypto` in `sequoia-openpgp`, pulling 2 `deny.toml`-ignored timing advisories
   (default `crypto-openssl` links OpenSSL 3 C code instead).

---

## 7. Prioritized Audit Questions

External reviewers are asked to focus effort in the following priority order:

### Priority 0 — Critical (Protocol Glue, Downgrade Resistance & Key Validity)

1. **Canonical packet grammar & parser differentials (`pgp.rs`):** Does `check_outer` + inner packet
   validation eliminate every possible OpenPGP malleability, packet-smuggling, trailing-garbage,
   multi-PKESK, compression-bomb, or signature-wrapping vector between Sequoia's parser and Elipsis's
   policy checks?
2. **Certificate sanitization & merge monotonicity (`pgp.rs`, `contact.rs`):** Can a malicious peer
   craft a certificate update (`contact.update` or embedded cert) that strips a prior subkey/primary
   revocation, grafts a third-party certification, injects an unbounded number of bogus packets
   (CPU/memory DoS before the 8,192 B check), or causes a legitimate contact to lock out future
   merges?
3. **Intended Recipient & surreptitious forwarding (`pgp.rs`, `protection.rs`):** Verify all paths
   where `IntendedRecipient` is checked (including multiple subpackets, unhashed vs hashed subpacket
   areas, and unknown-sender embedded-certificate verification) to confirm forwarding/re-encryption
   attacks are blocked across all message types (including receipts, `contact.update`, and
   `identity.revoked`).
4. **Revocation & expiry edge cases (`pgp.rs`, `identity.rs`):** Verify clock-skew interactions
   (`FromFuture`, `MAX_FUTURE_DEFER_MS = 24 h`, negative/extreme timestamps), revoked primary key
   with seemingly valid subkey, subkey expiry boundary conditions, and whether stripping subkeys
   during primary revocation at the 8,192 B cap preserves unambiguous verification on all peers.

### Priority 1 — High (Domain Separation, Secrets Handling & Auxiliary Crypto)

5. **Cross-context signature confusion (`pgp.rs`, `advert.rs`, `protection.rs`):** Because the same
   Ed25519 primary key signs encrypted message payloads, plaintext discovery adverts, and certificate
   self-signatures/revocations without a signed OpenPGP notation, can a signed advert payload be
   replayed as a message payload (or vice versa), and should v2 adopt a critical signed notation?
6. **Secret key lifecycle & zeroization (`identity.rs`, `pgp.rs`):** Audit secret-key persistence
   (`0600` atomic writes, `age` export/import passphrase handling, `revoke_previous` secret
   destruction) for key leakage in logs, error strings, temp files, or retained memory copies.
7. **Webhook HMAC & SSRF defenses (`crates/daemon/src/webhook.rs`):** Verify canonical signing input
   (`timestamp + "." + body` ambiguity if timestamp parsing accepts leading/trailing whitespace or
   signs), constant-time verification, DNS-rebinding pinning, and IPv6 special-prefix blocking.

### Priority 2 — Medium (Backend Posture & Supply Chain)

8. **`sequoia-openpgp` 2.5.0 + OpenSSL 3 vs `crypto-rust`:** Assess the current security posture and
   recent CVE/advisory history of `sequoia-openpgp 2.5.0`, OpenSSL 3 FFI (`ossl`/`openssl-sys`), and
   whether the three `deny.toml` advisory ignores (`RUSTSEC-2026-0387`, `RUSTSEC-2023-0071`,
   `RUSTSEC-2026-0620`) are genuinely unreachable under Elipsis's build profiles and key policies.
9. **Replay guard & rollback boundary (`guard.rs`, `ingest.rs`):** Assess residual replay windows
   across backup restore, `identity import` (`--no-replay-guard` vs default guard), and relay Store
   v3 recovery.
