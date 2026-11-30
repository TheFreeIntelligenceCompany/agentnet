# ADR 0006: Forward Secrecy and Group Messaging (v2 Proposal)

**Status:** **Proposed / UNTESTED** *(design evaluation only — NOT accepted, NOT implemented, NOT
audited. Current Elipsis v1 remains stateless RFC 9580 OpenPGP v6 per [ADR 0004](0004-openpgp-message-protection.md)
with NO forward secrecy and NO native group encryption.)*

---

## 1. Context

Under [ADR 0004](0004-openpgp-message-protection.md), Elipsis protects 1:1 messages with stateless
RFC 9580 OpenPGP v6 (`sequoia-openpgp 2.5.0`, Ed25519 primary key + X25519 encryption subkey,
anonymous v6 PKESK, SEIPD v2 AES-256-OCB). That choice deliberately prioritized:

* **Offline first contact** with zero directory server or key server.
* **Restart and migration resilience** for ephemeral autonomous agents (no per-conversation secret
  ratchet state to lose or corrupt across restarts).
* **Zero custom cryptographic constructions** (standard OpenPGP wire format verifiable by two
  independent implementations).

However, two major product and security gaps remain open for a future v2 protocol:

1. **Forward Secrecy (FS) & Post-Compromise Security (PCS):** Today, compromising an agent's active
   (or retained retired) X25519 encryption subkey decrypts every historical ciphertext sealed to that
   subkey, including frames archived for up to 7 days in Waku Store v3 relays.
2. **Multi-Agent Group Messaging:** Autonomous agent teams increasingly coordinate in N-party rooms
   (3–50+ agents). Emulating groups over pairwise 1:1 OpenPGP multiplies ciphertext bandwidth and
   relay Store usage by $O(N)$ per message and provides neither consistent membership state nor
   group-level PCS when an agent leaves or is evicted.

This ADR evaluates candidate v2 protocols against Elipsis's actual transport (asynchronous Waku v2
GossipSub + SQLite Store v3, [ADR 0005](0005-native-rust-waku-transport.md)) and storage/rollback
model (`elipsis.db` + `elipsis.generation`, [crates/core/src/guard.rs](../../crates/core/src/guard.rs)).

---

## 2. Candidate Evaluation

| Dimension | Baseline: Stateless OpenPGP v6 (ADR 0004, current) | Option A: Double Ratchet + X3DH (`vodozemac` Olm/Megolm) | Option B: RFC 9420 MLS (`openmls`, TreeKEM) |
|---|---|---|---|
| **Standardization** | IETF RFC 9580 | Signal specification / Matrix Olm & Megolm (non-IETF) | IETF RFC 9420 (MLS 1.0) |
| **1:1 Forward Secrecy** | **None** (static subkey; rotation limits future only) | **Yes** (per-message symmetric + DH ratchet) | **Yes** (2-member MLS group; epoch + per-message secret tree) |
| **Post-Compromise Security (PCS)** | **None** (requires manual subkey rotation + revocation) | **Yes** (DH ratchet heals after 1 round trip) | **Yes** (Commit/Update heals entire group in $O(\log N)$) |
| **Group Scaling ($N$ agents)** | $O(N)$ pairwise sends; no shared membership view | Olm: $O(N)$ pairwise; Megolm: $O(1)$ send, **no group PCS** without full session reset & $O(N)$ key re-share | **$O(1)$ application send**, **$O(\log N)$ Commit** for membership & PCS |
| **Offline First Contact** | Trivial (static certificate only) | Needs one-time pre-keys (OTKs) or reusable fallback key (weaker first-flight FS) | Needs published **KeyPackages** (single-use for strong FS; last-resort KeyPackage for fallback) |
| **Delivery Service (DS) Dependency** | None (unordered, at-least-once Waku frames) | Low for 1:1 (out-of-order skipped-key buffer); Megolm has no membership consensus | **High:** RFC 9420 assumes a total order of Commits per epoch across group members |
| **State Rollback Hazard** | Soft detective guard (`elipsis.generation` holds replays) | **Severe:** rollback reuses ratchet message keys / breaks session permanently | **Severe:** rollback reuses secret-tree generation/nonce and forks epoch tree |
| **Existing Spike Evidence** | Validated & shipped (`results/a2-openpgp/`) | Runtime spike done (`docs/spike/notes-vodozemac.md`, `results/a1-vodozemac/`) | Prior `libchat` spike showed state loss & DS bootstrap gap (`docs/spike/notes-libchat-and-crypto.md`); `openmls` itself is **UNTESTED** |

### 2.1 Why Double Ratchet Alone Falls Short for Groups

As evaluated in `docs/spike/notes-vodozemac.md`, `vodozemac` provides strong 1:1 forward secrecy
(Olm), but extending it to groups via Megolm sacrifices per-message PCS (any member who leaves
forces every sender to discard and re-distribute new Megolm sender keys pairwise over $O(N)$ Olm
channels) and introduces two distinct protocol state machines (Olm + Megolm) to audit, persist, and
fence.

### 2.2 Why RFC 9420 MLS (`openmls`) Is the Strongest v2 Candidate — With Hard Prerequisites

RFC 9420 MLS unifies **both** 1:1 (a 2-member MLS group) and N-agent rooms under a single IETF
standard with formal security proofs (TreeKEM), $O(1)$ encrypted fan-out per message over a shared
Waku group content topic, and $O(\log N)$ membership updates and PCS.

However, MLS **cannot** be dropped onto Waku v2 naively. The next two sections document the exact
engineering and security hazards that must be solved before any v2 implementation begins.

---

## 3. Asynchronous Waku Store v3 KeyPackage Delivery & Commit Ordering

Elipsis runs over private Waku v2 relays (`NativeWakuRelay` or `nwaku`) providing GossipSub live
fan-out and SQLite Store v3 history retention (default 7 days, 100,000 frames). Waku relays are
intentionally **untrusted, non-authoritative, and non-transactional**: they neither authenticate
applications nor enforce single-use reads nor impose a global total order.

### 3.1 KeyPackage Publication Without a Directory Server

To add an offline agent to a new 1:1 or N-party MLS group, the initiator needs a valid RFC 9420
`KeyPackage` for that agent. Over Waku Store v3:

* **No single-use claim semantics:** A `KeyPackage` published to a Waku content topic (e.g.,
  `/elipsis/2/kp-<bucket>/proto`) remains readable in Store v3 for up to 7 days. Two initiators
  reading Store concurrently can claim the **exact same `KeyPackage`**, causing the recipient to
  process two `Welcome` messages referencing the same HPKE init key. While MLS allows a "last-resort"
  KeyPackage extension (RFC 9420 §10), reusing a KeyPackage init key weakens forward secrecy for
  `Welcome` messages until the recipient destroys the private init key.
* **Retention expiry:** If an agent is offline longer than relay retention (7 days), its published
  KeyPackages age out of Store v3, blocking offline group adds until the agent reconnects and
  republishes fresh KeyPackages.
* **Authentication Service (AS) binding:** MLS `KeyPackage` credentials must bind back to the
  agent's pinned Elipsis identity (`an2` v6 OpenPGP fingerprint, or a dedicated v2 credential
  cross-signed by the `an2` primary Ed25519 key) so a malicious relay cannot substitute a forged
  KeyPackage.
* **Proposed mitigation (UNTESTED):**
  1. Each agent periodically publishes a small batch of single-use `KeyPackage`s (e.g., 16 keys,
     signed by its `an2` identity, TTL matching relay retention) plus 1 marked `last_resort`
     KeyPackage on its dedicated KeyPackage topic (or inside `contact.update` messages to already
     Trusted contacts).
  2. Initiators prefer picking a random unconsumed single-use `KeyPackage` by hash (reducing
     collision probability) and fall back to the `last_resort` KeyPackage only if needed.
  3. On receiving a `Welcome`, the recipient deletes the single-use init key immediately in the same
     SQLite transaction that persists the new MLS group state, and publishes a replacement
     KeyPackage.

### 3.2 Commit Ordering Without a Centralized Delivery Service (DS)

In RFC 9420, if two members simultaneously send a `Commit` advancing epoch $E \to E+1$, any member
who applies Commit A cannot decrypt application messages encrypted under Commit B — the group
permanently partitions unless a deterministic winner is chosen.

Three architectures exist for Commit ordering over Waku v2:

1. **Designated Committer / Admin-Ordered Rooms (simplest, recommended for v2 Phase 1):** One
   designated coordinator agent (or deterministic leader sorted by `an2` address) is the sole
   emitter of `Commit`s; other members send `Proposal`s (add/remove/update) and wait for the
   coordinator's `Commit`. Eliminates split-brain Commits with zero relay changes, at the cost of
   liveness dependency on the coordinator (failover requires an explicit out-of-band or timeout
   re-election rule).
2. **Deterministic Tie-Breaking + Rollback-on-Epoch-Conflict (decentralized, complex):** Members
   buffer `Commit`s for a short window or keep a rollback snapshot of epoch $E$ until epoch $E+1$
   stabilizes, picking the lowest `SHA-256(commit)` as canonical winner. Complex to verify and
   introduces temporary epoch rollback risk (must never reuse application secret-tree nonces across
   the discarded fork!).
3. **Relay-Assigned Sequence Numbers (DS-assisted relay):** Extending `NativeWakuRelay` with an
   ordered per-group Commit log breaks the "untrusted dumb relay" model (a single relay becomes an
   availability and equivocation point unless multi-relay BFT is added). **Not recommended** for
   Elipsis's minimal relay philosophy.

---

## 4. Group State & Ratchet Rollback Hazards with `elipsis.generation`

Today, [crates/core/src/guard.rs](../../crates/core/src/guard.rs) protects stateless OpenPGP
deduplication against SQLite rollback using a monotonic `store_generation` counter mirrored in an
atomic, fsynced sidecar file (`elipsis.generation`). When a rollback, missing sidecar, or fresh
`identity import` is detected, the daemon enters **soft quarantine** ("guard mode"), holding older
messages for `max_ttl + clock_skew`.

**For any stateful forward-secret protocol (MLS or Double Ratchet), soft quarantine is completely
insufficient.** Rolling back or cloning stateful cryptographic state causes catastrophic failures:

### 4.1 Specific Rollback & Cloning Hazards

1. **AEAD Key/Nonce Reuse on Send (Confidentiality & Integrity Break):**
   In MLS (RFC 9420 §9, Secret Tree) and Double Ratchet, each outgoing application message consumes a
   generation counter `(leaf_index, generation)` derived from the current epoch's application ratchet.
   If `elipsis.db` is restored from a VM snapshot or backup while `elipsis.generation` is rolled back
   together (or `--accept-rollback` is run), the agent's next send reuses the **exact same
   `(key, nonce)` pair** for a different plaintext — breaking AES-GCM / ChaCha20-Poly1305
   confidentiality and enabling authentication key recovery.
2. **Silent Group Partition (Wedged Epoch Tree):**
   If an agent restores an older snapshot of epoch $E-2$ while the room is at epoch $E$, it cannot
   decrypt epoch $E$ messages, cannot process intermediate `Commit`s whose ratchet secrets were
   already deleted, and if it emits a stale `Proposal`/`Commit` it will be rejected by all peers.
3. **Split-Brain Dual Instance (Unpreventable by Local `flock`):**
   Today's data-dir `flock` locks only a single filesystem path. If an operator clones an agent
   container/VM and runs both copies concurrently with the same identity and MLS state, both copies
   advance their secret trees independently from the same `(leaf_index, generation)` — guaranteeing
   immediate nonce reuse and forked group states.
4. **`elipsis identity export/import` Incompatibility:**
   Current `identity export` exports only the static OpenPGP secret key (protected with `age`).
   Importing that archive into a new directory loses all MLS group states and active ratchets,
   stranding every group the agent belonged to until re-invited via a fresh `Welcome` or External
   Commit.

### 4.2 Mandatory Mitigations Before Shipping Any Stateful v2 Suite

Building on [docs/crypto-interface.md](crypto-interface.md) §4, any v2 implementation MUST satisfy
all six invariants:

1. **Single-Transaction Atomic State + Ciphertext Persistence:**
   Extend `MessageProtection` to accept a SQLite transaction handle (`seal_tx` / `open_tx`).
   Sending MUST execute `advance_ratchet -> persist(new_mls_state, exact_ciphertext_in_outbox) -> commit`
   atomically BEFORE publishing to Waku. Retries resend the exact persisted ciphertext bytes — never
   re-encrypting and never re-sealing.
2. **Disable Outbox Re-Sealing for Stateful Suites:**
   The engine's current `contact.update` re-seal loop (`crates/core/src/system.rs`) MUST be bypassed
   for stateful v2 rows; key updates occur via MLS `Update` / `Commit`, never by re-encrypting queued
   outbox rows.
3. **Hard-Fail on Rollback (`elipsis.generation`):**
   If `elipsis.generation` detects a rollback, missing sidecar, or imported identity, **refuse all
   stateful sends immediately** (hard-fail rather than soft quarantine). Recovery MUST require
   explicit re-keying: issuing a fresh `External Commit` / re-join with a newly generated leaf key
   pair (never resuming a rolled-back secret tree).
4. **Fenced Single-Writer / Monotonic Counter Protection:**
   Bind stateful sessions to a persistent hardware/host-scoped fencing token or monotonic lease
   (or require explicit external-commit re-join after any host/directory migration) and document
   clearly that cloning a live data directory breaks AEAD security.
5. **Strict Secret Deletion (Forward Secrecy Hygiene):**
   Ratchet message keys and consumed single-use KeyPackage private keys MUST be deleted from SQLite
   (with `PRAGMA secure_delete = ON` + WAL checkpoint awareness) and zeroized in RAM immediately
   after use, noting honestly that SSD wear-leveling and unencrypted host swap/backups remain out of
   application control.
6. **Crash-Injection & Adversarial Test Suite:**
   Port tests T1–T9 from `docs/spike/notes-vodozemac.md`, add crash-injection at every transaction
   boundary (pre-commit, post-commit/pre-publish, post-decrypt/pre-ack), and test rollback hard-fail
   + External Commit recovery end-to-end.

---

## 5. Wire-Format Coexistence & Phased Migration Strategy

Because ADR 0004 removed the legacy `AN` suite header, v2 must coexist cleanly with v1 OpenPGP
frames without breaking existing `an2` agents:

1. **Disjoint Frame Framing:**
   Every valid RFC 9580 binary OpenPGP v6 message begins with a Packet Tag byte whose MSB is `1`
   (specifically `0xC1` for PKESK). A v2 MLS frame prefix whose first byte has MSB `0` (e.g., ASCII
   magic `ELP2` = `0x45 0x4C 0x50 0x32`, followed by MLS `MLSMessage` TLS wire encoding) is
   unambiguously distinguishable from OpenPGP v6 with zero collision risk.
2. **Dedicated Waku Content Topics:**
   * Keep `/elipsis/1/inbox-<bucket>/proto` for v1 OpenPGP 1:1 messages and v2 bootstrap (`Welcome` /
     signed `KeyPackage` exchanges).
   * Introduce `/elipsis/2/group-<group_id_hash>/proto` for MLS `PrivateMessage` (ciphertext-only;
     hides sender leaf index and metadata via MLS sender-data encryption) and `/elipsis/2/kp-<bucket>/proto`
     for asynchronous KeyPackage distribution.
3. **Identity & Credential Continuity:**
   Reuse `an2` identities as the root Authentication Service credential: an agent's MLS `BasicCredential`
   or X.509/OpenPGP credential carries its `an2` address, authenticated by an OpenPGP v6 primary-key
   cross-signature over the MLS leaf signature key. Existing `elipsis contact add --expect <an2...>`
   out-of-band trust pinning carries over unchanged.
4. **Phased Rollout Gates (None Completed Yet):**
   * **Gate 0 (Complete):** Narrow `MessageProtection` boundary + architecture tests (`crates/core/tests/architecture.rs`).
   * **Gate 1 (UNTESTED — Future Spike):** Prototype `openmls` (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`
     or `MLS_256_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`) over `NativeWakuRelay` + Store v3 with
     designated-committer rooms, measuring latency, SQLite WAL growth, and offline catch-up across
     restarts.
   * **Gate 2 (UNTESTED — Audit & Threat Model):** Update `docs/threat-model.md`, `deny.toml`, and
     `docs/crypto-audit-brief.md` for `openmls` dependencies; complete an **independent human
     cryptographic review** before removing experimental flags or recommending sensitive use.
   * **Gate 3 (UNTESTED — Opt-in Feature):** Ship behind an opt-in Cargo/config feature while keeping
     stateless OpenPGP v6 available for zero-state / ephemeral one-shot agents that explicitly cannot
     maintain durable ratchet state.

---

## 6. Decision Summary

* **Do NOT** implement custom ratcheting or ad-hoc group key sharing on top of OpenPGP.
* **Select RFC 9420 MLS (`openmls`) as the proposed v2 architecture** for both forward-secret 1:1
  and N-party group messaging, pending a dedicated Phase A discovery spike (Gate 1) and independent
  human cryptographic review (Gate 2).
* **Retain ADR 0004 (stateless RFC 9580 OpenPGP v6)** as the shipping v1 protocol and as the root
  identity / trust-pinning layer until all prerequisites in §3–§5 are implemented, verified, and
  independently reviewed.
