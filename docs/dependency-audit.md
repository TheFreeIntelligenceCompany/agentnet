# Dependency audit

Status: live inventory from `cargo metadata`, `cargo tree`, and `cargo deny` on the current OpenPGP + native Waku v2 tree (ADR 0004 + ADR 0005; `Cargo.lock` of **665** packages, **0** git sources), updated 2026-11-29. Nothing here is a security review of the dependencies; it is an inventory plus automated check results. Licence obligations (LGPL, OpenSSL, `crypto-rust`, static musl) are in `docs/licensing.md`.

**GitHub Actions CI (`ubuntu-latest`, x86_64) is green on `main`** across all 6 automatic jobs (`.github/workflows/ci.yml`):
1. `check` (`cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo clippy -p agentnet-transport --all-targets --all-features --locked -- -D warnings`, `cargo test --workspace --locked`)
2. `pure-rust` (`--no-default-features --features crypto-rust` build/clippy/test + zero `openssl-sys`/`bindgen` graph assertion)
3. `static-musl` (`x86_64-unknown-linux-musl` `--no-default-features --features crypto-rust`, verified zero `PT_INTERP` and zero `DT_NEEDED` via `readelf`, end-to-end smoke test)
4. `msrv` (`rustc 1.89.0` locked build)
5. `deny` (`cargo deny check --all-features --locked` across 5 targets)
6. `interop` (`tests/interop-rpgp`, 10 cross-implementation tests)

## 0. Cryptography backends, native transport & `deny.toml` policy

* `crates/core/Cargo.toml`: `sequoia-openpgp = "=2.5.0"` (`default-features = false`) with two mutually exclusive features:
  * `crypto-openssl` (**default**, ADR 0004): links system OpenSSL 3 via `ossl 1.5.5` + `openssl-sys 0.9.118` (build requires OpenSSL 3 headers/`OPENSSL_DIR`, `pkg-config`, C compiler, and `libclang` for `bindgen`; runtime dynamically links `libssl.3` / `libcrypto.3`). Verified on macOS arm64, Linux arm64 (`results/final/linux-arm64-final.txt`), and Linux x86_64 (`results/final/review-fixes-x86_64.txt`, CI).
  * `crypto-rust` (**opt-in**, ADR 0005): `--no-default-features --features crypto-rust` enables `sequoia-openpgp/crypto-rust`, `allow-experimental-crypto`, and `allow-variable-time-crypto`. Eliminates OpenSSL 3 and `libclang`/`bindgen` completely (enabling 100% static `*-unknown-linux-musl` binaries). **Security caveat:** experimental and variable-time per Sequoia; not independently audited.
* `age = "=0.11.5"` (exact-pinned from `0.12.1` to resolve `kem 0.3` conflict with opt-in `crypto-rust`; identical `age` v1 scrypt wire format). **`hpke` is completely absent from `Cargo.lock`.**
* `crates/transport/Cargo.toml`: adds `waku-native` (`libp2p 0.57.1`, `libp2p-allow-block-list 0.7.0`, `prost 0.14.6`, `futures 0.3.34`, `rusqlite 0.42.0`, `tokio-util 0.7.20`, `tracing 0.1.44`).
* **`deny.toml` policy (5 targets: `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`; `all-features = true`):**

| Policy rule | Why | Scope |
|---|---|---|
| `[[licenses.exceptions]] crate = "sequoia-openpgp@2.5.0", allow = ["LGPL-2.0-or-later"]` | Declared licence is LGPL-2.0-or-later | Exact crate + version |
| `[[licenses.exceptions]] crate = "buffered-reader@1.4.1", allow = ["LGPL-2.0-or-later"]` | Sequoia dependency | Exact crate + version |
| `{ crate = "openssl-sys", wrappers = ["ossl", "sequoia-openpgp"] }` | Required by default `crypto-openssl` backend only | `openssl` and `native-tls` remain banned |
| `RUSTSEC-2026-0387` ignore (`crypto-bigint 0.5.5`) | Pulled ONLY by opt-in `sequoia-openpgp/crypto-rust` via NIST/X448 crates (`p256`/`p384`/`p521`/`cx448`); unreachable on Ed25519/X25519 | Absent in default `crypto-openssl` builds |
| `RUSTSEC-2023-0071` ignore (`rsa 0.9.10`, Marvin Attack) | Pulled ONLY by opt-in `sequoia-openpgp/crypto-rust`; unreachable because AgentNet rejects RSA keys | Absent in default `crypto-openssl` builds |
| `RUSTSEC-2026-0620` ignore (`curve25519-dalek 4.1.3` / `5.0.0`, AVX-512 backend bug) | Affects ONLY the AVX-512 backend (`4.1.3` nightly-only; `5.0.0` requires explicit AVX-512 cfg/`target_feature`/`target-cpu=native`); AgentNet builds on stable without AVX-512 flags; `x25519-dalek` unaffected; no patched release on crates.io yet | Temporary until patched `curve25519-dalek` ships |

## 1. Counts

| Measure | Value | How obtained |
|---|---|---|
| Packages in `Cargo.lock` | **665** (0 git sources) | `Cargo.lock` (`[[package]]`) |
| Resolved packages for `aarch64-apple-darwin` (all features, all kinds) | **530** total (**524** external + 6 workspace members) | `cargo metadata --format-version 1 --locked --filter-platform aarch64-apple-darwin` |
| Unique normal + build pairs (`cargo tree -e normal,build --workspace`) | **426** (default) / **493** (`--all-features`) | `cargo tree --locked` |
| Duplicate crate names (`aarch64-apple-darwin`) | **30** (default) / **50** (`--all-features`) | warnings only (`deny.toml`) |
| Direct external dependencies of the 6 workspace crates | **36** name+version pairs | section 2 |
| Distinct licence expressions (524 external crates) | **34** | section 3 |

## 2. Direct dependencies

MSRV note: highest declared `rust-version` is **1.89.0** (`rusqlite 0.42.0`, `uuid 1.29.3`); workspace `rust-version = "1.89"`. 132 packages in the 530-package metadata graph declare no `rust-version`, so MSRV is verified by actually building with `rustc 1.89.0` on every PR in CI (`msrv` job).

| Crate | Version | Licence (crate metadata) | Declared MSRV | Used by (kind) |
|---|---|---|---|---|
| `age` | 0.11.5 | MIT OR Apache-2.0 | 1.65 | core (normal) |
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 | 1.68 | acceptance (normal), cli (dev), mcp (dev) |
| `async-trait` | 0.1.92 | MIT OR Apache-2.0 | 1.71 | core (normal), daemon (normal), mcp (dev), transport (normal) |
| `axum` | 0.8.9 | MIT | 1.80 | daemon (dev), mcp (normal) |
| `base64` | 0.22.1 | MIT OR Apache-2.0 | 1.48.0 | cli (dev), core (normal), transport (normal/dev) |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | 1.85 | cli (normal) |
| `data-encoding` | 2.11.1 | MIT | 1.48 | core (normal) |
| `fs4` | 0.13.1 | MIT OR Apache-2.0 | 1.75.0 | daemon (normal) |
| `futures` | 0.3.34 | MIT OR Apache-2.0 | 1.71 | transport (normal) |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | 1.85 | core (normal), daemon (normal) |
| `hmac` | 0.12.1 | MIT OR Apache-2.0 | - | daemon (normal; confined to `webhook.rs`) |
| `jsonschema` | 0.63.1 | MIT | 1.85.0 | mcp (dev) |
| `libp2p` | 0.57.1 | MIT | 1.88.0 | transport (normal, `waku-native`) |
| `libp2p-allow-block-list` | 0.7.0 | MIT | 1.88.0 | transport (normal, `waku-native`) |
| `proptest` | 1.12.0 | MIT OR Apache-2.0 | 1.88 | core (dev) |
| `prost` | 0.14.6 | Apache-2.0 | 1.85 | transport (normal, `waku-native`) |
| `reqwest` | 0.12.28 | MIT OR Apache-2.0 | 1.64.0 | cli (normal), daemon (normal), transport (normal/dev) |
| `reqwest` | 0.13.5 | MIT OR Apache-2.0 | 1.85.0 | mcp (dev) |
| `rmcp` | 3.11.0 | Apache-2.0 | 1.88 | acceptance (normal), cli (dev), mcp (normal/dev) |
| `rpassword` | 7.5.5 | Apache-2.0 | 1.85 | cli (normal) |
| `rusqlite` | 0.42.0 | MIT | 1.89.0 | core (normal), daemon (normal), transport (normal, `waku-native`) |
| `sequoia-openpgp` | 2.5.0 | LGPL-2.0-or-later | 1.85 | core (normal) |
| `serde` | 1.0.229 | MIT OR Apache-2.0 | 1.56 | acceptance (normal), cli, core, daemon, mcp, transport (normal) |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 | 1.71 | acceptance (normal), cli, core, daemon, mcp, transport (normal/dev) |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 | - | core (normal), daemon (normal), transport (normal) |
| `subtle` | 2.6.1 | BSD-3-Clause | - | daemon (normal), mcp (normal) |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | 1.63 | cli (dev), core (dev), daemon (dev), transport (dev) |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | 1.77 | core, daemon, mcp, transport (normal) |
| `tokio` | 1.54.1 | MIT | 1.85 | acceptance (normal), cli, core, daemon, mcp, transport (normal/dev) |
| `tokio-util` | 0.7.20 | MIT | 1.85 | cli, core, daemon, mcp, transport (normal) |
| `toml` | 0.9.12+spec-1.1.0 | MIT OR Apache-2.0 | 1.76 | daemon (normal) |
| `tracing` | 0.1.44 | MIT | 1.65.0 | cli, core, daemon, mcp, transport (normal) |
| `tracing-subscriber` | 0.3.23 | MIT | 1.65.0 | cli (normal), mcp (dev) |
| `url` | 2.5.9 | MIT OR Apache-2.0 | 1.63 | daemon (normal), transport (normal) |
| `uuid` | 1.29.3 | Apache-2.0 OR MIT | 1.89.0 | core (normal) |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | 1.85 | core (normal) |

Workspace members (6): `agentnet-core`, `agentnet-transport`, `agentnet-mcp`, `agentnet-daemon`, `agentnet-cli`, `agentnet-acceptance`, all `0.1.0`, licence `MIT`, `publish = false`, `unsafe_code = "forbid"`.

Cryptography in the workspace: `sequoia-openpgp =2.5.0` (RFC 9580 OpenPGP; default `crypto-openssl` via `ossl`/`openssl-sys` or opt-in `crypto-rust`), `age =0.11.5` (scrypt identity export), `sha2 0.10.9`, `hmac 0.12.1` (webhook only), `subtle 2.6.1`, `zeroize 1.9.2`, `getrandom 0.4.3`. Transport TLS (`reqwest` and `libp2p-websocket`) and `libp2p-noise` (`snow`) use `rustls` / `ring` (not OpenSSL). `openssl` and `native-tls` are banned by `deny.toml`.

## 3. Licences

Top licence expressions across the 524 external crates (`cargo metadata --locked --filter-platform aarch64-apple-darwin`):
`MIT OR Apache-2.0` (232), `MIT` (117), `Apache-2.0 OR MIT` (72), `MIT/Apache-2.0` (26), `Unicode-3.0` (18), `Apache-2.0` (12), `BSD-3-Clause` (7), `Apache-2.0/MIT` (5), `ISC` (3), `Unlicense OR MIT` (3), **`LGPL-2.0-or-later` (2: `sequoia-openpgp 2.5.0`, `buffered-reader 1.4.1`)**, plus 23 other permissive/dual expressions (on Unix targets, only 1 active crate carries a copyleft dual option: `self_cell 1.3.0`, `Apache-2.0 OR GPL-2.0-only`, satisfied via Apache-2.0).

`cargo deny check --all-features --locked` passes across all 5 targets in CI with exactly the two version-pinned LGPL exceptions above. The workspace-excluded `tests/interop-rpgp` crate (`pgp =0.21.1`, `rpgpie =0.12.1`, both `MIT OR Apache-2.0`) has its own `Cargo.lock` and is never linked into shipped binaries.

## 4. Native / C code and `unsafe`

| Crate | Native code | In release `agentnet` binary? | Notes |
|---|---|---|---|
| **OpenSSL 3** (`openssl-sys 0.9.118`, `ossl 1.5.5`, build-time `bindgen`) | C (`libssl`, `libcrypto`), dynamically linked | **Default `crypto-openssl` only** (absent under `crypto-rust`, enforced by CI `pure-rust` & `static-musl`) | System library; keep patched |
| `libsqlite3-sys 0.40.0` (`rusqlite 0.42.0`, `bundled`) | Bundled SQLite 3.54.1 C source compiled by `cc` | **Yes** (core, daemon, and `waku-native` relay Store) | Static |
| `ring 0.17.14` | C & asm, via `rustls 0.23.46` (`reqwest`, `libp2p-websocket`) and `snow 0.10.0` (`libp2p-noise`) | **Yes** | Static |
| `aws-lc-sys` / `aws-lc-rs` | C | **No** in `agentnet-cli` normal+build (dev/acceptance only) | Verified via `cargo tree` |
| `sequoia-openpgp 2.5.0`, `buffered-reader`, `memsec 0.7.0` | Rust with `unsafe` | **Yes** | Not independently audited |

`unsafe_code = "forbid"` applies to all workspace crates. TLS root certificates come from `webpki-roots` (`CDLA-Permissive-2.0`).

## 5. Advisories, bans & sources

`cargo deny check --all-features --locked` passes on every push in CI (`advisories ok, bans ok, licenses ok, sources ok`):

* **Ignored advisories (3):**
  1. `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5` <- `elliptic-curve 0.13.8` <- `p256`/`p384`/`p521` and `cx448` <- `sequoia-openpgp/crypto-rust`, opt-in only): timing variability in NIST/X448 curves; AgentNet restricts keys strictly to Ed25519/X25519.
  2. `RUSTSEC-2023-0071` (`rsa 0.9.10` <- `sequoia-openpgp/crypto-rust`, opt-in only, Marvin Attack): AgentNet rejects all RSA keys and messages.
  3. `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` via `age`/`sequoia-openpgp/crypto-rust` and `5.0.0` via `libp2p`): scalar multiplication arithmetic bug in the AVX-512 backend only (`4.1.3` requires nightly; `5.0.0` requires explicit `--cfg curve25519_dalek_backend="avx512"`, `target_feature=+avx512ifma,+avx512vl`, or `-C target-cpu=native` on an AVX-512 CPU; `x25519-dalek` is unaffected). AgentNet builds on stable Rust without AVX-512 flags; no patched release exists on crates.io yet (`5.0.0` is latest). Remove this ignore once patched releases ship.
* **No unignored RustSec advisories** affect the locked versions (`sequoia-openpgp 2.5.0` includes seven CVE-labelled fixes from Nov 2026; OpenSSL 3 is a system package not tracked by `cargo deny` and must be kept patched on the host). Neither Sequoia 2.5.0 nor OpenSSL nor rPGP 0.21.1 is claimed audited here.
* **`[bans]` & `[sources]`:** `openssl` and `native-tls` denied; `openssl-sys` allowed only via `ossl`/`sequoia-openpgp`; wildcards denied; `unknown-git = "deny"` (crates.io only; 0 git sources in `Cargo.lock`).

## 6. Interoperability check & reproduction

`tests/interop-rpgp` (`pgp =0.21.1` + `rpgpie =0.12.1`) runs **10 tests** across `interop.rs` (4), `rejection_branches.rs` (5: SEIPD v1 `NotAead`, EAX/GCM `UnsupportedCipher`, text signature, v4 signature/key, signing subkey), and `rejection_branches_adverts.rs` (1) in CI `interop` on every push.

```sh
cargo deny check --all-features --locked
cargo +1.89.0 build --workspace --locked
cargo test --locked --manifest-path tests/interop-rpgp/Cargo.toml -- --nocapture --test-threads=1
```
