# Releasing & Deploying Elipsis

> [!IMPORTANT]
> **Human authorization required before publishing.**
> Per `AGENTS.md`, **no live release, git tag push, crate publication, container image push, or Homebrew tap publication may occur without explicit authorization from the human repository holder.** This repository currently has `publish = false` in `Cargo.toml`, and **no release has been published yet**.

> [!WARNING]
> **Experimental MVP — not cryptographically audited and not forward-secret.**
> Never describe any Elipsis release, binary, or container image as audited, production-secure, or forward-secret. Message protection uses RFC 9580 OpenPGP (`sequoia-openpgp` 2.5.0; default `crypto-openssl` or opt-in `crypto-rust`). An independent human cryptographic review is required before production use with sensitive information (see [docs/crypto-requirements.md](crypto-requirements.md) and [docs/threat-model.md](threat-model.md)).

---

## 1. Pre-release checklist

Complete every item before requesting human authorization to tag `v0.1.0`:

### 1.1 Check registry & package-manager name availability

Before the first public publication (only if publishing to crates.io or Homebrew is authorized):

1. **crates.io** (currently blocked by `publish = false` in `Cargo.toml`):
   ```sh
   for crate in elipsis elipsis-cli elipsis-core elipsis-transport elipsis-mcp elipsis-daemon; do
     echo "=== ${crate} ==="
     curl -fsS "https://crates.io/api/v1/crates/${crate}" >/dev/null && echo "TAKEN" || echo "AVAILABLE (or HTTP error — check manually)"
   done
   ```
   Verify crate metadata (`description`, `repository`, `license`, `readme`, `keywords`, `categories`) before ever removing `publish = false`.
2. **Homebrew**:
   ```sh
   brew search elipsis
   ```
   Check whether `elipsis` is free in `homebrew-core` or whether to publish first via a dedicated tap (for example `TheFreeIntelligenceCompany/homebrew-tap` with `Formula/elipsis.rb`).

### 1.2 Verify cryptographic disclaimer & licensing obligations

1. Confirm the experimental / non-audited / non-forward-secret disclaimers remain accurate in:
   - `README.md`
   - `docs/crypto-requirements.md`
   - `crates/cli/src/args.rs` (`elipsis --help`)
   - `.github/workflows/release.yml` release notes template
   - `deploy/homebrew/elipsis.rb.tmpl` caveats
2. Satisfy the **LGPL-2.0-or-later** release checklist in [docs/licensing.md](licensing.md) (section 5):
   - `sequoia-openpgp 2.5.0` and `buffered-reader 1.4.1` are statically linked into every `elipsis` binary (both `crypto-openssl` and `crypto-rust` / static `musl` builds).
   - Every release tarball and container image must ship `LICENSE`, `THIRD-PARTY-NOTICES.md`, and `LICENSE-LGPL-2.0.txt` (from `sequoia-openpgp-2.5.0/LICENSE.txt`).
   - Release notes must state the exact Git commit hash, source repository URL, Sequoia upstream source location, and rebuild instructions (`--locked`).
   - Do not add terms restricting user modification or reverse engineering.

### 1.3 Run local quality, security, and packaging gates

On macOS with Homebrew OpenSSL 3, set:

```sh
export OPENSSL_DIR=$(brew --prefix openssl@3)
```

Run every check cleanly:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p elipsis-transport --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked --no-default-features --features crypto-rust
cargo test --locked --manifest-path tests/interop-rpgp/Cargo.toml -- --test-threads=1
cargo deny check --all-features --locked
scripts/verify-packaging.sh
```

Verify `docs/cli-help.txt` is synchronized with the built binary (`scripts/gen-cli-help.sh`, then `git diff --exit-code docs/cli-help.txt`) and that `Cargo.toml` workspace version (`0.1.0`) matches the intended tag.

---

## 2. Dry-run the release workflow (`workflow_dispatch`)

Before pushing any tag, validate `.github/workflows/release.yml` end-to-end without creating a GitHub Release:

1. Trigger a dry-run from the GitHub Actions UI (**Actions → Release → Run workflow**, keeping `dry_run = true`) or via the GitHub CLI:
   ```sh
   gh workflow run release.yml --ref main -f dry_run=true
   ```
2. Wait for all five matrix build jobs (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `aarch64-apple-darwin-standalone`) plus the `release`, `npm`, and `docker` dry-run jobs to pass.
   - Note: `workflow_dispatch` **never** publishes a GitHub Release, npm packages, GHCR images, or Homebrew tap commits; it uploads `release-bundle` (tarballs + `SHA256SUMS.txt` + rendered `dist/elipsis.rb`) and `npm-packages` (`*.tgz`) artifacts instead.
3. Download and inspect the `release-bundle` and `npm-packages` artifacts:
   ```sh
   gh run download <RUN_ID> -n release-bundle -D /tmp/elipsis-dryrun
   gh run download <RUN_ID> -n npm-packages -D /tmp/elipsis-dryrun-npm
   (cd /tmp/elipsis-dryrun && shasum -a 256 -c SHA256SUMS.txt)
   for tgz in /tmp/elipsis-dryrun/elipsis-*.tar.gz; do
     echo "=== ${tgz} ==="
     tar -tzf "${tgz}"
   done
   ```
   Confirm each tarball and npm package contains `elipsis`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, and `LICENSE-LGPL-2.0.txt`.

### Optional repository secrets for multi-channel publishing

Configure these only if you want `.github/workflows/release.yml` to publish to additional registries automatically on `v*` tag push (unset secrets cause those channels to skip cleanly):

| Channel | Secret required | Published artifact |
|---|---|---|
| GitHub Releases + `scripts/install.sh` + `cargo-binstall` | Automatic (`GITHUB_TOKEN`) | 5 tarballs + `SHA256SUMS.txt` |
| GHCR container image | Automatic (`GITHUB_TOKEN`, `packages: write`) | `ghcr.io/thefreeintelligencecompany/elipsis-relay:<tag>` (`linux/amd64`, `linux/arm64`) |
| npm (`@thefreeintelligencecompany/elipsis` + platform `optionalDependencies`) | `NPM_TOKEN` (automation token with publish access to `@thefreeintelligencecompany`) | `@thefreeintelligencecompany/elipsis{,-darwin-arm64,-linux-x64,-linux-arm64}` (zero `postinstall` scripts; self-contained `crypto-rust` binaries) |
| Homebrew tap (`TheFreeIntelligenceCompany/homebrew-tap`) | `HOMEBREW_TAP_TOKEN` (PAT with `contents: write` on the tap repo) | Updates `Formula/elipsis.rb` automatically from rendered `dist/elipsis.rb` |
| `crates.io` | Manual (`publish = false` by default) | Check crate name availability first, then remove `publish = false` explicitly |

---

## 3. Tagging and publishing `v0.1.0` (requires human authorization)

Only after the human repository holder explicitly approves publishing:

1. Ensure `main` is clean, up to date, and CI (`ci.yml`) is green on the target commit:
   ```sh
   git checkout main
   git pull --ff-only origin main
   git status -s
   ```
2. Create a **signed** annotated tag matching `Cargo.toml` (`version = "0.1.0"`):
   ```sh
   git tag -s v0.1.0 -m "Elipsis v0.1.0"
   git tag -v v0.1.0
   ```
3. Push the tag to trigger `.github/workflows/release.yml`:
   ```sh
   git push origin v0.1.0
   ```
4. Monitor the `Release` workflow run until all three targets build, smoke-test, generate `SHA256SUMS.txt`, and publish the GitHub Release.

---

## 4. Verifying `SHA256SUMS.txt` and updating Homebrew

After the GitHub Release is live:

1. Download the release tarballs and `SHA256SUMS.txt` to a clean directory and verify checksums:
   ```sh
   mkdir -p /tmp/elipsis-v0.1.0-verify
   gh release download v0.1.0 -D /tmp/elipsis-v0.1.0-verify
   # Linux:
   (cd /tmp/elipsis-v0.1.0-verify && sha256sum -c SHA256SUMS.txt)
   # macOS:
   (cd /tmp/elipsis-v0.1.0-verify && shasum -a 256 -c SHA256SUMS.txt)
   ```
2. Extract the native tarball for your host and smoke-test:
   ```sh
   ./elipsis --version
   ./elipsis --help
   ```
3. To update a Homebrew tap formula from [deploy/homebrew/elipsis.rb.tmpl](../deploy/homebrew/elipsis.rb.tmpl):
   - Replace `{{VERSION}}` with `0.1.0`.
   - Replace `{{SHA256_DARWIN_ARM64}}` with the SHA-256 of `elipsis-v0.1.0-aarch64-apple-darwin.tar.gz` from `SHA256SUMS.txt`.
   - Replace `{{SHA256_LINUX_X86_64_MUSL}}` with the SHA-256 of `elipsis-v0.1.0-x86_64-unknown-linux-musl.tar.gz` from `SHA256SUMS.txt`.
   - Test locally with `brew install --formula ./elipsis.rb && brew test elipsis` before pushing to the tap repository.

---

## 5. Deployment installation guides

### 5.1 Docker relay (`deploy/Dockerfile.relay` & `deploy/docker-compose.relay.yml`)

Build the standalone static-musl relay image locally (`x86_64` or `aarch64`):

```sh
docker build -f deploy/Dockerfile.relay -t elipsis-relay:0.1.0 .
docker run --rm elipsis-relay:0.1.0 --version
```

Configure fail-closed peer access before starting with Compose:

1. Initialize each agent (or run `elipsis relay keygen`) to obtain each agent's libp2p peer ID.
2. Edit [deploy/docker-compose.relay.yml](../deploy/docker-compose.relay.yml) and replace `<AGENT_PEER_ID>` with your real `--allow-peer` value(s).
3. Start the relay:
   ```sh
   docker compose -f deploy/docker-compose.relay.yml up -d --build
   docker compose -f deploy/docker-compose.relay.yml logs elipsis-relay
   ```
4. **Never pass `--open` on an internet-exposed relay** unless an external firewall or authenticated TLS reverse proxy (`/ws` behind a `/wss` edge) restricts access. Cluster and shard IDs are not access control.

### 5.2 Linux `systemd` (`deploy/systemd/`)

Install the binary to `/usr/local/bin/elipsis` (mode `0755`), then install the relay and/or agent services:

```sh
# Create dedicated system user
sudo useradd --system --home-dir /var/lib/elipsis-relay --shell /usr/sbin/nologin elipsis

# Relay service
sudo install -d -o elipsis -g elipsis -m 0700 /var/lib/elipsis-relay
sudo install -m 0644 deploy/systemd/elipsis-relay.service /etc/systemd/system/elipsis-relay.service
# Edit ExecStart: set --listen and replace REPLACE_WITH_AGENT_PEER_ID with real peer ID(s)
sudo systemctl edit --full elipsis-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now elipsis-relay.service

# Agent service (on agent host)
sudo install -d -o elipsis -g elipsis -m 0700 /var/lib/elipsis-agent
sudo -u elipsis /usr/local/bin/elipsis --data-dir /var/lib/elipsis-agent init --peer /ip4/<RELAY_IP>/tcp/60000/p2p/<RELAY_PEER_ID>
sudo install -m 0644 deploy/systemd/elipsis-agent.service /etc/systemd/system/elipsis-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now elipsis-agent.service
sudo -u elipsis /usr/local/bin/elipsis --data-dir /var/lib/elipsis-agent doctor --ready --wait 30
```

### 5.3 macOS `launchd` (`deploy/launchd/`)

Adjust paths in [com.elipsis.relay.plist](../deploy/launchd/com.elipsis.relay.plist) and [com.elipsis.agent.plist](../deploy/launchd/com.elipsis.agent.plist) if your `elipsis` binary is at `/opt/homebrew/bin/elipsis` or if you prefer directories under `~/Library/Application Support/` and `~/Library/Logs/`:

```sh
# Validate XML plist syntax
plutil -lint deploy/launchd/com.elipsis.relay.plist
plutil -lint deploy/launchd/com.elipsis.agent.plist

# Prepare directories (mode 0700 for key/data dirs)
mkdir -m 0700 -p /usr/local/var/elipsis-relay /usr/local/var/elipsis-agent
mkdir -p /usr/local/var/log

# Initialize agent data dir before loading agent plist
/usr/local/bin/elipsis --data-dir /usr/local/var/elipsis-agent init --peer <RELAY_MULTIADDR>

# Install and load LaunchAgents
cp deploy/launchd/com.elipsis.relay.plist ~/Library/LaunchAgents/
cp deploy/launchd/com.elipsis.agent.plist ~/Library/LaunchAgents/
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.elipsis.relay.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.elipsis.agent.plist

# Verify agent readiness
/usr/local/bin/elipsis --data-dir /usr/local/var/elipsis-agent doctor --ready --wait 30
```

To unload:

```sh
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/com.elipsis.agent.plist
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/com.elipsis.relay.plist
```

---

## 6. Verification & UNTESTED status

Per the evidence-over-claims rule in `AGENTS.md`, items not yet executed live are marked explicitly below:

| Packaging / release surface | Status | Notes |
|---|---|---|
| `.github/workflows/release.yml` YAML syntax | Verified locally | Checked by `scripts/verify-packaging.sh` |
| `.github/workflows/release.yml` execution (`x86_64-unknown-linux-musl`, `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`) | **UNTESTED until a release workflow run** | Run `workflow_dispatch` (`dry_run=true`) before tagging |
| GitHub Release creation & `SHA256SUMS.txt` download verification | **UNTESTED until a release workflow run** | Requires authorized `v*` tag push |
| `deploy/Dockerfile.relay` (`linux/arm64` via local Docker/colima) | Verified locally when Docker daemon is running | Built & smoke-tested (`elipsis --version`) by `scripts/verify-packaging.sh`; `linux/amd64` Docker build **UNTESTED** locally |
| `deploy/docker-compose.relay.yml` YAML syntax | Verified locally | Checked by `scripts/verify-packaging.sh`; live `docker compose up` with real peer IDs **UNTESTED** |
| `deploy/systemd/*.service` structure, hardening keys & `ExecStart` CLI flags | Verified statically | Checked by `scripts/verify-packaging.sh`; live `systemd-analyze verify` and boot on a Linux systemd host **UNTESTED** |
| `deploy/launchd/*.plist` XML syntax (`plutil -lint`) | Verified locally on macOS | Checked by `scripts/verify-packaging.sh`; live `launchctl bootstrap` execution **UNTESTED** |
| `deploy/homebrew/elipsis.rb.tmpl` Ruby syntax & structure | Verified statically | Checked by `scripts/verify-packaging.sh`; live `brew install` / `brew test` against published tarballs **UNTESTED until a release workflow run** |
| `deploy/npm/elipsis/` wrapper + `scripts/stage-npm-packages.sh` | Verified locally on macOS arm64 | Staged, packed (`npm pack`), and executed `node .../bin/elipsis.js --version` / `--help` by `scripts/verify-packaging.sh`; live `npm publish` / `npx` install **UNTESTED until authorized release** |
| `scripts/install.sh` (POSIX sh + SHA-256 verification) | Verified locally on macOS arm64 | Tested local tarball install + fail-closed tampered checksum refusal in `scripts/verify-packaging.sh`; live GitHub Release download **UNTESTED until a release exists** |
| `[package.metadata.binstall]` in `crates/cli/Cargo.toml` | Verified statically | Validated by `scripts/verify-packaging.sh`; live `cargo binstall elipsis-cli` **UNTESTED until crates.io + GitHub Release exist** |
| GHCR multi-arch push (`ghcr.io/thefreeintelligencecompany/elipsis-relay`) | **UNTESTED until an authorized `v*` tag push** | Dry-run builds & smoke-tests `linux/amd64` locally/in CI without pushing |
| `crates.io` publication | **UNTESTED** (blocked by `publish = false`) | Requires human authorization and name availability check |
