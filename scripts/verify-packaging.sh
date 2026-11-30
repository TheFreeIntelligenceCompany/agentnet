#!/usr/bin/env bash
# Verify Elipsis release & deployment packaging files without publishing anything.
#
# Checks:
#   1. YAML syntax & structure of .github/workflows/release.yml and deploy/docker-compose.relay.yml
#   2. Apple plist syntax (`plutil -lint` on macOS + Python plistlib key checks)
#   3. Hardened systemd unit structure, directives, and ExecStart CLI flags
#   4. Homebrew formula template placeholders & Ruby syntax
#   5. Multi-stage deploy/Dockerfile.relay build & `--version` smoke-test (when Docker is running)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

pass() {
  printf '[PASS] %s\n' "$1"
}

warn() {
  printf '[WARN] %s\n' "$1"
}

fail() {
  printf '[FAIL] %s\n' "$1" >&2
  exit 1
}

echo "=== 1. Validating YAML files ==="
YAML_FILES=(
  ".github/workflows/release.yml"
  "deploy/docker-compose.relay.yml"
)

for f in "${YAML_FILES[@]}"; do
  [ -f "${f}" ] || fail "Missing required YAML file: ${f}"
done

if python3 -c 'import yaml' >/dev/null 2>&1; then
  python3 - "${YAML_FILES[@]}" <<'PY'
import sys, yaml

for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    if not isinstance(doc, dict):
        raise SystemExit(f"{path}: expected top-level YAML mapping")
    print(f"[PASS] YAML valid (PyYAML): {path}")

with open(".github/workflows/release.yml", "r", encoding="utf-8") as fh:
    wf = yaml.safe_load(fh)
on_cfg = wf.get("on", wf.get(True))
assert isinstance(on_cfg, dict), "release.yml: missing 'on' trigger block"
assert set(on_cfg.keys()) == {"push", "workflow_dispatch"}, f"release.yml: unexpected triggers {set(on_cfg.keys())}"
assert on_cfg["push"].get("tags") == ["v*"], f"release.yml: unexpected push tags {on_cfg['push']}"
assert on_cfg["workflow_dispatch"]["inputs"]["dry_run"]["default"] is True
targets = [item["artifact_target"] for item in wf["jobs"]["build"]["strategy"]["matrix"]["include"]]
expected_targets = [
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
]
assert targets == expected_targets, f"release.yml: unexpected artifact targets {targets}"
mac_entry = [i for i in wf["jobs"]["build"]["strategy"]["matrix"]["include"] if i["artifact_target"] == "aarch64-apple-darwin"][0]
assert mac_entry.get("also_build_standalone") is True, "release.yml: macOS job must also build standalone crypto-rust tarball"
for job in ("build", "release", "npm", "docker", "homebrew"):
    assert job in wf["jobs"], f"release.yml: missing job '{job}'"
print("[PASS] release.yml triggers, matrix targets & multi-channel jobs verified")

with open("deploy/docker-compose.relay.yml", "r", encoding="utf-8") as fh:
    dc = yaml.safe_load(fh)
svc = dc["services"]["elipsis-relay"]
cmd = svc["command"]
assert "--relay-dir" in cmd and "/var/lib/elipsis-relay" in cmd
assert "--listen" in cmd and "/ip4/0.0.0.0/tcp/60000" in cmd
assert "--allow-peer" in cmd and "--open" not in cmd
print("[PASS] docker-compose.relay.yml fail-closed command verified")
PY
elif command -v ruby >/dev/null 2>&1; then
  ruby -ryaml -e '
    ARGV.each do |path|
      doc = YAML.safe_load(File.read(path), aliases: true)
      raise "#{path}: expected top-level YAML mapping" unless doc.is_a?(Hash)
      puts "[PASS] YAML valid (Ruby Psych): #{path}"
    end

    wf = YAML.safe_load(File.read(".github/workflows/release.yml"), aliases: true)
    on_cfg = wf["on"] || wf[true]
    raise "release.yml: missing triggers" unless on_cfg.is_a?(Hash)
    keys = on_cfg.keys.sort
    raise "release.yml: unexpected triggers #{keys}" unless keys == ["push", "workflow_dispatch"]
    raise "release.yml: push.tags must be [\"v*\"]" unless on_cfg["push"]["tags"] == ["v*"]
    raise "release.yml: dry_run default must be true" unless on_cfg["workflow_dispatch"]["inputs"]["dry_run"]["default"] == true
    targets = wf["jobs"]["build"]["strategy"]["matrix"]["include"].map { |i| i["artifact_target"] }
    expected = [
      "x86_64-unknown-linux-musl",
      "aarch64-unknown-linux-musl",
      "x86_64-unknown-linux-gnu",
      "aarch64-apple-darwin"
    ]
    raise "release.yml: unexpected artifact targets #{targets}" unless targets == expected
    mac_entry = wf["jobs"]["build"]["strategy"]["matrix"]["include"].find { |i| i["artifact_target"] == "aarch64-apple-darwin" }
    raise "release.yml: macOS job must also build standalone tarball" unless mac_entry["also_build_standalone"] == true
    %w[build release npm docker homebrew].each do |j|
      raise "release.yml: missing job #{j}" unless wf["jobs"].key?(j)
    end
    puts "[PASS] release.yml triggers, matrix targets & multi-channel jobs verified"

    dc = YAML.safe_load(File.read("deploy/docker-compose.relay.yml"), aliases: true)
    cmd = dc.fetch("services").fetch("elipsis-relay").fetch("command")
    raise "compose: missing --relay-dir" unless cmd.include?("--relay-dir") && cmd.include?("/var/lib/elipsis-relay")
    raise "compose: missing --listen" unless cmd.include?("--listen") && cmd.include?("/ip4/0.0.0.0/tcp/60000")
    raise "compose: must use --allow-peer and not --open" unless cmd.include?("--allow-peer") && !cmd.include?("--open")
    puts "[PASS] docker-compose.relay.yml fail-closed command verified"
  ' "${YAML_FILES[@]}"
else
  # Fallback Python syntax sanity check when neither PyYAML nor Ruby is installed
  python3 - "${YAML_FILES[@]}" <<'PY'
import sys

for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()
    for idx, line in enumerate(lines, 1):
        if "\t" in line.split("#", 1)[0]:
            raise SystemExit(f"{path}:{idx}: tab character in YAML indentation")
    text = "".join(lines)
    if path.endswith("release.yml"):
        for needle in ("tags:", "workflow_dispatch:", "dry_run:", "x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "SHA256SUMS.txt"):
            assert needle in text, f"{path}: missing {needle}"
    if path.endswith("docker-compose.relay.yml"):
        for needle in ("services:", "elipsis-relay:", "--relay-dir", "/var/lib/elipsis-relay", "--listen", "--allow-peer"):
            assert needle in text, f"{path}: missing {needle}"
    print(f"[PASS] YAML syntax sanity check (no PyYAML/Ruby): {path}")
PY
fi

echo ""
echo "=== 2. Validating macOS launchd plists ==="
PLIST_FILES=(
  "deploy/launchd/com.elipsis.relay.plist"
  "deploy/launchd/com.elipsis.agent.plist"
)

for f in "${PLIST_FILES[@]}"; do
  [ -f "${f}" ] || fail "Missing plist file: ${f}"
  if command -v plutil >/dev/null 2>&1; then
    plutil -lint "${f}"
    pass "plutil -lint passed: ${f}"
  else
    warn "plutil not available on this OS; validating ${f} via Python plistlib"
  fi
done

python3 - "${PLIST_FILES[@]}" <<'PY'
import plistlib, sys

for path in sys.argv[1:]:
    with open(path, "rb") as fh:
        data = plistlib.load(fh)
    for key in ("Label", "ProgramArguments", "KeepAlive", "RunAtLoad", "StandardOutPath", "StandardErrorPath"):
        assert key in data, f"{path}: missing required plist key '{key}'"
    argv = data["ProgramArguments"]
    assert isinstance(argv, list) and len(argv) >= 2, f"{path}: invalid ProgramArguments"
    assert argv[0].endswith("/elipsis"), f"{path}: ProgramArguments[0] must invoke elipsis"
    if path.endswith("relay.plist"):
        assert argv[1:3] == ["relay", "serve"], f"{path}: expected 'relay serve' subcommand"
        assert "--relay-dir" in argv and "--listen" in argv
        assert "--open" not in argv
    elif path.endswith("agent.plist"):
        assert "--data-dir" in argv and "serve" in argv
    print(f"[PASS] plistlib structure & CLI args verified: {path}")
PY

echo ""
echo "=== 3. Validating systemd service units ==="
SYSTEMD_FILES=(
  "deploy/systemd/elipsis-relay.service"
  "deploy/systemd/elipsis-agent.service"
)

for f in "${SYSTEMD_FILES[@]}"; do
  [ -f "${f}" ] || fail "Missing systemd unit: ${f}"
done

python3 - "${SYSTEMD_FILES[@]}" <<'PY'
import re, shlex, sys

with open("docs/cli-help.txt", "r", encoding="utf-8") as fh:
    cli_help = fh.read()

def parse_unit(path):
    sections = {}
    current = None
    buf = ""
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            stripped = line.strip()
            if not buf and (not stripped or stripped.startswith("#") or stripped.startswith(";")):
                continue
            if line.endswith("\\"):
                buf += line[:-1] + " "
                continue
            full = (buf + line).strip()
            buf = ""
            m = re.match(r"^\[([A-Za-z0-9_-]+)\]$", full)
            if m:
                current = m.group(1)
                sections.setdefault(current, {})
                continue
            assert current is not None, f"{path}: key outside section: {full}"
            assert "=" in full, f"{path}: invalid line: {full}"
            k, v = full.split("=", 1)
            sections[current].setdefault(k.strip(), []).append(v.strip())
    return sections

required_hardening = {
    "User": "elipsis",
    "NoNewPrivileges": "true",
    "ProtectSystem": "strict",
    "ProtectHome": "true",
    "PrivateTmp": "true",
    "Restart": "on-failure",
    "LimitNOFILE": "65536",
}

for path in sys.argv[1:]:
    unit = parse_unit(path)
    for sec in ("Unit", "Service", "Install"):
        assert sec in unit, f"{path}: missing [{sec}] section"
    svc = unit["Service"]
    for k, expected in required_hardening.items():
        vals = svc.get(k, [])
        assert expected in vals, f"{path}: expected {k}={expected}, got {vals}"
    assert svc.get("ReadWritePaths"), f"{path}: missing ReadWritePaths"
    exec_starts = svc.get("ExecStart", [])
    assert len(exec_starts) == 1, f"{path}: expected exactly one ExecStart"
    tokens = shlex.split(exec_starts[0])
    assert tokens[0] == "/usr/local/bin/elipsis", f"{path}: ExecStart must invoke /usr/local/bin/elipsis"
    assert "--open" not in tokens, f"{path}: must not enable --open by default"

    if path.endswith("elipsis-relay.service"):
        assert tokens[1:3] == ["relay", "serve"], f"{path}: expected 'relay serve'"
        for flag in ("--relay-dir", "--listen", "--allow-peer"):
            assert flag in tokens, f"{path}: missing flag {flag}"
            assert flag in cli_help, f"docs/cli-help.txt missing documented flag {flag}"
    elif path.endswith("elipsis-agent.service"):
        assert "--data-dir" in tokens and "serve" in tokens, f"{path}: expected '--data-dir <DIR> serve'"
        assert "--data-dir" in cli_help and "elipsis serve --help" in cli_help

    print(f"[PASS] systemd unit sections, hardening & ExecStart verified: {path}")
PY

echo ""
echo "=== 4. Validating Homebrew formula template ==="
BREW_TMPL="deploy/homebrew/elipsis.rb.tmpl"
[ -f "${BREW_TMPL}" ] || fail "Missing Homebrew template: ${BREW_TMPL}"
python3 - "${BREW_TMPL}" <<'PY'
import sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    text = fh.read()
for needle in (
    "class Elipsis < Formula",
    "{{VERSION}}",
    "{{SHA256_DARWIN_ARM64}}",
    "{{SHA256_LINUX_X86_64_MUSL}}",
    "{{SHA256_LINUX_ARM64_MUSL}}",
    "aarch64-apple-darwin.tar.gz",
    "x86_64-unknown-linux-musl.tar.gz",
    "aarch64-unknown-linux-musl.tar.gz",
    "test do",
    "--version",
):
    assert needle in text, f"{path}: missing expected content '{needle}'"
print(f"[PASS] Homebrew formula template content verified: {path}")
PY

if command -v ruby >/dev/null 2>&1; then
  TMP_RB="$(mktemp /tmp/elipsis-formula-check.XXXXXX.rb)"
  trap 'rm -f "${TMP_RB}"' EXIT
  sed \
    -e 's/{{VERSION}}/0.1.0/g' \
    -e 's/{{SHA256_DARWIN_ARM64}}/0000000000000000000000000000000000000000000000000000000000000000/g' \
    -e 's/{{SHA256_LINUX_X86_64_MUSL}}/1111111111111111111111111111111111111111111111111111111111111111/g' \
    -e 's/{{SHA256_LINUX_ARM64_MUSL}}/2222222222222222222222222222222222222222222222222222222222222222/g' \
    "${BREW_TMPL}" > "${TMP_RB}"
  ruby -c "${TMP_RB}" >/dev/null
  rm -f "${TMP_RB}"
  trap - EXIT
  pass "Ruby syntax check passed: ${BREW_TMPL}"
fi

echo ""
echo "=== 5. Validating npm multi-platform wrapper & staging script ==="
[ -x "deploy/npm/elipsis/bin/elipsis.js" ] || fail "Missing executable deploy/npm/elipsis/bin/elipsis.js"
[ -x "scripts/stage-npm-packages.sh" ] || fail "Missing executable scripts/stage-npm-packages.sh"
LOCAL_BIN="${ELIPSIS_BIN:-}"
if [ -z "${LOCAL_BIN}" ]; then
  if [ -x "target/release/elipsis" ]; then
    LOCAL_BIN="target/release/elipsis"
  elif [ -x "target/debug/elipsis" ]; then
    LOCAL_BIN="target/debug/elipsis"
  fi
fi

if command -v node >/dev/null 2>&1 && [ -n "${LOCAL_BIN}" ] && [ -x "${LOCAL_BIN}" ]; then
  NPM_TMP="$(mktemp -d /tmp/elipsis-npm-verify.XXXXXX)"
  scripts/stage-npm-packages.sh --version 0.1.0 --local-bin "${LOCAL_BIN}" --out-dir "${NPM_TMP}/stage" --pack >/dev/null
  python3 - "${NPM_TMP}/stage" <<'PY'
import json, pathlib, sys
stage = pathlib.Path(sys.argv[1])
main_pkg = json.loads((stage / "elipsis" / "package.json").read_text())
assert main_pkg["name"] == "@thefreeintelligencecompany/elipsis"
assert "scripts" not in main_pkg or "postinstall" not in main_pkg.get("scripts", {}), "npm wrapper must not use postinstall"
assert len(main_pkg["optionalDependencies"]) == 3
for req_file in ("LICENSE", "THIRD-PARTY-NOTICES.md", "LICENSE-LGPL-2.0.txt"):
    assert (stage / "elipsis" / req_file).is_file(), f"missing {req_file} in main npm pkg"
PY
  HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  HOST_ARCH="$(uname -m)"
  case "${HOST_ARCH}" in
    arm64|aarch64) NODE_CPU="arm64" ;;
    x86_64|amd64) NODE_CPU="x64" ;;
    *) fail "Unsupported arch for npm smoke test: ${HOST_ARCH}" ;;
  esac
  mkdir -p "${NPM_TMP}/run/node_modules/@thefreeintelligencecompany"
  cp -R "${NPM_TMP}/stage/elipsis" "${NPM_TMP}/run/node_modules/@thefreeintelligencecompany/elipsis"
  cp -R "${NPM_TMP}/stage/elipsis-${HOST_OS}-${NODE_CPU}" "${NPM_TMP}/run/node_modules/@thefreeintelligencecompany/elipsis-${HOST_OS}-${NODE_CPU}"
  NPM_VER="$(node "${NPM_TMP}/run/node_modules/@thefreeintelligencecompany/elipsis/bin/elipsis.js" --version)"
  printf '%s\n' "${NPM_VER}" | grep -q "^elipsis " || fail "Unexpected npm wrapper --version output: ${NPM_VER}"
  node "${NPM_TMP}/run/node_modules/@thefreeintelligencecompany/elipsis/bin/elipsis.js" --help >/dev/null
  rm -rf "${NPM_TMP}"
  pass "npm multi-platform staging, npm pack & Node launcher verified (${HOST_OS}/${NODE_CPU}: ${NPM_VER})"
else
  warn "Skipping live npm launcher smoke test (need node + built elipsis binary)"
fi

echo ""
echo "=== 6. Validating scripts/install.sh (checksum pass + tamper refusal) ==="
[ -x "scripts/install.sh" ] || fail "Missing executable scripts/install.sh"
sh -n scripts/install.sh
pass "POSIX sh syntax check passed: scripts/install.sh"
if [ -n "${LOCAL_BIN}" ] && [ -x "${LOCAL_BIN}" ]; then
  INST_TMP="$(mktemp -d /tmp/elipsis-install-verify.XXXXXX)"
  HOST_OS="$(uname -s)"
  HOST_ARCH="$(uname -m)"
  case "${HOST_OS}:${HOST_ARCH}" in
    Darwin:arm64|Darwin:aarch64) INST_TARGET="aarch64-apple-darwin-standalone" ;;
    Linux:x86_64|Linux:amd64) INST_TARGET="x86_64-unknown-linux-musl" ;;
    Linux:aarch64|Linux:arm64) INST_TARGET="aarch64-unknown-linux-musl" ;;
    *) fail "Unsupported host for install.sh test: ${HOST_OS}:${HOST_ARCH}" ;;
  esac
  PKG_DIR="${INST_TMP}/stage/elipsis-v0.1.0-${INST_TARGET}"
  mkdir -p "${PKG_DIR}" "${INST_TMP}/dist" "${INST_TMP}/bin"
  cp "${LOCAL_BIN}" "${PKG_DIR}/elipsis"
  cp LICENSE THIRD-PARTY-NOTICES.md "${PKG_DIR}/"
  tar -C "${INST_TMP}/stage" -czf "${INST_TMP}/dist/elipsis-v0.1.0-${INST_TARGET}.tar.gz" "elipsis-v0.1.0-${INST_TARGET}"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${INST_TMP}/dist" && sha256sum "elipsis-v0.1.0-${INST_TARGET}.tar.gz" > SHA256SUMS.txt)
  else
    (cd "${INST_TMP}/dist" && shasum -a 256 "elipsis-v0.1.0-${INST_TARGET}.tar.gz" > SHA256SUMS.txt)
  fi
  sh scripts/install.sh --version v0.1.0 --from-dir "${INST_TMP}/dist" --dir "${INST_TMP}/bin" >/dev/null
  INST_VER="$("${INST_TMP}/bin/elipsis" --version)"
  printf '%s\n' "${INST_VER}" | grep -q "^elipsis " || fail "Unexpected installed binary version: ${INST_VER}"
  # Tamper checksum and ensure install.sh refuses fail-closed!
  sed 's/^[0-9a-f]/f/' "${INST_TMP}/dist/SHA256SUMS.txt" | sed 's/^ff/00/' > "${INST_TMP}/dist/SHA256SUMS.bad"
  mv "${INST_TMP}/dist/SHA256SUMS.bad" "${INST_TMP}/dist/SHA256SUMS.txt"
  if sh scripts/install.sh --version v0.1.0 --from-dir "${INST_TMP}/dist" --dir "${INST_TMP}/bin-bad" >/dev/null 2>&1; then
    rm -rf "${INST_TMP}"
    fail "scripts/install.sh accepted a tampered SHA256SUMS.txt!"
  fi
  rm -rf "${INST_TMP}"
  pass "scripts/install.sh local install & fail-closed SHA-256 verification passed (${INST_VER})"
fi

echo ""
echo "=== 7. Validating cargo-binstall metadata in crates/cli/Cargo.toml ==="
python3 - <<'PY'
import tomllib
with open("crates/cli/Cargo.toml", "rb") as fh:
    doc = tomllib.load(fh)
binst = doc["package"]["metadata"]["binstall"]
assert binst["pkg-fmt"] == "tgz"
assert "releases/download/v{ version }/elipsis-v{ version }-" in binst["pkg-url"]
for triple in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"):
    assert triple in binst["overrides"], f"missing binstall override for {triple}"
print("[PASS] cargo-binstall metadata verified in crates/cli/Cargo.toml")
PY

echo ""
echo "=== 8. Verifying deploy/Dockerfile.relay ==="
[ -f "deploy/Dockerfile.relay" ] || fail "Missing deploy/Dockerfile.relay"
if [ "${SKIP_DOCKER:-0}" = "1" ]; then
  echo "SKIPPED (SKIP_DOCKER=1)"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  DOCKER_PLATFORM="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null || echo 'unknown')"
  echo "Docker daemon is running (server platform: ${DOCKER_PLATFORM}); building deploy/Dockerfile.relay..."
  IMAGE_TAG="elipsis-relay:verify"
  docker build -f deploy/Dockerfile.relay -t "${IMAGE_TAG}" .
  VERSION_OUT="$(docker run --rm "${IMAGE_TAG}" --version)"
  echo "Container elipsis --version: ${VERSION_OUT}"
  printf '%s\n' "${VERSION_OUT}" | grep -q "^elipsis " || fail "Unexpected --version output: ${VERSION_OUT}"
  docker run --rm "${IMAGE_TAG}" relay serve --help >/dev/null
  USER_INFO="$(docker run --rm --entrypoint /bin/sh "${IMAGE_TAG}" -c 'test "$(id -u)" -ne 0 && id -un')"
  [ "${USER_INFO}" = "elipsis" ] || fail "Expected runtime user 'elipsis', got '${USER_INFO}'"
  if [ "${KEEP_DOCKER_IMAGE:-0}" != "1" ]; then
    docker rmi "${IMAGE_TAG}" >/dev/null 2>&1 || true
  fi
  pass "Docker build & smoke-test passed (${DOCKER_PLATFORM}; user=${USER_INFO}; version=${VERSION_OUT})"
else
  echo "SKIPPED (Docker daemon not running; container build UNTESTED)"
fi

echo ""
echo "All packaging verification checks completed successfully."
