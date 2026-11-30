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
targets = [item["target"] for item in wf["jobs"]["build"]["strategy"]["matrix"]["include"]]
expected_targets = [
    "x86_64-unknown-linux-musl",
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
]
assert targets == expected_targets, f"release.yml: unexpected targets {targets}"
print("[PASS] release.yml triggers & matrix targets verified")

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
    targets = wf["jobs"]["build"]["strategy"]["matrix"]["include"].map { |i| i["target"] }
    expected = ["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
    raise "release.yml: unexpected targets #{targets}" unless targets == expected
    puts "[PASS] release.yml triggers & matrix targets verified"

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
    "aarch64-apple-darwin.tar.gz",
    "x86_64-unknown-linux-musl.tar.gz",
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
    "${BREW_TMPL}" > "${TMP_RB}"
  ruby -c "${TMP_RB}" >/dev/null
  rm -f "${TMP_RB}"
  trap - EXIT
  pass "Ruby syntax check passed: ${BREW_TMPL}"
fi

echo ""
echo "=== 5. Verifying deploy/Dockerfile.relay ==="
[ -f "deploy/Dockerfile.relay" ] || fail "Missing deploy/Dockerfile.relay"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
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
