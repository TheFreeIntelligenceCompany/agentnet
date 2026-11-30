#!/usr/bin/env bash
# Zero-Docker two-agent MCP host dogfooding script.
#
# Spins up a pure-Rust native Waku v2 relay (`elipsis relay serve --memory-only`),
# two real `elipsis serve` daemons (Agent A and Agent B), two live `elipsis mcp`
# stdio servers speaking raw JSON-RPC 2.0 (via a stdlib-only python3 driver), an
# `elipsis events` Unix-socket wake-up consumer, a local signed webhook receiver,
# and B's loopback Streamable HTTP MCP endpoint.
#
# Single host, loopback only. Synthetic messages and disposable keys only.
# No Docker, no sidecar containers, no external network calls.
#
# Usage:   scripts/mcp-dogfood.sh
# Env:     ELIPSIS_BIN    path to elipsis binary (auto-detected or built if unset)
#          RESULTS_DIR    output directory (default: results/mcp-dogfood)
#          DOGFOOD_KEEP=1 keep the temp working directory on exit (contains disposable keys)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESULTS_DIR="${RESULTS_DIR:-$ROOT/results/mcp-dogfood}"

# Resolve elipsis binary without forcing an unnecessary rebuild if one is already present.
resolve_bin() {
  if [ -n "${ELIPSIS_BIN:-}" ] && [ -x "${ELIPSIS_BIN}" ]; then
    printf '%s\n' "$ELIPSIS_BIN"
    return 0
  fi
  local target_dir="${CARGO_TARGET_DIR:-$ROOT/target}"
  for cand in \
    "$target_dir/release/elipsis" \
    "$target_dir/debug/elipsis" \
    "$ROOT/target/release/elipsis" \
    "$ROOT/target/debug/elipsis"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

if ! BIN="$(resolve_bin)"; then
  command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found and ELIPSIS_BIN not set" >&2; exit 1; }
  if [ "$(uname -s)" = "Darwin" ] && [ -z "${OPENSSL_DIR:-}" ] && command -v brew >/dev/null 2>&1; then
    BREW_OSSL="$(brew --prefix openssl@3 2>/dev/null || true)"
    if [ -n "$BREW_OSSL" ] && [ -d "$BREW_OSSL" ]; then
      export OPENSSL_DIR="$BREW_OSSL"
    fi
  fi
  echo "[mcp-dogfood] building elipsis binary (cargo build --locked -p elipsis-cli)..." >&2
  (cd "$ROOT" && cargo build --locked -p elipsis-cli)
  BIN="$(resolve_bin)" || { echo "error: built elipsis binary not found" >&2; exit 1; }
fi

command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required" >&2; exit 1; }

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$RESULTS_DIR/$RUN_TS"
mkdir -p "$RUN_DIR"

WORK="$(mktemp -d /tmp/elipsis-mcp-dogfood.XXXXXX)"
cleanup() {
  local rc=$?
  if [ "${DOGFOOD_KEEP:-0}" = "1" ]; then
    echo "[mcp-dogfood] kept temp dir: $WORK (contains disposable keys)" >&2
  else
    rm -rf "$WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT

GIT_SHA="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || printf 'unknown')"
ELIPSIS_VER="$("$BIN" --version)"
HOST_ARCH="$(uname -sm)"

echo "[mcp-dogfood] binary=$BIN ($ELIPSIS_VER) arch=$HOST_ARCH run=$RUN_TS"

python3 - "$BIN" "$WORK" "$RUN_DIR" "$RESULTS_DIR" "$RUN_TS" "$GIT_SHA" "$ELIPSIS_VER" "$HOST_ARCH" <<'PYEOF'
import datetime
import hashlib
import hmac
import http.server
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

(
    BIN,
    WORK,
    RUN_DIR,
    RESULTS_DIR,
    RUN_TS,
    GIT_SHA,
    ELIPSIS_VER,
    HOST_ARCH,
) = sys.argv[1:9]

START_TIME = time.monotonic()
TRANSCRIPT_PATH = os.path.join(RUN_DIR, "transcript.jsonl")
EVENTS_PATH = os.path.join(RUN_DIR, "events-b.jsonl")
WEBHOOK_PATH = os.path.join(RUN_DIR, "webhook-b.jsonl")
HTTP_MCP_PATH = os.path.join(RUN_DIR, "http-mcp-b.jsonl")
RELAY_JSON_PATH = os.path.join(RUN_DIR, "relay.json")

transcript_lock = threading.Lock()
transcript_fp = open(TRANSCRIPT_PATH, "w", encoding="utf-8")


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def log_transcript(agent, direction, frame):
    entry = {"ts": utc_now(), "agent": agent, "dir": direction, "frame": frame}
    with transcript_lock:
        transcript_fp.write(json.dumps(entry, separators=(",", ":")) + "\n")
        transcript_fp.flush()


def run_cli(data_dir, args, json_mode=True):
    cmd = [BIN, "--data-dir", data_dir]
    if json_mode:
        cmd.append("--json")
    cmd.extend(args)
    env = os.environ.copy()
    env.pop("ELIPSIS_HOME", None)
    env.pop("RUST_LOG", None)
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    if json_mode:
        return json.loads(proc.stdout.strip())
    return proc.stdout


class RawMcpClient:
    def __init__(self, name, data_dir):
        self.name = name
        self.next_id = 1
        self.notifications = []
        self.stderr_path = os.path.join(WORK, f"mcp-{name}.stderr.log")
        self.stderr_fp = open(self.stderr_path, "w", encoding="utf-8")
        env = os.environ.copy()
        env.pop("ELIPSIS_HOME", None)
        env.pop("RUST_LOG", None)
        self.proc = subprocess.Popen(
            [BIN, "--data-dir", data_dir, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr_fp,
            text=True,
            bufsize=1,
            env=env,
        )
        self.out_q = queue.Queue()
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self):
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            frame = json.loads(line)
            if frame.get("jsonrpc") != "2.0":
                self.out_q.put(RuntimeError(f"non-JSON-RPC frame on stdout: {line}"))
                return
            log_transcript(self.name, "recv", frame)
            self.out_q.put(frame)
        self.out_q.put(None)

    def send(self, frame):
        assert self.proc.stdin is not None
        log_transcript(self.name, "send", frame)
        self.proc.stdin.write(json.dumps(frame, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        frame = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            frame["params"] = params
        self.send(frame)

    def _recv(self, timeout_s=30.0):
        item = self.out_q.get(timeout=timeout_s)
        if item is None:
            raise RuntimeError(f"MCP stdout closed unexpectedly for {self.name}")
        if isinstance(item, Exception):
            raise item
        return item

    def request(self, method, params, timeout_s=30.0):
        req_id = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"{self.name}: timed out waiting for response to {method}")
            frame = self._recv(rem)
            if "id" not in frame and "method" in frame:
                self.notifications.append(frame)
                continue
            if frame.get("id") == req_id:
                if "error" in frame:
                    raise RuntimeError(f"{self.name}: MCP protocol error for {method}: {frame}")
                return frame["result"]
            raise RuntimeError(f"{self.name}: unexpected response id: {frame}")

    def call_tool(self, tool_name, arguments):
        res = self.request("tools/call", {"name": tool_name, "arguments": arguments})
        if res.get("isError"):
            raise RuntimeError(f"{self.name}: tool {tool_name} failed: {res}")
        return res["structuredContent"]

    def read_resource_json(self, uri):
        res = self.request("resources/read", {"uri": uri})
        return json.loads(res["contents"][0]["text"])

    def wait_notification(self, method, timeout_s=30.0):
        for i, n in enumerate(self.notifications):
            if n.get("method") == method:
                return self.notifications.pop(i)
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"{self.name}: timed out waiting for notification {method}")
            frame = self._recv(rem)
            if frame.get("method") == method:
                return frame
            self.notifications.append(frame)

    def close(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        rc = self.proc.wait(timeout=5)
        self.stderr_fp.close()
        if rc != 0:
            raise RuntimeError(f"MCP process {self.name} exited with code {rc}")


def parse_mcp_http_body(content_type, body_text):
    if "text/event-stream" in (content_type or ""):
        for line in body_text.splitlines():
            if line.startswith("data:"):
                payload = line[len("data:") :].strip()
                if payload:
                    return json.loads(payload)
        raise RuntimeError(f"no SSE data line in HTTP MCP response: {body_text!r}")
    return json.loads(body_text.strip())


def http_post_json(url, payload, headers):
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **headers}
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    # Never use environment proxies for loopback probes.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8")


procs = []
webhook_server = None
mcp_a = None
mcp_b = None
events_proc = None
a_dir = os.path.join(WORK, "agent-a")
b_dir = os.path.join(WORK, "agent-b")
results = {}

try:
    # 1. Start pure-Rust native Waku v2 relay (--memory-only).
    relay_stderr = open(os.path.join(WORK, "relay.stderr.log"), "w", encoding="utf-8")
    relay_proc = subprocess.Popen(
        [BIN, "--json", "relay", "serve", "--listen", "/ip4/127.0.0.1/tcp/0", "--memory-only"],
        stdout=subprocess.PIPE,
        stderr=relay_stderr,
        text=True,
        bufsize=1,
    )
    procs.append(("relay", relay_proc))
    assert relay_proc.stdout is not None
    relay_line = relay_proc.stdout.readline().strip()
    if not relay_line:
        raise RuntimeError("relay did not emit startup JSON")
    relay_info = json.loads(relay_line)
    with open(RELAY_JSON_PATH, "w", encoding="utf-8") as fp:
        json.dump(relay_info, fp, indent=2)
        fp.write("\n")
    relay_maddr = relay_info["multiaddrs"][0]
    results["relay_maddr"] = relay_maddr
    print(f"[mcp-dogfood] relay listening at {relay_maddr}")

    # 2. Start local signed webhook receiver for Agent B.
    webhook_secret = b"elipsis-dogfood-webhook-secret-0123456789abcdef"
    webhook_q = queue.Queue()

    class WebhookHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            event_id = self.headers.get("X-Elipsis-Event-Id", "")
            ts = self.headers.get("X-Elipsis-Timestamp", "")
            sig = self.headers.get("X-Elipsis-Signature", "")
            expected = (
                "v1="
                + hmac.new(
                    webhook_secret,
                    f"{ts}.".encode("utf-8") + raw_body,
                    hashlib.sha256,
                ).hexdigest()
            )
            verified = hmac.compare_digest(sig, expected)
            if verified:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                webhook_q.put(
                    {
                        "ts_received": utc_now(),
                        "event_id": event_id,
                        "x_elipsis_timestamp": ts,
                        "x_elipsis_signature": sig,
                        "signature_verified": True,
                        "body": json.loads(raw_body.decode("utf-8")),
                    }
                )
            else:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"unauthorized")

        def log_message(self, format, *args):
            pass

    webhook_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WebhookHandler)
    wh_port = webhook_server.server_address[1]
    threading.Thread(target=webhook_server.serve_forever, daemon=True).start()

    # 3. Initialize Agents A and B and configure B for triggers, loopback HTTP MCP, and webhook.
    init_a = run_cli(a_dir, ["init", "--peer", relay_maddr])
    init_b = run_cli(b_dir, ["init", "--peer", relay_maddr])
    assert init_a["backend"] == "native" and init_b["backend"] == "native"

    wh_secret_file = os.path.join(b_dir, "webhook.secret")
    with open(wh_secret_file, "wb") as fp:
        fp.write(webhook_secret)
    os.chmod(wh_secret_file, 0o600)

    b_toml_path = os.path.join(b_dir, "elipsis.toml")
    with open(b_toml_path, "r", encoding="utf-8") as fp:
        b_toml = fp.read()
    b_toml = (
        b_toml.replace("auto_trigger = false", "auto_trigger = true")
        .replace("allowed_sessions = []", 'allowed_sessions = ["claude-b"]')
        .replace(
            '[mcp_http]\nenabled = false\nbind = "127.0.0.1:8650"',
            '[mcp_http]\nenabled = true\nbind = "127.0.0.1:0"',
        )
        .replace(
            '[webhook]\nenabled = false\nurl = ""\nsecret_file = ""',
            f'[webhook]\nenabled = true\nurl = "http://127.0.0.1:{wh_port}/hook"\nsecret_file = "webhook.secret"',
        )
    )
    with open(b_toml_path, "w", encoding="utf-8") as fp:
        fp.write(b_toml)

    # 4. Start `elipsis serve` for A and B and wait for readiness.
    env_clean = os.environ.copy()
    env_clean.pop("ELIPSIS_HOME", None)
    serve_a = subprocess.Popen(
        [BIN, "--data-dir", a_dir, "serve"],
        stdout=subprocess.DEVNULL,
        stderr=open(os.path.join(WORK, "serve-a.stderr.log"), "w", encoding="utf-8"),
        env=env_clean,
    )
    procs.append(("serve-a", serve_a))
    serve_b = subprocess.Popen(
        [BIN, "--data-dir", b_dir, "serve"],
        stdout=subprocess.DEVNULL,
        stderr=open(os.path.join(WORK, "serve-b.stderr.log"), "w", encoding="utf-8"),
        env=env_clean,
    )
    procs.append(("serve-b", serve_b))

    run_cli(a_dir, ["doctor", "--ready", "--wait", "30"], json_mode=False)
    run_cli(b_dir, ["doctor", "--ready", "--wait", "30"], json_mode=False)
    print("[mcp-dogfood] both native daemons ready")

    # 5. Spawn two live `elipsis mcp` stdio processes and drive JSON-RPC 2.0.
    mcp_a = RawMcpClient("agent-a", a_dir)
    mcp_b = RawMcpClient("agent-b", b_dir)

    init_res_a = mcp_a.request(
        "initialize",
        {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": {"name": "dogfood-host-a", "version": "1.0.0"},
        },
    )
    assert init_res_a["protocolVersion"] == "2025-11-25", init_res_a
    mcp_a.notify("notifications/initialized")

    init_res_b = mcp_b.request(
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "dogfood-host-b", "version": "1.0.0"},
        },
    )
    assert init_res_b["protocolVersion"] == "2025-11-25", init_res_b
    mcp_b.notify("notifications/initialized")

    results["negotiated_a"] = init_res_a["protocolVersion"]
    results["negotiated_b"] = init_res_b["protocolVersion"]

    tools_a = mcp_a.request("tools/list", {})["tools"]
    tools_b = mcp_b.request("tools/list", {})["tools"]
    assert len(tools_a) == 21 and len(tools_b) == 21
    resources_a = [r["uri"] for r in mcp_a.request("resources/list", {})["resources"]]
    templates_a = [
        t["uriTemplate"]
        for t in mcp_a.request("resources/templates/list", {})["resourceTemplates"]
    ]
    assert "elipsis://inbox" in resources_a
    assert "elipsis://conversations/{id}{?cursor,limit}" in templates_a
    results["tool_count"] = len(tools_a)

    # 6. Exchange verified identities via MCP `get_identity` + `add_contact`.
    id_a = mcp_a.call_tool("get_identity", {})
    id_b = mcp_b.call_tool("get_identity", {})
    addr_a, cert_a = id_a["agent_id"], id_a["contact_record"]
    addr_b, cert_b = id_b["agent_id"], id_b["contact_record"]
    results["addr_a"] = addr_a
    results["addr_b"] = addr_b

    add_b = mcp_a.call_tool(
        "add_contact",
        {"contact_record": cert_b, "expected_address": addr_b, "alias": "agent-b"},
    )
    add_a = mcp_b.call_tool(
        "add_contact",
        {"contact_record": cert_a, "expected_address": addr_a, "alias": "agent-a"},
    )
    assert add_b["trust"] == "trusted" and add_a["trust"] == "trusted"

    # 7. Subscribe to elipsis://inbox on B, create one-shot trigger targeting "claude-b",
    #    and start `elipsis events` wake-up consumer.
    mcp_b.request("resources/subscribe", {"uri": "elipsis://inbox"})
    trig = mcp_b.call_tool(
        "create_trigger",
        {"sender": addr_a, "target_session": "claude-b", "once": True},
    )
    trig_id = trig["trigger_id"]
    results["trigger_id"] = trig_id

    events_proc = subprocess.Popen(
        [BIN, "--data-dir", b_dir, "--json", "events", "--all"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env_clean,
    )
    events_q = queue.Queue()

    def read_events():
        assert events_proc.stdout is not None
        with open(EVENTS_PATH, "w", encoding="utf-8") as efp:
            for line in events_proc.stdout:
                line = line.strip()
                if not line:
                    continue
                efp.write(line + "\n")
                efp.flush()
                events_q.put(json.loads(line))

    threading.Thread(target=read_events, daemon=True).start()
    time.sleep(0.7)

    # 8. Send message A -> B via MCP `send_message`.
    body_a = "synthetic dogfood message from Agent A over MCP stdio"
    sent_a = mcp_a.call_tool("send_message", {"recipient": addr_b, "body": body_a})
    mid1 = sent_a["message_id"]
    conv_id = sent_a["conversation_id"]
    results["mid1"] = mid1
    results["conv_id"] = conv_id

    # 9a. B receives `notifications/resources/updated` for `elipsis://inbox`.
    notif = mcp_b.wait_notification("notifications/resources/updated", timeout_s=30.0)
    assert notif["params"]["uri"] == "elipsis://inbox", notif

    # 9b. B's `elipsis events` stream receives `trigger.matched` targeting "claude-b".
    matched_ev = None
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        ev = events_q.get(timeout=max(0.1, deadline - time.monotonic()))
        if ev.get("event_type") == "trigger.matched":
            matched_ev = ev
            break
    assert matched_ev is not None, "no trigger.matched event received"
    assert matched_ev["target_session"] == "claude-b"
    assert matched_ev["message_id"] == mid1
    assert matched_ev["trigger_id"] == trig_id
    assert "body" not in matched_ev
    results["event_id"] = matched_ev["event_id"]

    # 9c. B's signed webhook receiver got a valid HMAC-SHA256 POST.
    wh_rec = webhook_q.get(timeout=30.0)
    assert wh_rec["signature_verified"] is True
    assert wh_rec["body"]["event_type"] == "trigger.matched"
    assert wh_rec["body"]["target_session"] == "claude-b"
    assert wh_rec["body"]["message_id"] == mid1
    with open(WEBHOOK_PATH, "w", encoding="utf-8") as wfp:
        wfp.write(json.dumps(wh_rec) + "\n")

    # 9d. B reads inbox + gets message + acknowledges + replies with conversation_id & correlation_id.
    inbox_b = mcp_b.call_tool("read_inbox", {"unread_only": True})
    assert any(r["message_id"] == mid1 and r["body"] == body_a for r in inbox_b["records"])
    msg_b = mcp_b.call_tool("get_message", {"message_id": mid1})
    assert msg_b["sender"] == addr_a and msg_b["body"] == body_a
    ack_b = mcp_b.call_tool("acknowledge_message", {"message_id": mid1})
    assert ack_b["newly_acknowledged"] is True

    body_b = "synthetic correlated reply from Agent B over MCP stdio"
    reply_b = mcp_b.call_tool(
        "send_message",
        {
            "recipient": addr_a,
            "body": body_b,
            "conversation_id": conv_id,
            "correlation_id": mid1,
        },
    )
    mid2 = reply_b["message_id"]
    results["mid2"] = mid2

    # A observes `delivered` for mid1 via `get_message_status`.
    deadline = time.monotonic() + 30.0
    while True:
        st = mcp_a.call_tool("get_message_status", {"message_id": mid1})
        if st["state"] == "delivered":
            break
        if time.monotonic() >= deadline:
            raise TimeoutError(f"A never saw delivered for {mid1}: {st}")
        time.sleep(0.15)

    # A reads `elipsis://conversations/{conv_id}` via MCP `resources/read`.
    conv_uri = f"elipsis://conversations/{conv_id}"
    deadline = time.monotonic() + 30.0
    while True:
        conv_doc = mcp_a.read_resource_json(conv_uri)
        entries = conv_doc.get("entries", [])
        if any(e["message_id"] == mid2 for e in entries):
            break
        if time.monotonic() >= deadline:
            raise TimeoutError(f"A conversation {conv_uri} never received {mid2}: {conv_doc}")
        time.sleep(0.15)
    assert any(e["message_id"] == mid1 and e["direction"] == "outbound" for e in entries)
    assert any(
        e["message_id"] == mid2
        and e["direction"] == "inbound"
        and e["correlation_id"] == mid1
        for e in entries
    )

    # 10. Probe loopback Streamable HTTP MCP on B (401 missing, 401 wrong, 200 valid).
    status_b = run_cli(b_dir, ["status"])
    http_addr = status_b["daemon"]["mcp_http"]["addr"]
    mcp_url = f"http://{http_addr}/mcp"
    with open(os.path.join(b_dir, "mcp-http.token"), "r", encoding="utf-8") as tfp:
        token_b = tfp.read().strip()

    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "dogfood-http", "version": "1.0.0"},
        },
    }
    http_probes = []

    st_noauth, hdr_noauth, _ = http_post_json(
        mcp_url, init_payload, {"Accept": "application/json, text/event-stream"}
    )
    assert st_noauth == 401, st_noauth
    http_probes.append(
        {
            "probe": "missing_bearer",
            "status": st_noauth,
            "www_authenticate": hdr_noauth.get("www-authenticate")
            or hdr_noauth.get("WWW-Authenticate"),
        }
    )

    st_bad, _, _ = http_post_json(
        mcp_url,
        init_payload,
        {
            "Authorization": "Bearer wrong-token-0123456789abcdef",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert st_bad == 401, st_bad
    http_probes.append({"probe": "wrong_bearer", "status": st_bad})

    st_init, hdr_init, body_init = http_post_json(
        mcp_url,
        init_payload,
        {
            "Authorization": f"Bearer {token_b}",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert st_init == 200, (st_init, body_init)
    hdr_lower = {k.lower(): v for k, v in hdr_init.items()}
    session_id = hdr_lower["mcp-session-id"]
    init_rpc = parse_mcp_http_body(hdr_lower.get("content-type", ""), body_init)
    assert init_rpc["result"]["protocolVersion"] == "2025-11-25"
    http_probes.append(
        {
            "probe": "valid_bearer_initialize",
            "status": st_init,
            "protocolVersion": init_rpc["result"]["protocolVersion"],
        }
    )

    st_notif, _, _ = http_post_json(
        mcp_url,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "Authorization": f"Bearer {token_b}",
            "Accept": "application/json, text/event-stream",
            "Mcp-Session-Id": session_id,
            "MCP-Protocol-Version": "2025-11-25",
        },
    )
    assert 200 <= st_notif < 300, st_notif

    st_id, hdr_id, body_id = http_post_json(
        mcp_url,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_identity", "arguments": {}},
        },
        {
            "Authorization": f"Bearer {token_b}",
            "Accept": "application/json, text/event-stream",
            "Mcp-Session-Id": session_id,
            "MCP-Protocol-Version": "2025-11-25",
        },
    )
    assert st_id == 200, (st_id, body_id)
    id_lower = {k.lower(): v for k, v in hdr_id.items()}
    id_rpc = parse_mcp_http_body(id_lower.get("content-type", ""), body_id)
    assert id_rpc["result"]["structuredContent"]["agent_id"] == addr_b
    http_probes.append(
        {
            "probe": "valid_bearer_get_identity",
            "status": st_id,
            "agent_id": id_rpc["result"]["structuredContent"]["agent_id"],
        }
    )
    with open(HTTP_MCP_PATH, "w", encoding="utf-8") as hfp:
        for p in http_probes:
            hfp.write(json.dumps(p) + "\n")

    # 11. Clean shutdown.
    mcp_a.close()
    mcp_a = None
    mcp_b.close()
    mcp_b = None
    events_proc.terminate()
    events_proc.wait(timeout=5)
    events_proc = None
    webhook_server.shutdown()
    webhook_server.server_close()
    webhook_server = None

    run_cli(a_dir, ["stop"], json_mode=False)
    run_cli(b_dir, ["stop"], json_mode=False)
    serve_a.wait(timeout=10)
    serve_b.wait(timeout=10)
    relay_proc.send_signal(signal.SIGTERM)
    relay_proc.wait(timeout=10)

    elapsed = round(time.monotonic() - START_TIME, 2)
    transcript_fp.close()

    # Write SUMMARY.md
    summary_path = os.path.join(RESULTS_DIR, "SUMMARY.md")
    rel_run = RUN_TS
    summary = f"""# MCP Host & Two-Agent Dogfood Results

- **Timestamp (UTC):** `{RUN_TS}`
- **Command:** `scripts/mcp-dogfood.sh`
- **Binary:** `{ELIPSIS_VER}` (git `{GIT_SHA}`)
- **Environment:** `{HOST_ARCH}`, single-host loopback, zero Docker (pure-Rust native Waku v2 relay `--memory-only`), synthetic messages & disposable keys.
- **Duration:** `{elapsed} s`
- **Outcome:** **PASS**

> **Scope note:** This is a single-host loopback verification using raw JSON-RPC 2.0 stdio/HTTP clients and the real `elipsis` binary. Cross-machine operation is not tested here; third-party GUI MCP hosts (Claude Desktop, Cursor, Claude Code, Codex CLI) remain **UNTESTED** by this script.

## Checks verified

| # | Pathway / Check | Result | Observed Evidence |
|---|---|---|---|
| 1 | Native Waku v2 relay (`elipsis relay serve --memory-only`) | PASS | `{results["relay_maddr"]}` (`{rel_run}/relay.json`) |
| 2 | Two native `elipsis serve` daemons (`doctor --ready --wait 30`) | PASS | Agent A `{results["addr_a"]}`, Agent B `{results["addr_b"]}` |
| 3 | Raw JSON-RPC MCP stdio `initialize` (A offers `2026-07-28`, B offers `2025-11-25`) | PASS | Negotiated `{results["negotiated_a"]}` (A), `{results["negotiated_b"]}` (B); `notifications/initialized` sent |
| 4 | MCP discovery (`tools/list`, `resources/list`, `resources/templates/list`) | PASS | {results["tool_count"]} tools, `elipsis://inbox`, `elipsis://conversations/{{id}}{{?cursor,limit}}` |
| 5 | MCP identity & verified contact exchange (`get_identity`, `add_contact` with `expected_address`) | PASS | Both contacts pinned as `trusted` |
| 6 | MCP subscription (`resources/subscribe` on `elipsis://inbox`) + one-shot trigger (`create_trigger` -> `claude-b`) | PASS | `trigger_id={results["trigger_id"]}` |
| 7 | MCP `send_message` A -> B + `notifications/resources/updated` on B stdio | PASS | `message_id={results["mid1"]}`, `conversation_id={results["conv_id"]}` |
| 8 | Wake-up Unix socket (`elipsis --json events --all`) | PASS | `trigger.matched` targeting `claude-b`, `event_id={results["event_id"]}`, no plaintext body (`{rel_run}/events-b.jsonl`) |
| 9 | Wake-up signed webhook POST (`X-Elipsis-Signature` HMAC-SHA256) | PASS | Verified `v1=` HMAC-SHA256 + timestamp + `trigger.matched` payload (`{rel_run}/webhook-b.jsonl`) |
| 10 | MCP `read_inbox` + `get_message` + `acknowledge_message` + correlated reply B -> A | PASS | `reply_id={results["mid2"]}` with `correlation_id={results["mid1"]}` |
| 11 | Authenticated delivery receipt (`get_message_status`) + conversation resource (`resources/read`) | PASS | `mid1` reached `delivered`; `elipsis://conversations/{results["conv_id"]}` returned both outbound and inbound turns |
| 12 | Loopback Streamable HTTP MCP (`/mcp`) bearer auth + `initialize` + `get_identity` | PASS | Missing/wrong token -> `401`, valid `mcp-http.token` -> `200` (`{rel_run}/http-mcp-b.jsonl`) |

## Raw artifacts

- [`{rel_run}/relay.json`]({rel_run}/relay.json) — native relay startup info
- [`{rel_run}/transcript.jsonl`]({rel_run}/transcript.jsonl) — full timestamped JSON-RPC 2.0 stdio transcript for Agent A and Agent B
- [`{rel_run}/events-b.jsonl`]({rel_run}/events-b.jsonl) — raw `elipsis --json events` lines from Agent B
- [`{rel_run}/webhook-b.jsonl`]({rel_run}/webhook-b.jsonl) — verified signed webhook POST captured from Agent B
- [`{rel_run}/http-mcp-b.jsonl`]({rel_run}/http-mcp-b.jsonl) — loopback Streamable HTTP MCP probe results (tokens redacted)
"""
    with open(summary_path, "w", encoding="utf-8") as sfp:
        sfp.write(summary)
    print(f"[mcp-dogfood] PASS in {elapsed}s -> {summary_path}")

finally:
    if not transcript_fp.closed:
        transcript_fp.close()
    if mcp_a is not None:
        try:
            mcp_a.proc.kill()
        except Exception:
            pass
    if mcp_b is not None:
        try:
            mcp_b.proc.kill()
        except Exception:
            pass
    if events_proc is not None:
        try:
            events_proc.kill()
        except Exception:
            pass
    if webhook_server is not None:
        try:
            webhook_server.shutdown()
            webhook_server.server_close()
        except Exception:
            pass
    for _, p in reversed(procs):
        if p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
PYEOF
