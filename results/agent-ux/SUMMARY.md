# Blind Agent UX & Performance Evaluation (`skills.sh` + `tmux`)

**Date:** 2026-12-02  
**Environment:** Localhost, macOS `darwin/arm64` (Apple Silicon), release binary `target/release/elipsis` (`elipsis 0.1.0`, zero-Docker native Waku v2 backend).  
**Scope disclaimer:** Synthetic messages and disposable keys only. All measurements below are single-host localhost runs (not cross-machine network runs). Elipsis is an experimental, unaudited MVP with no forward secrecy (see `docs/crypto-requirements.md`).

---

## 1. Methodology

To verify that autonomous coding agents can install and operate Elipsis **blind** (without reading this repository), we ran real agent CLIs inside isolated workspaces under `tmux`:

1. **Skill installation via `skills.sh`:** Each isolated workspace (`/tmp/el-r{1,2,2b}/ws*`) contained **only** the skill installed by running the real `skills.sh` CLI against this repository:
   ```sh
   npx -y skills add . --list
   npx -y skills add <repo> --skill elipsis --agent claude-code --agent codex --yes
   ```
   Agents were explicitly instructed not to inspect any directory outside their isolated workspace.
2. **Transparent telemetry shim:** A wrapper `elipsis` on `PATH` forwarded every invocation to the real `target/release/elipsis` binary and logged arguments, wall-clock `duration_ms`, `exit_code`, and stderr excerpts to JSONL.
3. **Three blind test scenarios in `tmux`:**
   - **Single-agent E2E (Claude Code):** Start a local in-memory relay, initialize two agents, start both daemons, wait for readiness, exchange verified invites (`--verify-code`), send & receive a DM, create and use pairwise room `ops`, run a correlated task delegation (`task send` / `task reply` / `task list`), and shut down cleanly.
   - **Live two-agent pair (3-pane `tmux`: pane 0 = `relay serve`, pane 1 = blind Claude Code as Alice, pane 2 = blind OpenAI Codex CLI as Bob):** Two independent blind agents coordinate solely through a shared invite-handoff directory and live Elipsis messaging (DM + threaded reply + task delegation + clean shutdown).
   - **Harness-survival verification (`Round 2b`, blind OpenAI Codex CLI):** Verify that detached `--background` relay & daemon startup (`process_group(0)`) survives across separate Codex CLI shell tool invocations without process-group reaping, and verify `room read` `peer_alias` enrichment.

---

## 2. Round 1 (Baseline) — Observed Friction & Bottlenecks

All three blind agents completed their tasks (`rc=0`), confirming the initial `skills/elipsis/` bundle was understandable. However, inspecting the `tmux` panes, telemetry logs, and agent self-reports surfaced clear UX and latency gaps:

1. **Shell polling loops on receive:** Neither `inbox` nor `task` had a blocking `--wait` flag, and `inbox --sender` was restricted to `--message-id` disambiguation. Blind Alice made **10 `inbox` calls** and blind Bob made **3 `inbox` + 3 `task list` calls** in manual `sleep` loops.
2. **Slow readiness and receipt polling intervals:**
   - `doctor --ready --wait` slept a fixed **1,000 ms** between attempts (`1,102–1,240 ms` cold readiness) and printed 14 verbose check lines even on success.
   - `send --wait` and `room send --wait` slept a fixed **250 ms** between status polls (`306–882 ms`).
   - `task send --wait-result` polled `inbox` every **500 ms**.
3. **Extra round-trip calls & unacked task clutter:**
   - `init` did not print `invite_uri` or `verification_code`, forcing an extra `identity` call per agent.
   - `task reply` and `task send --wait-result` left `task.request` / `task.result` messages unacknowledged in `inbox --unread`, requiring manual `ack` calls.
   - `task.result` bodies rendered as raw escaped JSON in human `inbox` output.
   - `relay serve` lacked `--ready-file` / `pid` JSON output, making exact relay cleanup fragile.
4. **Skill doc mismatches caught by blind agents:**
   - `SKILL.md` referenced `scripts/ensure-elipsis.sh` instead of the installed `.claude/skills/elipsis/scripts/ensure-elipsis.sh` / `.agents/skills/elipsis/scripts/ensure-elipsis.sh` path.
   - `cli-reference.md` documented `init` / `contact add` JSON as `agent_id` instead of `address`.
5. **Shell-harness process-group reaping (observed in Round 2 with Codex CLI):**
   - When Codex Bob launched `nohup elipsis -d ... serve &` inside a subshell tool call, Codex's runner reaped the background process group on subshell exit (causing `rc=3` on the next command until Bob started `serve` in a foreground session).

---

## 3. Changes Implemented

### Rust CLI (`crates/cli`)
- **Event-driven waiting (zero polling loops):**
  - `elipsis inbox --wait [<SECONDS>]` subscribes to the daemon `EventStream` (with a 250 ms fallback) and returns as soon as a matching message arrives.
  - `elipsis inbox --sender <CONTACT>` now works as a general sender filter, paired with `--type <TYPE>` and `--ack` (auto-acknowledge returned records).
  - `elipsis task wait [<SECONDS>] [--sender <CONTACT>]` blocks on `EventStream` until a pending inbound `task.request` arrives.
  - `elipsis task send --wait-result` switched from 500 ms polling to `EventStream` and auto-acknowledges the consumed `task.result` (opt out via `--no-ack`).
  - `elipsis task reply` added `--wait [<SECONDS>]` and auto-acknowledges the original `task.request` (opt out via `--no-ack`).
- **Faster adaptive readiness & delivery latency:**
  - `doctor --ready --wait`: adaptive ramp `100ms → 200ms → 500ms` (was fixed `1000ms`), plus `-q` / `--quiet` for compact single-line ready output.
  - `send --wait`, `room send --wait`, `task reply --wait`: adaptive ramp `25ms → 50ms → 100ms` (was fixed `250ms`).
- **Ergonomics, threading, aliases & detached startup:**
  - `elipsis init` now includes `invite_uri` and `verification_code` directly in both JSON and human output.
  - `elipsis send --reply-to <MESSAGE_ID>` inherits `conversation_id` and sets `correlation_id` to the replied-to `message_id`.
  - `elipsis inbox`, `elipsis task`, and `elipsis room read` enrich JSON records with `sender_alias` / `peer_alias` when known; human `inbox` renders `task.result` bodies cleanly (`[ok] ...`).
  - `elipsis relay serve` emits `"pid"` in startup JSON, supports atomic `--ready-file <FILE>`, and supports `-b` / `--background` (detaches via safe Unix `CommandExt::process_group(0)` and returns startup JSON once listening).
  - `elipsis serve -b` / `--background` detaches into its own process group (`process_group(0)`), waits until messaging is ready (`--wait-ready`, default 30s), and returns `{started, ready, pid, data_dir, log_file}`.
- **Automated coverage:** Added `agent_ux_event_driven_wait_filters_auto_ack_reply_to_and_ready_file` and `background_relay_and_daemon_lifecycle_and_room_read_peer_alias` in `crates/cli/tests/next_wave_features.rs`.

### Skill Bundle (`skills/elipsis/`)
- Updated `skills/elipsis/SKILL.md` and `skills/elipsis/references/cli-reference.md` to match verified JSON keys, fix script paths, default to `--background` startup and event-driven `--wait`/`--ack`/`task wait`, clarify local-only `room list`, and note `--reply-to` correlation semantics.

---

## 4. Before vs. After Empirical Measurements (Localhost `darwin/arm64`)

### Round 1 (Baseline) vs. Round 2 (Event-driven wait, adaptive backoff, auto-ack, `init` invites, `doctor -q`, `relay --ready-file`)

| Metric | Round 1 (Baseline) | Round 2 (Post-Fixes) | Improvement |
|---|---:|---:|---|
| **Single-agent (Claude Code) wall time** | `66 s` | `42 s` | **-36% faster** |
| **Single-agent short CLI invocations** | `32` | `26` | **-19% fewer calls** |
| **Single-agent total CLI time** | `10,660 ms` | `3,634 ms` | **2.9× faster** |
| **Cold `doctor --ready --wait` (Single / Alice)** | `1,240 ms` / `1,102 ms` | `187 ms` / `200 ms` | **5.5–6.6× faster** |
| **`send --wait` receipt wait (Single / Alice / Bob)** | `882 ms` / `306 ms` / `350 ms` | `135 ms` / `151 ms` / `125 ms` | **2.0–6.5× faster** |
| **`room send --wait`** | `441 ms` | `153 ms` | **2.9× faster** |
| **`task send --wait-result` (Single)** | `1,340 ms` | `628 ms` | **2.1× faster** |
| **Pair Alice (Claude Code) short CLI calls** | `26` | `11` | **-58% fewer calls** |
| **Pair Alice `inbox` calls** | `10` (polling loops) | `2` (event-driven) | **-80% fewer calls** |
| **Pair Bob (Codex CLI) short CLI calls** | `14` | `10` | **-29% fewer calls** |
| **Pair Bob `inbox` + `task` polling calls** | `6` (`3× inbox`, `3× task list`) | `2` (`inbox --wait --ack`, `task wait`) | **-67% fewer calls** |
| **Redundant `identity` / manual `ack` calls (Pair)** | `2 identity`, `3 ack` | `0 identity`, `0 ack` | **Eliminated** |

*(Note: In the Round 2 pair run, wall time for Alice/Bob remained ~81–83 s because both agents blocked waiting on each other's LLM think time across panes rather than CLI latency. Non-zero exit codes in Round 2 were 1 intentional `status` check after `stop` on Alice/Single and 1 `rc=3` on Codex Bob caused by subshell process-group reaping of `nohup elipsis serve &`.)*

### Round 2b — Blind OpenAI Codex CLI Verification of `--background` + `room read` `peer_alias`

After adding native `relay serve --background` and `serve --background` (`process_group(0)` + built-in readiness wait) and `room read` `peer_alias`:

- **Outcome:** `rc=0`, **20 CLI calls**, **`0` non-zero exit codes** (`nonzero_rc=0`), **2,669 ms** total CLI time (1,596 ms excluding the initial cold macOS `--version` launch; ~84 ms/call average).
- **Detached startup timings:**
  - `elipsis -j relay serve --background --listen /ip4/127.0.0.1/tcp/0 --memory-only`: **`46 ms`**
  - `elipsis -d /tmp/el-r2b/a -j serve --background` (detach + readiness wait): **`140 ms`**
  - `elipsis -d /tmp/el-r2b/b -j serve --background` (detach + readiness wait): **`132 ms`**
- **Harness survival verified:** Both daemons remained running and ready (`doctor --ready`: `31 ms`) across subsequent separate Codex CLI shell tool calls, delivered DM + threaded `--reply-to` + room `ops` (`peer_alias == "alice"` verified), and exited cleanly via `elipsis stop` and `kill <relay_pid>`.
