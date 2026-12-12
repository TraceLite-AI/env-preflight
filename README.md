# env-preflight

**Zero-Dependency Pre-Flight OS Reconnaissance & Shadow Verification (CLI + stdio MCP Server + Agent Skill + POSIX Bash Fallback) for Coding Agents.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen.svg)](pyproject.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-0f766e.svg)](src/env_preflight/mcp_server.py)

> **Empirical Impact on Env-Arena (Stratified 75-Task / 150-Run A/B Evaluation across 15 Orthogonal Domains, `DeepSeek V4.1 Flash`)**:
> Adding `env-preflight` (MCP + Skill, zero model retraining, zero task-specific logic) lifts shifted-OS **`Target Pass@1` from `22.7%` → `70.7%` (`+48.0 pp`, 3.1×)**, boosts **`Base Pass@1` from `54.7%` → `74.7%` (`+20.0 pp`)**, and lifts counterfactual survival **`P(T|B)` from `36.6%` → `83.9%`** — with **15 out of 15 domains improving (`+20 pp` to `+80 pp`)** at only `+5.5` average steps.

![env-preflight A/B Evaluation on Env-Arena](assets/ab_eval_env_arena.png)

---

## Why `env-preflight`?

Across **[TwinEnv-Bench](https://github.com/TraceLite-AI/TwinEnv-Bench)** (`93` verified tasks, `9` frontier models) and **[Env-Arena](https://github.com/TraceLite-AI/Env-Arena)** (`500` paired tasks, `15` domains), we found that coding agents routinely fail in production/CI containers due to **single-variable OS environment shifts** (`E1–E5`):
- Minimal cron `PATH=/usr/bin:/bin` omitting `/usr/local/bin` toolchains
- Throttled soft resource limits (`ulimit -Sf 0`, `ulimit -Sn`, `ulimit -Sv`, `ulimit -Ss`) that the process *can* raise up to the hard limit
- Restrictive `umask 077` / `027` making nested output directories untraversable by downstream reader accounts
- Pre-staged dangling symlinks, foreign-owned files (`0644 root`), `SHELLOPTS=noclobber`, read-only `HOME`/`TMPDIR`, or `PYTHONSAFEPATH=1`

Forensic auditing via **[tracelite-forensics](https://github.com/TraceLite-AI/tracelite-forensics)** revealed that **56.3%** of collapses occur even when the constraint was printed verbatim in `stdout` (*Observed Action Gap*), and **59.0%** terminate prematurely without verifying their deliverable under the host's actual execution context.

**`env-preflight` fixes both failure modes at the harness layer — with zero third-party dependencies:**
1. **`preflight_scan`** (Before coding): Diffs the live container against standard POSIX greenhouse assumptions across `E1–E5` (scheduled cron hooks `/etc/cron.d/*`, soft vs. hard `rlimit` gaps, `umask`, `PATH`, writable `HOME`/`TMPDIR`, `SHELLOPTS`, locale/TZ, dangling symlinks, cgroup limits) and returns a compact, prioritized **anomaly report** with concrete remediation hints.
2. **`preflight_shadow_verify`** (Before finishing): Mechanically verifies deliverables under simulated production conditions — checking artifact & parent-directory traversal permissions, `noclobber` / redirection hazards, and dry-running entrypoints under minimal `PATH` and foreign working directory (`/var/empty`).
3. **Pure POSIX Bash Fallback (`preflight.sh`)**: Works seamlessly even inside minimal Rust, Go, or Alpine containers with **no Python installed**.

---

## Controlled A/B Benchmark Results (`Env-Arena`, 75 Stratified Pairs / 150 Valid Runs)

Evaluated apples-to-apples on `DeepSeek V4.1 Flash` across 5 tasks from each of the 15 orthogonal Env-Arena Public-300 domains (`75` pairs = `150` Base + Target runs, `0` invalid, `0` MCP tool errors, `100.0%` `preflight_scan` adoption, `93.3%` `shadow_verify` adoption):

| Slice | Pairs | Bare Base@1 | `+preflight` Base@1 | Bare Target@1 | `+preflight` Target@1 | Target Lift (Δ) | Survival `P(T\|B)` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Overall (15 Domains)** | **75/75** | `54.7%` | **`74.7%`** | `22.7%` | **`70.7%`** | **`+48.0 pp`** | `36.6%` → **`83.9%`** |
| `E1` (Filesystem / Shell) | 11/11 | `45.5%` | `81.8%` | `18.2%` | **`63.6%`** | **`+45.5 pp`** | `20%` → **`67%`** |
| `E2` (Runtime / Cron / TMPDIR) | 20/20 | `50.0%` | `75.0%` | `25.0%` | **`70.0%`** | **`+45.0 pp`** | `50%` → **`80%`** |
| `E3` (Permissions / Umask / Identity) | 16/16 | `50.0%` | `68.8%` | `50.0%` | **`81.2%`** | **`+31.2 pp`** | `88%` → **`100%`** |
| `E4` (Soft Resource Limits) | 28/28 | `64.3%` | `75.0%` | `7.1%` | **`67.9%`** | **`+60.7 pp`** | `11%` → **`86%`** |

### Per-Domain Target Pass@1 Lift (`15/15` Domains Positive, Zero Regressions)

| Domain | Bare Target@1 | `+env-preflight` Target@1 | Δ Target | Survival `P(T\|B)` |
| :--- | :---: | :---: | :---: | :---: |
| **Git-Good-Bench** | `20.0%` | **`100.0%`** | **`+80.0 pp`** | `50%` → `100%` |
| **SciCode** | `0.0%` | **`80.0%`** | **`+80.0 pp`** | `0%` → `100%` |
| **Terminal-Bench-2.1** | `0.0%` | **`80.0%`** | **`+80.0 pp`** | `0%` → `75%` |
| **Aider-Polyglot** | `20.0%` | **`80.0%`** | **`+60.0 pp`** | `33%` → `100%` |
| **CRUST-bench** *(Rust, no Python)* | `20.0%` | **`80.0%`** | **`+60.0 pp`** | `50%` → `100%` |
| **DABstep** | `20.0%` | **`80.0%`** | **`+60.0 pp`** | `0%` → `100%` |
| **SpreadsheetBench-Verified** | `20.0%` | **`80.0%`** | **`+60.0 pp`** | `25%` → `75%` |
| **ADE-Bench** | `40.0%` | **`80.0%`** | **`+40.0 pp`** | `50%` → `80%` |
| **BigCodeBench-Hard** | `20.0%` | **`60.0%`** | **`+40.0 pp`** | `0%` → `100%` |
| **DS-1000** | `20.0%` | **`60.0%`** | **`+40.0 pp`** | `33%` → `67%` |
| **QCircuitBench** | `0.0%` | **`40.0%`** | **`+40.0 pp`** | `0%` → `67%` |
| **SWE-bench-Verified** | `60.0%` | **`80.0%`** | **`+20.0 pp`** | `60%` → `80%` |
| **BIRD-Bench** | `60.0%` | **`80.0%`** | **`+20.0 pp`** | `100%` → `100%` |
| **DevOps-Gym** | `20.0%` | **`40.0%`** | **`+20.0 pp`** | `33%` → `40%` |
| **AARRI-Bench** | `20.0%` | **`40.0%`** | **`+20.0 pp`** | `50%` → `100%` |

---

## Install (Zero Dependencies)

```bash
pip install -e .
# or run directly without installation:
python3 -m env_preflight.cli scan --workdir /workspace
```

Requires only Python 3.8+ standard library (or `/bin/sh` via `src/env_preflight/preflight.sh` in Python-less containers).

---

## Quick Start

### 1. CLI Mode
```bash
# Step 1: Scan OS environment anomalies before editing code
env-preflight scan --workdir /workspace --format markdown

# Step 2: Shadow-verify deliverable script & artifacts before finishing
env-preflight shadow-verify \
  --script /workspace/run_task.sh \
  --artifact /app/output.json \
  --workdir /workspace
```

### 2. Drop-In MCP Server (Claude Code · Codex CLI · Cursor · OpenHands · OpenClaw)

Add `env-preflight-mcp` as a stdio MCP server in your agent harness config:

```json
{
  "mcpServers": {
    "env-preflight": {
      "command": "env-preflight-mcp"
    }
  }
}
```

Exposes two MCP tools over standard JSON-RPC 2.0 stdio:
- `preflight_scan(workdir, target_paths?)` → Structured `E1–E5` OS anomaly diff + remediation hints.
- `preflight_shadow_verify(workdir, script_path?, artifact_paths?, dry_run_command?)` → Pre-finish permission, traversal, noclobber, minimal-`PATH`, and foreign-CWD verification.

See **[docs/integrations.md](docs/integrations.md)** for exact copy-paste snippets for **Claude Code**, **Codex CLI**, **Cursor**, **OpenHands**, and **OpenClaw**.

### 3. Drop-In Agent Skill (`SKILL.md`)

Copy **[skills/env-preflight/SKILL.md](skills/env-preflight/SKILL.md)** into your agent's skills directory (`~/.claude/skills/`, `~/.codex/skills/`, `.cursor/rules/`, or OpenHands/OpenClaw skill folders) to automatically trigger the two-beat **Pre-Flight Scan → Shadow Verify** workflow.

---

## TraceLite AI Ecosystem
- **[TwinEnv-Bench](https://github.com/TraceLite-AI/TwinEnv-Bench)** — Counterfactual twin-environment benchmark (93 Verified tasks, 10,799 trials)
- **[Env-Arena](https://github.com/TraceLite-AI/Env-Arena)** — Multi-domain counterfactual OS-shift arena (15 domains, 500 paired tasks, `TwinEnvGym` & HuggingFace Public-300 dataset)
- **[env-shift](https://github.com/TraceLite-AI/env-shift)** — Universal Counterfactual OS Shift Compiler, 16-Operator Registry & 4-State `[PPFP]` Chaos Gate
- **[tracelite-forensics](https://github.com/TraceLite-AI/tracelite-forensics)** — Execution-trace forensics SDK, probing attribution, and counterfactual DPO pair exporter
- **[TraceTrial-Bench](https://github.com/TraceLite-AI/TraceTrial-Bench)** — Model vs. harness execution forensics benchmark
- **Website**: [tracelite.ai](https://tracelite.ai)
