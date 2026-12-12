# Client Integrations (MCP, Skill, CLI, & Python SDK)

`env-preflight` has **zero third-party dependencies** (Python 3.8+ standard library only) and plugs into every major coding-agent harness in under 30 seconds.

## 1. Claude Code (MCP + Skill)

```bash
pip install env-preflight
claude mcp add env-preflight -- env-preflight-mcp
```

Optionally copy `skills/env-preflight/SKILL.md` into `~/.claude/skills/env-preflight/SKILL.md` (or `.claude/skills/env-preflight/SKILL.md` inside your repo) so Claude runs pre-flight reconnaissance automatically before coding and shadow verification before finishing.

## 2. Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.env-preflight]
command = "env-preflight-mcp"
```

And copy `skills/env-preflight/SKILL.md` into `~/.codex/skills/env-preflight/SKILL.md`.

## 3. Cursor / Windsurf / Antigravity (`mcp.json`)

```json
{
  "mcpServers": {
    "env-preflight": {
      "command": "env-preflight-mcp",
      "args": []
    }
  }
}
```

## 4. OpenHands / OpenClaw / Hermes Agent (CLI or Skill)

Any shell-capable agent can invoke `env-preflight` directly without MCP wiring:

```bash
# Before writing code:
env-preflight scan

# Before finishing:
env-preflight shadow --artifacts ./out/report.csv --scripts ./run.sh --cmd "./run.sh" --minimal-path --foreign-cwd
```

Drop `skills/env-preflight/SKILL.md` into your agent's skills directory for automatic trigger instructions.

## 5. Python SDK / Custom Harness Hook

```python
from env_preflight import scan_environment, render_compact, shadow_verify

report = scan_environment("/workspace")
if report.has_anomalies():
    print(render_compact(report))

# Pre-finish check
check = shadow_verify(
    command="/workspace/run_task.sh",
    artifacts=["/workspace/output/result.json"],
    scripts=["/workspace/run_task.sh"],
    test_minimal_path=True,
    test_foreign_cwd=True,
)
assert check.passed, check.to_compact()
```
