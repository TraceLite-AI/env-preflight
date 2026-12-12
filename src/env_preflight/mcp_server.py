"""Zero-dependency stdio MCP (Model Context Protocol) server for env-preflight.

Implements JSON-RPC 2.0 over stdio compatible with Claude Code, Codex CLI,
Cursor, Antigravity, OpenHands, Hermes Agent, and any MCP client.

Tools exposed:
  - preflight_scan:          Read-only OS anomaly diff against greenhouse defaults.
  - preflight_shadow_verify: Pre-finish artifact permission, script hygiene, and
                             minimal-PATH/foreign-CWD execution checks.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from . import __version__
from .probe import render_compact, scan_environment
from .shadow import shadow_verify

SERVER_INFO = {"name": "env-preflight", "version": __version__}
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "preflight_scan",
        "description": (
            "Run a fast (<150ms), read-only pre-flight OS scan before editing or running code. "
            "Detects non-default Linux/POSIX constraints (rlimits/cgroups, restrictive umask, "
            "cron PATH/jobs, unwritable HOME/TMPDIR, noclobber, read-only/case-insensitive mounts, "
            "dangling symlinks, non-UTC TZ, non-UTF-8 locale) and returns concise mitigation guidance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwd": {
                    "type": "string",
                    "description": "Workspace directory to inspect (defaults to current working directory).",
                },
                "include_info": {
                    "type": "boolean",
                    "description": "Include informational (non-anomaly) facts.",
                    "default": False,
                },
                "json_output": {
                    "type": "boolean",
                    "description": "Return structured JSON instead of compact text.",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "preflight_shadow_verify",
        "description": (
            "Run pre-finish shadow checks to catch deployment-latent failures before declaring done: "
            "verifies artifact & parent directory permissions (o+r / o+rx), shell script hygiene "
            "(executability, noclobber safety), and optionally re-runs an entry command under "
            "minimal PATH=/usr/bin:/bin or foreign CWD (/tmp)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Optional entry command to run in shadow context."},
                "artifacts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Output files or directories to verify existence and readability.",
                },
                "scripts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Shell scripts to statically check for executability and noclobber safety.",
                },
                "cwd": {"type": "string", "description": "Workspace directory."},
                "test_minimal_path": {
                    "type": "boolean",
                    "description": "Run command with cron-like PATH=/usr/bin:/bin.",
                    "default": False,
                },
                "test_foreign_cwd": {
                    "type": "boolean",
                    "description": "Run command with working directory set to /tmp.",
                    "default": False,
                },
                "timeout": {"type": "integer", "description": "Command timeout in seconds.", "default": 60},
            },
        },
    },
]


def _send(msg: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_request(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "preflight_scan":
                rep = scan_environment(cwd=args.get("cwd"))
                text = rep.to_json() if args.get("json_output") else render_compact(
                    rep, include_info=bool(args.get("include_info", False))
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": text}], "isError": False},
                }
            if name == "preflight_shadow_verify":
                rep = shadow_verify(
                    command=args.get("command"),
                    artifacts=args.get("artifacts"),
                    scripts=args.get("scripts"),
                    cwd=args.get("cwd"),
                    test_minimal_path=bool(args.get("test_minimal_path", False)),
                    test_foreign_cwd=bool(args.get("test_foreign_cwd", False)),
                    timeout=int(args.get("timeout", 60)),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": rep.to_compact()}],
                        "isError": not rep.passed,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
            continue
        resp = _handle_request(req)
        if resp is not None:
            _send(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
