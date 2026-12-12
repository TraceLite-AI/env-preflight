"""Unit tests for env-preflight (probe, shadow verifier, CLI, and stdio MCP server)."""
from __future__ import annotations

import json
import os
import resource
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from env_preflight import render_compact, render_markdown, scan_environment, shadow_verify
from env_preflight.cli import main as cli_main


class TestPreflightProbe(unittest.TestCase):
    def test_scan_basic_and_render(self):
        with tempfile.TemporaryDirectory() as td:
            rep = scan_environment(cwd=td)
            self.assertEqual(rep.cwd, os.path.abspath(td))
            compact = render_compact(rep)
            self.assertIn("[env-preflight]", compact)
            md = render_markdown(rep)
            self.assertIn("# env-preflight Host Report", md)
            parsed = json.loads(rep.to_json())
            self.assertIn("findings", parsed)
            self.assertIn("facts", parsed)

    def test_detect_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            os.symlink("/nonexistent/target/path", os.path.join(td, "broken.lnk"))
            rep = scan_environment(cwd=td)
            codes = {f.code for f in rep.findings}
            self.assertIn("E1.dangling_symlinks", codes)

    def test_detect_restrictive_umask(self):
        with tempfile.TemporaryDirectory() as td:
            old = os.umask(0o077)
            try:
                rep = scan_environment(cwd=td)
            finally:
                os.umask(old)
            codes = {f.code for f in rep.findings}
            self.assertIn("E3.umask_restrictive", codes)

    def test_detect_unwritable_home_and_tmpdir_and_safepath(self):
        with tempfile.TemporaryDirectory() as td:
            ro_dir = os.path.join(td, "ro")
            os.mkdir(ro_dir, 0o555)
            old_env = {k: os.environ.get(k) for k in ("HOME", "TMPDIR", "PYTHONSAFEPATH", "LC_ALL")}
            try:
                os.environ["HOME"] = ro_dir
                os.environ["TMPDIR"] = ro_dir
                os.environ["PYTHONSAFEPATH"] = "1"
                os.environ["LC_ALL"] = "C"
                rep = scan_environment(cwd=td)
            finally:
                os.chmod(ro_dir, 0o755)
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            codes = {f.code for f in rep.findings}
            self.assertIn("E3.unwritable_home", codes)
            self.assertIn("E2.tmpdir_unwritable", codes)
            self.assertIn("E2.python_safepath", codes)
            self.assertIn("E3.non_utf8_locale", codes)

    def test_detect_soft_rlimit_fsize_subprocess(self):
        # Run in a child subprocess so parent rlimit stays clean
        script = (
            "import resource, json, sys; "
            "sys.path.insert(0, 'src'); "
            "soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE); "
            "resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, hard)); "
            "from env_preflight import scan_environment; "
            "r = scan_environment(); "
            "print(json.dumps([f.to_dict() for f in r.findings]))"
        )
        out = subprocess.check_output(
            [sys.executable, "-c", script],
            cwd=str(Path(__file__).resolve().parents[1]),
            text=True,
        )
        findings = json.loads(out)
        fsize = [f for f in findings if f["code"] == "E4.rlimit_fsize"]
        self.assertEqual(len(fsize), 1)
        self.assertEqual(fsize[0]["severity"], "CRITICAL")
        self.assertTrue(fsize[0]["details"]["raisable"])


class TestShadowVerify(unittest.TestCase):
    def test_shadow_catches_unreadable_artifact_and_parent(self):
        with tempfile.TemporaryDirectory() as td:
            nested = os.path.join(td, "secret_dir")
            os.mkdir(nested, 0o700)
            art = os.path.join(nested, "out.txt")
            with open(art, "w") as f:
                f.write("hello")
            os.chmod(art, 0o600)
            try:
                rep = shadow_verify(artifacts=[art], cwd=td)
                self.assertFalse(rep.passed)
                names = {c.name for c in rep.checks if not c.passed}
                self.assertTrue(any("artifact_perm" in n for n in names))
                self.assertTrue(any("parent_traverse" in n for n in names))
                # Fix permissions and re-verify
                os.chmod(nested, 0o755)
                os.chmod(art, 0o644)
                rep2 = shadow_verify(artifacts=[art], cwd=td)
                self.assertTrue(rep2.passed)
            finally:
                os.chmod(nested, 0o755)
                os.chmod(art, 0o644)

    def test_shadow_minimal_path_and_foreign_cwd(self):
        rep = shadow_verify(command="pwd && echo ok", test_minimal_path=True, test_foreign_cwd=True)
        self.assertTrue(rep.passed)


class TestCLIAndMCP(unittest.TestCase):
    def test_cli_scan_json(self):
        rc = cli_main(["scan", "--format", "json"])
        self.assertEqual(rc, 0)

    def test_mcp_stdio_roundtrip(self):
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "preflight_scan", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "preflight_shadow_verify", "arguments": {"command": "echo hi", "test_minimal_path": True}},
            },
        ]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        p = subprocess.run(
            [sys.executable, "-m", "env_preflight.mcp_server"],
            input="\n".join(json.dumps(r) for r in reqs) + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(p.returncode, 0, msg=p.stderr)
        resps = [json.loads(ln) for ln in p.stdout.strip().splitlines()]
        self.assertEqual(len(resps), 4)
        self.assertEqual(resps[0]["result"]["serverInfo"]["name"], "env-preflight")
        tool_names = [t["name"] for t in resps[1]["result"]["tools"]]
        self.assertEqual(tool_names, ["preflight_scan", "preflight_shadow_verify"])
        self.assertFalse(resps[2]["result"]["isError"])
        self.assertIn("[env-preflight]", resps[2]["result"]["content"][0]["text"])
        self.assertFalse(resps[3]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
