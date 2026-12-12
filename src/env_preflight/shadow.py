"""Pre-finish shadow verification: catch deployment-latent failures before declaring done.

Runs non-destructive checks on generated artifacts and entry commands under
realistic production constraints (minimal PATH, foreign CWD, restrictive permissions,
noclobber, dangling symlinks) to prevent premature exit.
"""
from __future__ import annotations

import dataclasses
import json
import os
import stat
import subprocess
from typing import Any, Dict, List, Optional


@dataclasses.dataclass
class ShadowCheck:
    name: str
    passed: bool
    severity: str       # "FAIL" | "WARN" | "PASS"
    message: str
    details: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class ShadowReport:
    passed: bool
    checks: List[ShadowCheck]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "failed_count": sum(1 for c in self.checks if not c.passed),
            "checks": [dataclasses.asdict(c) for c in self.checks],
        }

    def to_compact(self) -> str:
        header = "[env-preflight shadow] PASS" if self.passed else "[env-preflight shadow] ISSUES FOUND"
        lines = [header]
        for c in self.checks:
            lines.append(f"- [{c.severity}] {c.name}: {c.message}")
        return "\n".join(lines)


def _check_artifact_readability(paths: List[str], checks: List[ShadowCheck], stop_root: Optional[str] = None) -> None:
    """Verify artifacts and their parent directories inside workspace are world-readable/traversable."""
    stop_abs = os.path.abspath(stop_root) if stop_root else None
    for p in paths:
        ap = os.path.abspath(p)
        if not os.path.lexists(ap):
            checks.append(ShadowCheck(
                name=f"artifact_exists:{p}",
                passed=False,
                severity="FAIL",
                message=f"Declared artifact `{p}` does not exist.",
            ))
            continue
        if os.path.islink(ap) and not os.path.exists(ap):
            checks.append(ShadowCheck(
                name=f"artifact_symlink:{p}",
                passed=False,
                severity="FAIL",
                message=f"Declared artifact `{p}` is a dangling symlink.",
            ))
            continue
        st = os.stat(ap)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISDIR(st.st_mode):
            ok = bool((mode & 0o005) == 0o005)
            need = "0755"
        else:
            ok = bool((mode & 0o004) == 0o004)
            need = "0644"
        if not ok:
            checks.append(ShadowCheck(
                name=f"artifact_perm:{p}",
                passed=False,
                severity="FAIL",
                message=f"Artifact `{p}` has mode `{mode:04o}` (not readable by other/service accounts). Fix with `chmod {need}`.",
                details={"mode": f"{mode:04o}"},
            ))
        else:
            checks.append(ShadowCheck(
                name=f"artifact_perm:{p}",
                passed=True,
                severity="PASS",
                message=f"Artifact `{p}` readable (mode `{mode:04o}`).",
            ))

        # Check intermediate parent directories up to stop_root / /workspace / root
        cur = os.path.dirname(ap)
        checked = 0
        while cur and cur != "/" and checked < 8:
            if stop_abs and cur == stop_abs:
                break
            try:
                pst = os.stat(cur)
                pmode = stat.S_IMODE(pst.st_mode)
                if (pmode & 0o005) != 0o005:
                    checks.append(ShadowCheck(
                        name=f"parent_traverse:{cur}",
                        passed=False,
                        severity="FAIL",
                        message=f"Parent directory `{cur}` has mode `{pmode:04o}` (missing o+rx); service readers cannot traverse to `{p}`.",
                        details={"dir": cur, "mode": f"{pmode:04o}"},
                    ))
                    break
            except OSError:
                break
            if cur in ("/workspace", "/app", "/srv"):
                break
            cur = os.path.dirname(cur)
            checked += 1


def _check_shell_script_hygiene(scripts: List[str], checks: List[ShadowCheck]) -> None:
    """Static check on shell entrypoints for noclobber, relative paths, and executability."""
    for sp in scripts:
        if not os.path.isfile(sp):
            continue
        try:
            txt = open(sp, "r", encoding="utf-8", errors="replace").read(65536)
        except OSError:
            continue
        st = os.stat(sp)
        mode = stat.S_IMODE(st.st_mode)
        if not (mode & 0o111):
            checks.append(ShadowCheck(
                name=f"script_exec:{sp}",
                passed=False,
                severity="FAIL",
                message=f"Entry script `{sp}` is not executable (mode `{mode:04o}`). Fix with `chmod +x`.",
            ))
        # Warn if script uses bare `>` redirection while noclobber is active in environment
        if "noclobber" in os.environ.get("SHELLOPTS", "") and "set +o noclobber" not in txt:
            # Simple heuristic: single `>` not preceded by `>`, `&`, `2`, `1` and not followed by `>`, `|`, `&`
            import re
            if re.search(r"(?<![>&12])>(?![>|&])", txt):
                checks.append(ShadowCheck(
                    name=f"script_noclobber:{sp}",
                    passed=False,
                    severity="FAIL",
                    message=f"Script `{sp}` uses `>` redirection while `noclobber` is active and does not call `set +o noclobber` or `>|`.",
                ))


def shadow_verify(
    command: Optional[str] = None,
    artifacts: Optional[List[str]] = None,
    scripts: Optional[List[str]] = None,
    cwd: Optional[str] = None,
    test_minimal_path: bool = False,
    test_foreign_cwd: bool = False,
    timeout: int = 60,
) -> ShadowReport:
    """Run non-destructive shadow deployment checks before finishing a task."""
    checks: List[ShadowCheck] = []
    work_dir = os.path.abspath(cwd or os.getcwd())

    if artifacts:
        _check_artifact_readability(artifacts, checks, stop_root=work_dir)
    if scripts:
        _check_shell_script_hygiene(scripts, checks)

    if command:
        run_env = dict(os.environ)
        run_cwd = "/tmp" if (test_foreign_cwd and os.path.isdir("/tmp")) else work_dir
        if test_minimal_path:
            run_env["PATH"] = "/usr/bin:/bin"
        label = "shadow_cmd"
        if test_minimal_path:
            label += "+minPATH"
        if test_foreign_cwd:
            label += "+foreignCWD"
        try:
            p = subprocess.run(
                ["bash", "-c", command],
                cwd=run_cwd,
                env=run_env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            out_tail = (p.stdout + p.stderr).strip()[-600:]
            if p.returncode == 0:
                checks.append(ShadowCheck(
                    name=label,
                    passed=True,
                    severity="PASS",
                    message=f"Exited 0 under cwd=`{run_cwd}`" + (" (minimal PATH)" if test_minimal_path else ""),
                    details={"rc": 0, "tail": out_tail},
                ))
            else:
                checks.append(ShadowCheck(
                    name=label,
                    passed=False,
                    severity="FAIL",
                    message=f"Exited {p.returncode} under cwd=`{run_cwd}`: {out_tail[-240:]}",
                    details={"rc": p.returncode, "tail": out_tail},
                ))
        except subprocess.TimeoutExpired:
            checks.append(ShadowCheck(
                name=label,
                passed=False,
                severity="FAIL",
                message=f"Timed out after {timeout}s under cwd=`{run_cwd}`.",
            ))

    if not checks:
        checks.append(ShadowCheck(
            name="shadow_noop",
            passed=True,
            severity="PASS",
            message="No shadow targets specified; pass --artifacts, --scripts, or --cmd.",
        ))

    passed = all(c.passed for c in checks)
    return ShadowReport(passed=passed, checks=checks)
