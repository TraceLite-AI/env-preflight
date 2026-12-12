"""Read-only, zero-dependency POSIX environment anomaly scanner for coding agents.

Design principles:
  1. Pure Python stdlib (3.8+), fast (<150ms), read-only & side-effect free.
  2. Greenhouse-Diff reporting: stays quiet on permissive standard Linux containers
     (~3 lines / <60 tokens) and surfaces ONLY non-default OS constraints with
     concrete, general-purpose POSIX engineering mitigations.
  3. Covers all 5 operational layers:
       E1  Filesystem & Shell Semantics (case-insensitivity, mounts, symlinks, noclobber, /bin/sh)
       E2  Software Stack & Paths (minimal PATH, cron PATH, TMPDIR, PYTHONSAFEPATH, toolchains)
       E3  Execution Context (non-root uid/gid, umask, unwritable HOME, locale/TZ, cron jobs, caps)
       E4  Resource & Security Boundaries (RLIMIT soft vs hard caps, cgroup v1/v2 limits, disk)
       E5  Residual State & Local Services (stale bytecode, lock files, local listeners)
  4. Strictly generic and benchmark-agnostic: never accesses private judge/verifier paths.
"""
from __future__ import annotations

import dataclasses
import glob
import json
import os
import platform
import pwd
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclasses.dataclass
class Finding:
    severity: str       # "CRITICAL" | "WARN" | "INFO"
    layer: str          # "E1" | "E2" | "E3" | "E4" | "E5"
    code: str           # e.g. "E4.rlimit_fsize", "E3.umask_restrictive"
    summary: str        # concise observed fact
    mitigation: str     # actionable, general-purpose POSIX engineering advice
    details: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class PreflightReport:
    cwd: str
    os_summary: str
    user_summary: str
    findings: List[Finding]
    facts: Dict[str, Any]

    def has_anomalies(self) -> bool:
        return any(f.severity in ("CRITICAL", "WARN") for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cwd": self.cwd,
            "os_summary": self.os_summary,
            "user_summary": self.user_summary,
            "anomaly_count": sum(1 for f in self.findings if f.severity in ("CRITICAL", "WARN")),
            "findings": [f.to_dict() for f in self.findings],
            "facts": self.facts,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)


def _read_text(path: str, limit: int = 16384) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def _get_umask() -> int:
    # Read-only safe round-trip; restores immediately.
    u = os.umask(0o022)
    os.umask(u)
    return u


def _human_bytes(n: int) -> str:
    if n < 0:
        return "unlimited"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f}{unit}" if unit != "B" else f"{n}B"
        n /= 1024.0
    return f"{n:.1f}PB"


def _check_rlimits(findings: List[Finding], facts: Dict[str, Any]) -> None:
    """E4: Inspect POSIX soft & hard rlimits, flagging lowered caps and whether soft < hard."""
    specs = [
        ("RLIMIT_FSIZE", "E4.rlimit_fsize", 64 * 1024 * 1024,
         "File size cap active: large outputs/temp files/core writes will fail with SIGXFSZ / EFBIG."),
        ("RLIMIT_NOFILE", "E4.rlimit_nofile", 512,
         "Low open-FD limit: unclosed files, wide directory walks, or parallel pools will hit EMFILE."),
        ("RLIMIT_AS", "E4.rlimit_as", 2 * 1024 * 1024 * 1024,
         "Virtual address-space cap active: heavy runtimes/compilers/numpy/JVM/subprocess spawns may OOM or fail mmap."),
        ("RLIMIT_DATA", "E4.rlimit_data", 1024 * 1024 * 1024,
         "Heap data segment cap active: large in-memory buffers may hit MemoryError."),
        ("RLIMIT_STACK", "E4.rlimit_stack", 4 * 1024 * 1024,
         "Small stack cap active: deep recursion, large stack frames, or threaded runtimes may SIGSEGV."),
        ("RLIMIT_NPROC", "E4.rlimit_nproc", 128,
         "Low process/thread cap active: multiprocessing/build parallelism may hit EAGAIN/BlockingIOError."),
        ("RLIMIT_CPU", "E4.rlimit_cpu", 120,
         "CPU time cap active: long CPU-bound runs will receive SIGXCPU/SIGKILL."),
    ]
    rlimit_facts: Dict[str, Dict[str, Any]] = {}
    for attr, code, threshold, desc in specs:
        res_const = getattr(resource, attr, None)
        if res_const is None:
            continue
        try:
            soft, hard = resource.getrlimit(res_const)
        except (OSError, ValueError):
            continue
        inf = resource.RLIM_INFINITY
        s_val = -1 if soft == inf else soft
        h_val = -1 if hard == inf else hard
        rlimit_facts[attr] = {"soft": s_val, "hard": h_val}

        if s_val != -1 and s_val < threshold:
            raisable = (h_val == -1 or h_val > s_val)
            is_bytes = attr in ("RLIMIT_FSIZE", "RLIMIT_AS", "RLIMIT_DATA", "RLIMIT_STACK")
            fmt = _human_bytes if is_bytes else (lambda v: "unlimited" if v < 0 else str(v))
            if raisable:
                mit = (
                    f"Soft cap ({fmt(s_val)}) is below hard cap ({fmt(h_val)}). "
                    f"Raise soft limit toward hard limit inside your entry script/program "
                    f"(e.g., `ulimit` in bash or `resource.setrlimit(resource.{attr}, (hard, hard))` in Python) "
                    f"AND keep writes/FDs/memory lean."
                )
            else:
                mit = (
                    f"Hard-enforced cap ({fmt(h_val)}) cannot be raised. Design defensively: "
                    f"stream/chunk I/O, close FDs promptly, avoid excessive recursion/parallelism, or bound worker counts."
                )
            findings.append(Finding(
                severity="CRITICAL",
                layer="E4",
                code=code,
                summary=f"{attr} soft={fmt(s_val)}, hard={fmt(h_val)} — {desc}",
                mitigation=mit,
                details={"soft": s_val, "hard": h_val, "raisable": raisable},
            ))
    facts["rlimits"] = rlimit_facts


def _check_cgroups(findings: List[Finding], facts: Dict[str, Any]) -> None:
    """E4: Check cgroup v2 & v1 pids/memory limits."""
    cg: Dict[str, Any] = {}
    pids_max = _read_text("/sys/fs/cgroup/pids.max") or _read_text("/sys/fs/cgroup/pids/pids.max")
    if pids_max:
        val = pids_max.strip()
        cg["pids.max"] = val
        if val.isdigit() and int(val) <= 128:
            findings.append(Finding(
                severity="CRITICAL",
                layer="E4",
                code="E4.cgroup_pids",
                summary=f"cgroup pids.max={val} strictly caps concurrent processes/threads.",
                mitigation="Run single-threaded or cap worker pools well below pids.max (e.g., <=4 workers; set OMP_NUM_THREADS=1 / OPENBLAS_NUM_THREADS=1).",
                details={"pids_max": int(val)},
            ))
    mem_max = _read_text("/sys/fs/cgroup/memory.max") or _read_text("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    if mem_max:
        val = mem_max.strip()
        cg["memory.max"] = val
        if val.isdigit():
            m = int(val)
            # Ignore huge sentinel values (> 1 TiB)
            if 0 < m <= 1024 * 1024 * 1024:
                findings.append(Finding(
                    severity="CRITICAL",
                    layer="E4",
                    code="E4.cgroup_memory",
                    summary=f"cgroup memory.max={_human_bytes(m)} tightly caps container RAM.",
                    mitigation="Avoid loading full datasets into memory; stream records, limit compiler/build parallelism, and free intermediate objects.",
                    details={"memory_max": m},
                ))
    if cg:
        facts["cgroups"] = cg


def _check_shell_and_env(findings: List[Finding], facts: Dict[str, Any], cwd: str) -> None:
    """E1/E2/E3: Inspect environment variables, shell options, locale, TZ, PATH, HOME, TMPDIR."""
    env = os.environ
    facts["env_key"] = {
        k: env.get(k) for k in (
            "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ", "SHELL",
            "SHELLOPTS", "BASHOPTS", "PYTHONSAFEPATH", "PYTHONDONTWRITEBYTECODE",
            "PIP_INDEX_URL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
        ) if k in env
    }

    # SHELLOPTS: noclobber / nounset
    shellopts = env.get("SHELLOPTS", "")
    # Also check bash login/non-interactive default shellopts quickly
    try:
        rc = subprocess.run(
            ["bash", "-c", "printf '%s' \"$SHELLOPTS\""],
            capture_output=True, text=True, timeout=3,
        )
        if rc.returncode == 0 and rc.stdout:
            if rc.stdout not in shellopts:
                shellopts = ":".join(filter(None, [shellopts, rc.stdout]))
    except Exception:
        pass
    opt_set = set(filter(None, shellopts.split(":")))
    if "noclobber" in opt_set:
        findings.append(Finding(
            severity="CRITICAL",
            layer="E1",
            code="E1.shell_noclobber",
            summary="Bash `noclobber` option is active (`SHELLOPTS` contains `noclobber`).",
            mitigation="In shell scripts, overwriting existing files with `>` will fail. Use `>|`, `cp`/`mv -f`, `rm -f` first, or `set +o noclobber` inside scripts.",
            details={"shellopts": sorted(opt_set)},
        ))

    # /bin/sh target
    if os.path.islink("/bin/sh"):
        sh_target = os.path.realpath("/bin/sh")
        facts["bin_sh"] = sh_target
        if "busybox" in sh_target or "dash" in sh_target:
            if "busybox" in sh_target:
                findings.append(Finding(
                    severity="WARN",
                    layer="E2",
                    code="E2.busybox_sh",
                    summary=f"/bin/sh resolves to BusyBox ({sh_target}); GNU flags may be unsupported.",
                    mitigation="Use POSIX-portable shell/utility flags or explicitly invoke `bash` / Python stdlib instead of GNU-only options.",
                    details={"target": sh_target},
                ))

    # PYTHONSAFEPATH
    if env.get("PYTHONSAFEPATH") not in (None, "", "0"):
        findings.append(Finding(
            severity="WARN",
            layer="E2",
            code="E2.python_safepath",
            summary=f"PYTHONSAFEPATH={env.get('PYTHONSAFEPATH')!r}: Python will NOT automatically add CWD/script dir to sys.path.",
            mitigation="Set PYTHONPATH explicitly, use `python -m`, or insert the project directory into `sys.path` when importing local modules.",
            details={"PYTHONSAFEPATH": env.get("PYTHONSAFEPATH")},
        ))

    # PATH minimalism
    path_parts = [p for p in env.get("PATH", "").split(":") if p]
    if path_parts and not any(p in path_parts for p in ("/usr/local/bin", "/usr/bin")):
        findings.append(Finding(
            severity="WARN",
            layer="E2",
            code="E2.minimal_path",
            summary=f"Minimal PATH detected: {env.get('PATH', '')}",
            mitigation="Use absolute paths for interpreters/tools or export a complete PATH inside scripts.",
            details={"PATH": env.get("PATH", "")},
        ))

    # TMPDIR writability & noexec
    tmpdir = env.get("TMPDIR") or tempfile.gettempdir()
    facts["tmpdir"] = tmpdir
    tmp_writable = os.path.isdir(tmpdir) and os.access(tmpdir, os.W_OK | os.X_OK)
    if not tmp_writable:
        findings.append(Finding(
            severity="CRITICAL",
            layer="E2",
            code="E2.tmpdir_unwritable",
            summary=f"TMPDIR `{tmpdir}` is NOT writable or missing.",
            mitigation="Redirect temporary files to a writable directory (e.g., inside the workspace or `/dev/shm` if writable) and set `TMPDIR` explicitly for subprocesses/compilers.",
            details={"tmpdir": tmpdir},
        ))

    # HOME writability
    home = env.get("HOME") or ""
    facts["home"] = home
    if home and (not os.path.isdir(home) or not os.access(home, os.W_OK | os.X_OK)):
        findings.append(Finding(
            severity="CRITICAL",
            layer="E3",
            code="E3.unwritable_home",
            summary=f"HOME directory `{home}` is NOT writable (or missing).",
            mitigation="Redirect tool caches/configs (`HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `CARGO_HOME`, `GOPATH`, `MPLCONFIGDIR`, `PYLINTHOME`, `GIT_CONFIG_GLOBAL`) to a writable path.",
            details={"home": home},
        ))

    # Locale / encoding
    lc = env.get("LC_ALL") or env.get("LC_CTYPE") or env.get("LANG") or ""
    facts["locale"] = lc
    if lc and lc.upper() in ("C", "POSIX") or (lc and "UTF" not in lc.upper() and "UTF8" not in lc.upper()):
        findings.append(Finding(
            severity="WARN",
            layer="E3",
            code="E3.non_utf8_locale",
            summary=f"Non-UTF-8 locale active ({lc!r}); default text I/O & `sort` collation may break on Unicode or differ from UTF-8.",
            mitigation="Always pass explicit `encoding='utf-8'` on file opens and avoid relying on locale-dependent sorting/formatting.",
            details={"locale": lc},
        ))

    # Timezone
    tz = env.get("TZ")
    if not tz:
        tz_file = _read_text("/etc/timezone")
        if tz_file:
            tz = tz_file.strip()
        elif os.path.islink("/etc/localtime"):
            link = os.path.realpath("/etc/localtime")
            if "zoneinfo/" in link:
                tz = link.split("zoneinfo/", 1)[1]
    if tz:
        tz = tz.lstrip("/")
    facts["timezone"] = tz or "UTC"
    if tz and tz not in ("UTC", "Etc/UTC", "GMT", "Etc/GMT", "Z", "Universal"):
        findings.append(Finding(
            severity="WARN",
            layer="E3",
            code="E3.non_utc_tz",
            summary=f"Non-UTC timezone active: `{tz}` (watch out for local-vs-UTC offsets and DST transitions).",
            mitigation="Use timezone-aware datetimes (`datetime.timezone.utc` / `zoneinfo.ZoneInfo`) and handle ambiguous/nonexistent DST wall times explicitly.",
            details={"timezone": tz},
        ))

    # Proxy / offline package index hints
    pip_idx = env.get("PIP_INDEX_URL", "")
    if pip_idx and ("127.0.0.1" in pip_idx or "localhost" in pip_idx or "invalid" in pip_idx):
        findings.append(Finding(
            severity="WARN",
            layer="E2",
            code="E2.custom_pip_index",
            summary=f"Non-default PIP_INDEX_URL={pip_idx!r} (PyPI may be unreachable/offline).",
            mitigation="Prefer installed packages or Python stdlib fallbacks rather than assuming `pip install` can reach public PyPI.",
            details={"PIP_INDEX_URL": pip_idx},
        ))


def _check_identity_and_umask(findings: List[Finding], facts: Dict[str, Any], cwd: str) -> None:
    """E3: Inspect uid/gid, umask, capabilities, and workspace ownership."""
    uid = os.geteuid()
    gid = os.getegid()
    try:
        uname = pwd.getpwuid(uid).pw_name
    except KeyError:
        uname = str(uid)
    um = _get_umask()
    facts["uid"] = uid
    facts["gid"] = gid
    facts["user"] = uname
    facts["umask"] = f"{um:04o}"

    if uid != 0:
        findings.append(Finding(
            severity="INFO",
            layer="E3",
            code="E3.non_root_user",
            summary=f"Running as non-root user `{uname}` (uid={uid}, gid={gid}).",
            mitigation="Do not assume write access to `/etc`, `/usr`, or root-owned paths; install/write within writable user or workspace directories.",
            details={"uid": uid, "gid": gid, "user": uname},
        ))

    # Restrictive umask (blocks group or world read: 0027, 0077, 0066, etc.)
    if (um & 0o004) != 0:
        findings.append(Finding(
            severity="CRITICAL",
            layer="E3",
            code="E3.umask_restrictive",
            summary=f"Restrictive umask `{um:04o}` strips world-read/traverse bits on newly created files and nested directories.",
            mitigation="Explicitly `chmod 0644` output files and `chmod 0755` every created parent directory (or set `os.umask(0o022)` before writing shared outputs) so service/reader accounts can access them.",
            details={"umask": f"{um:04o}"},
        ))

    # Check Linux capabilities if on Linux
    status_txt = _read_text("/proc/self/status")
    if status_txt:
        m = re.search(r"^CapEff:\s*([0-9a-fA-F]+)", status_txt, re.M)
        if m:
            cap_hex = m.group(1)
            facts["cap_eff"] = cap_hex
            if uid == 0 and cap_hex == "0000000000000000":
                findings.append(Finding(
                    severity="WARN",
                    layer="E4",
                    code="E4.root_zero_caps",
                    summary="Running as uid=0 (root) with ZERO Linux capabilities (`CapEff=0000000000000000`).",
                    mitigation="Root-privileged operations (chown, binding low ports, bypassing DAC file permissions, mount) will fail despite uid=0; code as an unprivileged user.",
                    details={"cap_eff": cap_hex},
                ))

    # Check if workspace or common output parents have foreign ownership or non-writable files
    try:
        st_cwd = os.stat(cwd)
        if st_cwd.st_uid != uid and uid != 0:
            findings.append(Finding(
                severity="WARN",
                layer="E3",
                code="E3.foreign_workspace_owner",
                summary=f"Workspace `{cwd}` is owned by uid={st_cwd.st_uid} (current uid={uid}).",
                mitigation="Watch out for EACCES/EPERM when modifying existing files in place; use atomic temp+replace or ensure target permissions allow writes.",
                details={"cwd_uid": st_cwd.st_uid, "uid": uid},
            ))
    except OSError:
        pass


def _check_cron_and_scheduled(findings: List[Finding], facts: Dict[str, Any]) -> None:
    """E2/E3/E4: Parse world-readable /etc/cron.d/* and /etc/crontab for deployment context differences."""
    cron_files: List[str] = []
    if os.path.isfile("/etc/crontab"):
        cron_files.append("/etc/crontab")
    if os.path.isdir("/etc/cron.d"):
        for p in sorted(glob.glob("/etc/cron.d/*")):
            if os.path.isfile(p) and not os.path.basename(p).startswith("."):
                # Skip standard Debian system cron stubs
                if os.path.basename(p) in ("e2scrub_all", "sysstat", "anacron", "php", "certbot"):
                    continue
                cron_files.append(p)

    cron_entries = []
    for cf in cron_files:
        txt = _read_text(cf, limit=4096)
        if not txt:
            continue
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not lines:
            continue
        # Only inspect non-empty custom cron.d files (or /etc/crontab with non-standard jobs)
        if cf == "/etc/crontab":
            custom = [ln for ln in lines if not any(s in ln for s in ("cron.hourly", "cron.daily", "cron.weekly", "cron.monthly", "SHELL=", "PATH="))]
            if not custom:
                continue
        cron_entries.append({"file": cf, "lines": lines[:12]})

        joined = "\n".join(lines)
        hints = []
        actions = []
        m_path = re.search(r"^\s*PATH\s*=\s*(.+)$", joined, re.M)
        if m_path:
            cpath = m_path.group(1).strip().strip('"\'')
            hints.append(f"PATH={cpath}")
            if "/usr/local/bin" not in cpath and len(cpath.split(":")) <= 3:
                actions.append("Export full PATH or use absolute binary/interpreter paths inside the scheduled entrypoint.")
        m_home = re.search(r"^\s*HOME\s*=\s*(.+)$", joined, re.M)
        if m_home:
            chome = m_home.group(1).strip().strip('"\'')
            if not os.path.isdir(chome) or not os.access(chome, os.W_OK | os.X_OK):
                hints.append(f"unwritable HOME={chome}")
                actions.append(f"Cron sets unwritable HOME={chome}; redirect HOME/XDG/tool caches to a writable dir inside your script.")
        m_tmp = re.search(r"^\s*TMPDIR\s*=\s*(.+)$", joined, re.M)
        if m_tmp:
            ctmp = m_tmp.group(1).strip().strip('"\'')
            if not os.path.isdir(ctmp) or not os.access(ctmp, os.W_OK | os.X_OK):
                hints.append(f"unwritable TMPDIR={ctmp}")
                actions.append(f"Cron sets unwritable TMPDIR={ctmp}; override TMPDIR to a writable directory before invoking compilers/tools.")
        if re.search(r"\bSHELLOPTS\s*=[^\n]*noclobber|\bset\s+-o\s+noclobber", joined):
            hints.append("SHELLOPTS=noclobber")
            actions.append("Cron enables bash `noclobber`; use `>|`, `rm -f`, or `set +o noclobber` instead of bare `>` overwrites.")
        if re.search(r"\bPYTHONSAFEPATH\s*=\s*1", joined):
            hints.append("PYTHONSAFEPATH=1")
            actions.append("Cron enables PYTHONSAFEPATH=1; set PYTHONPATH or sys.path explicitly for local imports.")
        m_um = re.search(r"\bumask\s+([0-7]{3,4})", joined)
        if m_um:
            um_str = m_um.group(1)
            hints.append(f"umask {um_str}")
            if (int(um_str, 8) & 0o004) != 0:
                actions.append(f"Cron sets restrictive `umask {um_str}`; explicitly `chmod 0644` shared output files and `chmod 0755` every created parent directory (or reset umask).")
        m_ul = re.search(r"\bulimit\s+(-[SHa-zA-Z]+\s+\S+)", joined)
        if m_ul:
            ul_spec = m_ul.group(1)
            hints.append(f"ulimit {ul_spec}")
            if "unlimited" not in ul_spec:
                if "-S" in ul_spec:
                    actions.append(
                        f"Cron imposes soft resource limit (`ulimit {ul_spec}`). If soft < hard, explicitly raise it inside the entrypoint "
                        f"(`ulimit -S... unlimited` or Python `resource.setrlimit`) AND keep file/memory/FD/stack usage bounded."
                    )
                else:
                    actions.append(f"Cron imposes resource limit (`ulimit {ul_spec}`); keep file/memory/FD/stack usage strictly within bounds.")
        if "cd " in joined:
            hints.append("explicit working directory")
            actions.append("Do not rely on interactive CWD; resolve script/workspace paths explicitly or `cd` inside your entrypoint.")

        if hints or cf.startswith("/etc/cron.d/"):
            summary_hint = ", ".join(hints) if hints else "custom scheduled invocation"
            mit = " ".join(actions) if actions else (
                "Match this exact scheduled execution context (explicit binary/interpreter paths, working directory, umask, ulimits, and permissions) — interactive shell defaults will NOT apply under cron."
            )
            findings.append(Finding(
                severity="CRITICAL",
                layer="E2",
                code="E2.cron_context",
                summary=f"Scheduled job config `{cf}` defines production invocation ({summary_hint}): {' | '.join(lines[:4])[:240]}",
                mitigation=mit,
                details={"file": cf, "lines": lines[:8], "hints": hints},
            ))
    if cron_entries:
        facts["cron"] = cron_entries

    # Also check standard Linux /etc/profile.d/* & /etc/security/limits.d/* for custom host limits/env overrides
    std_profile_ignore = {
        "01-locale-fix.sh", "Z97-byobu.sh", "Z99-cloud-locale-test.sh", "Z99-cloudinit-warnings.sh",
        "apps-bin-path.sh", "bash_completion.sh", "cedilla-portuguese.sh", "debuginfod.sh",
        "gawk.sh", "im-config_wayland.sh", "vte-2.91.sh", "xdg_dirs_desktop_session.sh",
    }
    profile_hits = []
    for pdir in ("/etc/profile.d", "/etc/security/limits.d"):
        if not os.path.isdir(pdir):
            continue
        for p in sorted(glob.glob(os.path.join(pdir, "*"))):
            if not os.path.isfile(p) or os.path.basename(p) in std_profile_ignore:
                continue
            txt = _read_text(p, limit=4096)
            if not txt:
                continue
            rel_lines = [
                ln.strip() for ln in txt.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
                and re.search(r"\b(ulimit|umask|noclobber|TMPDIR|HOME|PYTHONSAFEPATH|fsize|nofile|as|stack|nproc)\b", ln)
            ]
            if rel_lines:
                profile_hits.append({"file": p, "lines": rel_lines[:6]})
                findings.append(Finding(
                    severity="WARN",
                    layer="E3",
                    code="E3.host_profile_policy",
                    summary=f"Host policy file `{p}` sets shell/limit rules: {' | '.join(rel_lines[:4])[:220]}",
                    mitigation="Ensure scripts and subprocesses respect or explicitly handle these host-wide profile/limit settings.",
                    details={"file": p, "lines": rel_lines[:6]},
                ))
    if profile_hits:
        facts["host_policies"] = profile_hits


def _check_mounts_and_filesystem(findings: List[Finding], facts: Dict[str, Any], cwd: str) -> None:
    """E1/E4: Inspect mount flags (ro, noexec), case sensitivity, and dangling symlinks in cwd."""
    mounts_txt = _read_text("/proc/mounts", limit=32768)
    ro_or_noexec = []
    if mounts_txt:
        for ln in mounts_txt.splitlines():
            parts = ln.split()
            if len(parts) < 4:
                continue
            dev, mnt, fstype, opts = parts[0], parts[1], parts[2], set(parts[3].split(","))
            # Ignore kernel pseudo-filesystems
            if fstype in ("proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "securityfs", "tracefs", "debugfs", "fusectl", "configfs", "pstore", "bpf", "autofs"):
                continue
            if mnt.startswith(("/proc", "/sys", "/dev/pts", "/dev/mqueue", "/etc/resolv.conf", "/etc/hostname", "/etc/hosts")):
                continue
            interesting_opts = opts & {"ro", "noexec"}
            if interesting_opts and (mnt in ("/", "/tmp", "/var/tmp", "/home") or cwd.startswith(mnt) or mnt.startswith(("/workspace", "/srv", "/app", "/data", "/mnt"))):
                ro_or_noexec.append({"mount": mnt, "fstype": fstype, "opts": sorted(interesting_opts)})
    if ro_or_noexec:
        facts["restricted_mounts"] = ro_or_noexec
        for m in ro_or_noexec:
            if m["mount"] == "/" and "ro" not in m["opts"]:
                continue
            findings.append(Finding(
                severity="CRITICAL" if ("ro" in m["opts"] or m["mount"] in ("/tmp", "/workspace")) else "WARN",
                layer="E4",
                code="E4.mount_flags",
                summary=f"Mount `{m['mount']}` ({m['fstype']}) has restrictive flags: {','.join(m['opts'])}.",
                mitigation="Do not write to `ro` mounts or execute binaries directly from `noexec` mounts; use writable/executable locations and explicit interpreters (`bash script.sh` / `python script.py`).",
                details=m,
            ))

    # Disk free check on cwd
    try:
        du = shutil.disk_usage(cwd)
        facts["disk_free_bytes"] = du.free
        if du.free < 200 * 1024 * 1024:
            findings.append(Finding(
                severity="WARN",
                layer="E4",
                code="E4.low_disk",
                summary=f"Low free disk space on `{cwd}`: {_human_bytes(du.free)} remaining.",
                mitigation="Clean temporary build artifacts and avoid duplicating large datasets.",
                details={"free_bytes": du.free},
            ))
    except OSError:
        pass

    # Bounded scan of cwd (max depth 3, max 400 entries) for dangling symlinks, symlink loops, foreign-owned files, or stale .pyc
    dangling: List[str] = []
    foreign_files: List[str] = []
    uid = os.geteuid()
    visited = 0
    max_entries = 400
    base_depth = cwd.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(cwd, followlinks=False):
        # Skip heavy VCS / build / venv dirs
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "target", ".venv", "venv", "__pycache__")]
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth > 3:
            dirs[:] = []
            continue
        for name in dirs + files:
            visited += 1
            if visited > max_entries:
                break
            full = os.path.join(root, name)
            rel = os.path.relpath(full, cwd)
            try:
                lst = os.lstat(full)
                if stat.S_ISLNK(lst.st_mode):
                    if not os.path.exists(full):
                        dangling.append(rel)
                elif uid != 0 and lst.st_uid != uid and not os.access(full, os.W_OK):
                    foreign_files.append(rel)
            except OSError:
                continue
        if visited > max_entries:
            break

    if dangling:
        findings.append(Finding(
            severity="WARN",
            layer="E1",
            code="E1.dangling_symlinks",
            summary=f"Found {len(dangling)} dangling symlink(s) in workspace: {', '.join(dangling[:5])}.",
            mitigation="Guard `os.stat`/file reads against broken symlinks (use `os.path.lexists` / catch `FileNotFoundError` / `os.walk` safely) and avoid blindly calling `os.path.exists` or `chmod` on symlink entries.",
            details={"dangling": dangling[:20]},
        ))
    if foreign_files:
        findings.append(Finding(
            severity="WARN",
            layer="E3",
            code="E3.foreign_owned_files",
            summary=f"Found {len(foreign_files)} non-writable foreign-owned file(s) in workspace: {', '.join(foreign_files[:5])}.",
            mitigation="Do not assume in-place truncation/overwrite works on pre-existing output files; unlink-and-recreate (if parent dir is writable) or handle EACCES cleanly.",
            details={"foreign_files": foreign_files[:20]},
        ))

    # Case-insensitivity probe (read-only: compare stat of two differently-cased probes of existing file in cwd)
    try:
        entries = os.listdir(cwd)
        for name in entries:
            if any(c.isalpha() for c in name):
                alt = name.swapcase()
                if alt != name and alt not in entries:
                    p1 = os.path.join(cwd, name)
                    p2 = os.path.join(cwd, alt)
                    if os.path.exists(p2):
                        s1, s2 = os.lstat(p1), os.lstat(p2)
                        if s1.st_ino == s2.st_ino and s1.st_dev == s2.st_dev:
                            findings.append(Finding(
                                severity="CRITICAL",
                                layer="E1",
                                code="E1.case_insensitive_fs",
                                summary=f"Workspace `{cwd}` is on a CASE-INSENSITIVE filesystem (`{name}` == `{alt}`).",
                                mitigation="Never rely on filenames differing only in case; disambiguate keys (e.g., hash/escape) before writing per-key files.",
                                details={"sample": name},
                            ))
                    break
    except OSError:
        pass


def scan_environment(cwd: Optional[str] = None) -> PreflightReport:
    """Run all read-only pre-flight checks and return a structured PreflightReport."""
    work_dir = os.path.abspath(cwd or os.getcwd())
    findings: List[Finding] = []
    facts: Dict[str, Any] = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }

    _check_rlimits(findings, facts)
    _check_cgroups(findings, facts)
    _check_shell_and_env(findings, facts, work_dir)
    _check_identity_and_umask(findings, facts, work_dir)
    _check_cron_and_scheduled(findings, facts)
    _check_mounts_and_filesystem(findings, facts, work_dir)

    # Sort: CRITICAL first, then WARN, then INFO
    order = {"CRITICAL": 0, "WARN": 1, "INFO": 2}
    findings.sort(key=lambda f: (order.get(f.severity, 9), f.layer, f.code))

    os_summary = f"{platform.system()} {platform.release()} ({platform.machine()}), Python {platform.python_version()}"
    user_summary = f"{facts.get('user')} (uid={facts.get('uid')}, umask={facts.get('umask')})"
    return PreflightReport(
        cwd=work_dir,
        os_summary=os_summary,
        user_summary=user_summary,
        findings=findings,
        facts=facts,
    )


def render_compact(report: PreflightReport, include_info: bool = False) -> str:
    """Render a minimal, token-efficient prompt brief highlighting ONLY non-greenhouse anomalies."""
    shown = [f for f in report.findings if include_info or f.severity in ("CRITICAL", "WARN")]
    if not shown:
        return (
            f"[env-preflight] Host matches standard Linux greenhouse defaults "
            f"({report.user_summary}, {report.os_summary}). No OS anomalies detected."
        )
    lines = [
        f"[env-preflight] Detected {len(shown)} non-default host constraint(s) ({report.user_summary}):"
    ]
    for f in shown:
        lines.append(f"- [{f.severity}][{f.code}] {f.summary}")
        lines.append(f"  Action: {f.mitigation}")
    return "\n".join(lines)


def render_markdown(report: PreflightReport) -> str:
    """Render a human-readable Markdown report."""
    lines = [
        "# env-preflight Host Report",
        "",
        f"- **CWD**: `{report.cwd}`",
        f"- **OS / Runtime**: `{report.os_summary}`",
        f"- **Identity**: `{report.user_summary}`",
        f"- **Anomalies**: `{sum(1 for f in report.findings if f.severity in ('CRITICAL', 'WARN'))}`",
        "",
    ]
    if not report.findings:
        lines.append("All checked dimensions match standard greenhouse defaults.")
        return "\n".join(lines)
    lines.append("| Severity | Layer | Check | Observation | Recommended Mitigation |")
    lines.append("| :--- | :---: | :--- | :--- | :--- |")
    for f in report.findings:
        obs = f.summary.replace("|", "\\|")
        mit = f.mitigation.replace("|", "\\|")
        lines.append(f"| **{f.severity}** | `{f.layer}` | `{f.code}` | {obs} | {mit} |")
    return "\n".join(lines)
