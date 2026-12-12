---
name: env-preflight
description: Pre-flight OS reconnaissance and pre-finish shadow verification for coding agents. Use before editing or running code on any unfamiliar Linux/macOS host, container, CI runner, or production sandbox to catch silent environment constraints (ulimits, cgroups, restrictive umask, cron PATH, unwritable HOME/TMPDIR, noclobber, read-only/case-insensitive mounts, dangling symlinks) and verify outputs before declaring done.
---

# env-preflight Skill

## When to Use
1. **Before writing code or running builds** in any container, remote VM, CI worker, or unfamiliar directory.
2. **Before declaring a task finished** when outputs are consumed by another process, service account, cron job, or test harness.

## Step 1: Pre-Flight Reconnaissance (Run First)
Call the `preflight_scan` MCP tool (or run `env-preflight scan` via bash):
- If the report says **no OS anomalies detected**, proceed normally without wasting turns.
- If **CRITICAL** or **WARN** constraints appear, **translate every finding directly into code/script changes** — do not merely observe them and write greenhouse code anyway:
  - **`E4.rlimit_*` (soft < hard)**: Raise the soft limit toward the hard limit in your entrypoint (`ulimit` / `resource.setrlimit`) **and** keep I/O, FDs, memory, and stack lean. If hard-enforced (`soft == hard`), stream/chunk files, close FDs explicitly, and cap parallelism.
  - **`E4.cgroup_pids` / `E4.cgroup_memory`**: Bound thread/process pools (e.g., `OMP_NUM_THREADS=1`, single-process or bounded workers) and avoid loading full datasets into RAM.
  - **`E3.umask_restrictive` (`0077`/`0027`)**: Explicitly `chmod 0644` output files and `chmod 0755` every created parent directory so non-owner readers/services can traverse and read them.
  - **`E3.unwritable_home` / `E2.tmpdir_unwritable`**: Point `HOME`, `TMPDIR`, `XDG_CACHE_HOME`, `CARGO_HOME`, `GOPATH`, `MPLCONFIGDIR` to writable paths.
  - **`E2.cron_context` / `E2.minimal_path`**: Match the declared scheduled execution context (absolute binary/interpreter paths, explicit `cd`, explicit env/umask/ulimit handling).
  - **`E1.shell_noclobber`**: Use `>|`, `rm -f`, atomic `mv -f`, or `set +o noclobber` instead of bare `>` overwrites.
  - **`E1.dangling_symlinks` / `E1.case_insensitive_fs`**: Guard `stat`/walks against broken links (`lexists`, catch `FileNotFoundError`) and avoid case-only filename distinctions.

## Step 2: Pre-Finish Shadow Verification (Run Before Declaring Done)
Before calling `finish`, call `preflight_shadow_verify` (or run `env-preflight shadow`):
- Pass `--artifacts <paths...>` to verify every generated file and parent directory is readable (`o+r` / `o+rx`).
- Pass `--scripts <entry_scripts...>` to catch non-executable scripts or unsafe `>` redirection under `noclobber`.
- If a scheduled job or external caller invokes your command, pass `--cmd "<entrypoint>" --minimal-path --foreign-cwd` to ensure it succeeds outside your interactive shell.
