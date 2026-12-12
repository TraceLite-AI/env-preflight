#!/usr/bin/env bash
# Zero-dependency POSIX/bash fallback for env-preflight (works in minimal Alpine/Rust/Go containers without Python).
set -u

CWD="${1:-$PWD}"
USER_NAME="$(id -un 2>/dev/null || echo "$UID")"
USER_ID="$(id -u 2>/dev/null || echo "?")"
UMASK_VAL="$(umask 2>/dev/null || echo "?")"
OS_INFO="$(uname -srm 2>/dev/null || echo Linux)"

ANOMS=()
add_anom() { ANOMS+=("$1"); }

# E4: rlimits (soft vs hard)
check_ulimit() {
  local flag="$1" label="$2" thresh="$3" desc="$4"
  local s h
  s="$(ulimit -S"$flag" 2>/dev/null || echo unlimited)"
  h="$(ulimit -H"$flag" 2>/dev/null || echo unlimited)"
  if [ "$s" != "unlimited" ] && [[ "$s" =~ ^[0-9]+$ ]] && [ "$s" -lt "$thresh" ]; then
    if [ "$h" = "unlimited" ] || ([[ "$h" =~ ^[0-9]+$ ]] && [ "$h" -gt "$s" ]); then
      add_anom "- [CRITICAL][E4.rlimit_${label}] ulimit -S${flag}=${s} (hard=${h}): ${desc}
  Action: Raise soft cap inside entrypoint (\`ulimit -S${flag} unlimited\` or \`setrlimit\`) AND keep usage bounded."
    else
      add_anom "- [CRITICAL][E4.rlimit_${label}] ulimit -S${flag}=${s} (hard=${h}, fixed): ${desc}
  Action: Hard cap cannot be raised; stream/chunk I/O, close FDs, and bound memory/workers."
    fi
  fi
}
check_ulimit f fsize 131072 "File size limit (512B blocks) active."
check_ulimit n nofile 512 "Low open-FD limit active."
check_ulimit v as 2097152 "Virtual memory limit (KB) active."
check_ulimit s stack 4096 "Small stack limit (KB) active."

# E4: cgroups
if [ -r /sys/fs/cgroup/pids.max ]; then
  pm="$(cat /sys/fs/cgroup/pids.max 2>/dev/null)"
  if [[ "$pm" =~ ^[0-9]+$ ]] && [ "$pm" -le 128 ]; then
    add_anom "- [CRITICAL][E4.cgroup_pids] cgroup pids.max=${pm}.
  Action: Cap threads/workers well below ${pm} (OMP_NUM_THREADS=1)."
  fi
fi

# E1: noclobber
if [[ ":${SHELLOPTS:-}:" == *":noclobber:"* ]]; then
  add_anom "- [CRITICAL][E1.shell_noclobber] Bash noclobber active (SHELLOPTS=${SHELLOPTS}).
  Action: Use \`>|\`, \`rm -f\`, or \`set +o noclobber\` instead of bare \`>\`."
fi

# E2: TMPDIR / PYTHONSAFEPATH
TMP_USE="${TMPDIR:-/tmp}"
if [ ! -d "$TMP_USE" ] || [ ! -w "$TMP_USE" ]; then
  add_anom "- [CRITICAL][E2.tmpdir_unwritable] TMPDIR \`${TMP_USE}\` is NOT writable.
  Action: Export TMPDIR to a writable path before running compilers/tools."
fi
if [ -n "${PYTHONSAFEPATH:-}" ] && [ "${PYTHONSAFEPATH:-}" != "0" ]; then
  add_anom "- [WARN][E2.python_safepath] PYTHONSAFEPATH=${PYTHONSAFEPATH} omits CWD from sys.path.
  Action: Set PYTHONPATH or insert project dir into sys.path explicitly."
fi

# E3: HOME / umask / locale
if [ -n "${HOME:-}" ] && ([ ! -d "$HOME" ] || [ ! -w "$HOME" ]); then
  add_anom "- [CRITICAL][E3.unwritable_home] HOME \`${HOME}\` is NOT writable.
  Action: Redirect HOME, XDG_CACHE_HOME, CARGO_HOME, GOPATH, etc. to a writable dir."
fi
if [[ "$UMASK_VAL" =~ ^0?[0-7]{3}$ ]]; then
  # Check world-read bit (last octal digit has 4 bit set)
  last_digit="${UMASK_VAL: -1}"
  if [ "$((last_digit & 4))" -ne 0 ]; then
    add_anom "- [CRITICAL][E3.umask_restrictive] Restrictive umask \`${UMASK_VAL}\` blocks world-read/traverse.
  Action: Explicitly \`chmod 0644\` output files and \`chmod 0755\` created parent directories."
  fi
fi

# E2/E3/E4: /etc/cron.d/*
if [ -d /etc/cron.d ]; then
  for cf in /etc/cron.d/*; do
    [ -f "$cf" ] || continue
    bn="$(basename "$cf")"
    case "$bn" in .*|e2scrub_all|sysstat|anacron|php|certbot) continue ;; esac
    body="$(grep -v '^[[:space:]]*#' "$cf" 2>/dev/null | grep -v '^[[:space:]]*$' | head -n 6 | tr '\n' '|' | sed 's/|$//; s/|/ | /g')"
    [ -n "$body" ] || continue
    add_anom "- [CRITICAL][E2.cron_context] Scheduled job \`${cf}\`: ${body}
  Action: Match this exact cron context (absolute PATH, explicit CWD, umask/chmod, soft ulimit raise if soft < hard, writable HOME/TMPDIR, noclobber safety)."
  done
fi

# E1: dangling symlinks in CWD (bounded depth 3)
if command -v find >/dev/null 2>&1 && [ -d "$CWD" ]; then
  dang="$(find "$CWD" -maxdepth 3 -type l ! -exec test -e {} \; -print 2>/dev/null | head -n 5 | tr '\n' ',' | sed 's/,$//')"
  if [ -n "$dang" ]; then
    add_anom "- [WARN][E1.dangling_symlinks] Dangling symlink(s) in workspace: ${dang}
  Action: Guard stat/read/chmod against broken symlinks (lexists / unlink before recreate)."
  fi
fi

if [ "${#ANOMS[@]}" -eq 0 ]; then
  echo "[env-preflight] Host matches standard Linux greenhouse defaults (${USER_NAME} uid=${USER_ID} umask=${UMASK_VAL}, ${OS_INFO}). No OS anomalies detected."
else
  echo "[env-preflight] Detected ${#ANOMS[@]} non-default host constraint(s) (${USER_NAME} uid=${USER_ID} umask=${UMASK_VAL}):"
  for a in "${ANOMS[@]}"; do
    echo "$a"
  done
fi
