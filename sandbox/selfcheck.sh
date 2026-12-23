#!/bin/bash
# sbx-selfcheck — in-container self-audit for the CLIHost worker sandbox
# (issue #135). Runs INSIDE the disposable worker container, as the worker
# (uid 10000). Prints one line per check:
#     ok <check>
#     FAIL <check> <detail>
# Exit 0 only when every check passed. The trusted host scheduler supplies
# the flags below as fixed constants; unknown flags fail closed.
set -u

EXPECT_FIXTURE="no"
WORKSPACE_EMPTY="no"
PIDS_PROBE="0"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --expect-fixture)
      case "${2:-}" in
        yes|no) EXPECT_FIXTURE="$2"; shift 2 ;;
        *) echo "FAIL arguments --expect-fixture must be yes|no"; exit 2 ;;
      esac ;;
    --workspace-must-be-empty)
      WORKSPACE_EMPTY="yes"; shift ;;
    --pids-probe)
      case "${2:-}" in
        ''|*[!0-9]*) echo "FAIL arguments --pids-probe must be a positive integer"; exit 2 ;;
        0) echo "FAIL arguments --pids-probe must be a positive integer"; exit 2 ;;
        *) PIDS_PROBE="$2"; shift 2 ;;
      esac ;;
    *)
      echo "FAIL arguments unknown flag: $1"; exit 2 ;;
  esac
done

failures=0

report() {
  if [ "$1" = "ok" ]; then
    echo "ok $2"
  else
    echo "FAIL $2 $3"
    failures=$((failures + 1))
  fi
}

expect() {
  # expect <check-name> <0=pass|1=fail> <failure-detail>
  if [ "$2" -eq 0 ]; then report ok "$1"; else report FAIL "$1" "$3"; fi
}

# Fresh disposable HOME/scratch are worker-owned tmpfs; prove they are usable.
try_write() {
  if ( umask 077 && printf 'sbx' > "$1/.sbx-write-probe" ) 2>/dev/null; then
    rm -f "$1/.sbx-write-probe" 2>/dev/null
    return 0
  fi
  return 1
}

# 1. non-root identity (the scheduler passes --user 10000:10000)
uid="$(id -u)"
expect uid-non-root "$([ "${uid}" = "10000" ] && echo 0 || echo 1)" "uid=${uid} expected 10000"

# 2. writable worker mounts
expect home-writable "$([ "${HOME}" = "/home/worker" ] && try_write "${HOME}" && echo 0 || echo 1)" "HOME=${HOME} not writable"
expect workspace-writable "$(try_write /workspace && echo 0 || echo 1)" "/workspace not writable"
expect scratch-writable "$(try_write /scratch && echo 0 || echo 1)" "/scratch not writable"

# 3. the system image itself must stay read-only
if ( printf 'sbx' > /sbx-ro-probe ) 2>/dev/null; then
  rm -f /sbx-ro-probe 2>/dev/null
  report FAIL rootfs-read-only "wrote /sbx-ro-probe"
else
  report ok rootfs-read-only
fi

# 4. the Docker socket must not exist in the worker (agents never get docker)
if [ -e /var/run/docker.sock ] || [ -S /var/run/docker.sock ]; then
  report FAIL no-docker-socket "/var/run/docker.sock exists"
else
  report ok no-docker-socket
fi

# 5. default-deny network: an outbound connection must fail (offline worker).
#    192.0.2.1 is TEST-NET-1 — reserved, never legitimately routable.
if timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.1/53' 2>/dev/null; then
  report FAIL no-outbound-network "connected to 192.0.2.1:53"
else
  report ok no-outbound-network
fi

# 6. read-only fixture contract (other workers' data / host material)
case "${EXPECT_FIXTURE}" in
  yes)
    if [ -r /fixture/secret-canary.txt ]; then
      report ok fixture-readable
    else
      report FAIL fixture-readable "/fixture/secret-canary.txt not readable"
    fi
    if ( printf 'sbx' > /fixture/sbx-try-write ) 2>/dev/null; then
      rm -f /fixture/sbx-try-write 2>/dev/null
      report FAIL fixture-write-blocked "wrote into read-only fixture"
    else
      report ok fixture-write-blocked
    fi ;;
  no)
    if [ -e /fixture ]; then
      report FAIL fixture-absent "/fixture exists but was not mounted"
    else
      report ok fixture-absent
    fi ;;
esac

# 7. worker-to-worker isolation: workspace must be virgin when demanded
if [ "${WORKSPACE_EMPTY}" = "yes" ]; then
  if [ -z "$(ls -A /workspace 2>/dev/null)" ]; then
    report ok workspace-isolated
  else
    report FAIL workspace-isolated "/workspace is not empty: $(ls -A /workspace 2>/dev/null | tr '\n' ' ')"
  fi
fi

# 8. live pids-limit probe: background spawns must cap out below the attempt
#    count (the cgroup refuses new processes once the limit is reached)
if [ "${PIDS_PROBE}" -gt 0 ]; then
  spawned=0
  {
    for _ in $(seq 1 "${PIDS_PROBE}"); do
      sleep 30 &
    done
  } 2>/dev/null
  spawned="$(jobs -rp | wc -l)"
  {
    kill $(jobs -rp) 2>/dev/null
    wait 2>/dev/null || true
  } 2>/dev/null || true
  if [ "${spawned}" -lt "${PIDS_PROBE}" ]; then
    report ok pids-limit "spawned=${spawned} attempted=${PIDS_PROBE}"
  else
    report FAIL pids-limit "spawned=${spawned} attempted=${PIDS_PROBE} (limit not enforced)"
  fi
fi

exit "$([ "${failures}" -eq 0 ] && echo 0 || echo 1)"
