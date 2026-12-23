#!/bin/bash
# Synthetic dispatch driver for the headless AO pilot fixtures (issue #144).
# Plays the role the orchestrator agent session plays in the real pilot: it
# spawns task A, waits for A to complete, then spawns task B and waits for B.
# Runs detached inside the container, so once `docker exec` returns there are
# NO client connections to the daemon — the Mac-offline condition.
set -euo pipefail
export HOME=/home/hapi AO_PORT="${AO_PORT:-3001}"
export PATH="/usr/local/bin:/usr/bin:/bin"
LOG=/home/hapi/.hapi
# The workspace managed root: every session worktree lives somewhere under it
# (the daemon resolves the per-project layout; the fixture only needs the
# completion marker, so search the whole root on a pristine volume).
WT=/home/hapi/.ao/data/worktrees
TIMEOUT="${AO_FIXTURE_TIMEOUT:-180}"

wait_marker() { # ref_file out_file
  local i=0 found
  while :; do
    found=$(find "$WT" -name .fixture-end -newer "$1" 2>/dev/null | head -1 || true)
    if [ -n "$found" ]; then printf '%s\n' "$found" > "$2"; return 0; fi
    i=$((i + 1))
    [ "$i" -gt "$TIMEOUT" ] && { echo "timeout waiting for $2" >&2; return 1; }
    sleep 1
  done
}

spawn_task() { # name log_prefix id_file
  local out id
  out=$(ao spawn --project pilot --harness claude-code --prompt "fixture task $1" 2>&1)
  printf '%s\n' "$out" > "$LOG/fixture-spawn-$1.log"
  id=$(printf '%s\n' "$out" | sed -n 's/^spawned session \([^ ]*\).*/\1/p')
  if [ -z "$id" ]; then
    echo "could not parse session id from spawn output" >&2
    printf '%s\n' "$out" >&2
    return 1
  fi
  printf '%s' "$id" > "$LOG/fixture-$1-id"
}

rm -f "$LOG"/fixture-* 2>/dev/null || true

# --- task A -------------------------------------------------------------
touch "$LOG/fixture-a-ref"
spawn_task a
printf 'spawned A: %s\n' "$(cat "$LOG/fixture-a-id")"
wait_marker "$LOG/fixture-a-ref" "$LOG/fixture-a-end-marker"
printf 'A completed: %s\n' "$(cat "$LOG/fixture-a-end-marker")"

# --- task B (starts only after A completed) -----------------------------
touch "$LOG/fixture-b-ref"
spawn_task b
printf 'spawned B: %s\n' "$(cat "$LOG/fixture-b-id")"
wait_marker "$LOG/fixture-b-ref" "$LOG/fixture-b-end-marker"
printf 'B completed: %s\n' "$(cat "$LOG/fixture-b-end-marker")"

echo DRIVER_DONE > "$LOG/fixture-driver-done"
