#!/bin/bash
# Headless AO pilot acceptance fixtures for issue #144 — local, Docker-based.
#
# Runs the infrastructure scenarios of the #144 acceptance list against a
# disposable container built from the minimal fixture image (every bundled CLI
# disabled except ao). The agent is a synthetic `fake-claude` binary and the
# dispatcher is an in-container driver script, so NOTHING here needs model,
# GitHub or Mac access. See docs/ao-headless-pilot.md ("Local acceptance
# fixtures") for the mapping to the issue's acceptance items.
#
# Usage:
#   ./tests/acceptance/ao_pilot_fixture.sh [--keep]
#     --keep  keep the container/volume on failure for inspection
#
# Build the fixture image first (host proxy args may be needed where direct
# GitHub access is unavailable):
#   docker build --network=host \
#     --build-arg HTTPS_PROXY=http://host.docker.internal:8118 \
#     --build-arg HTTP_PROXY=http://host.docker.internal:8118 \
#     --build-arg INSTALL_CLAUDE_CODE=false --build-arg INSTALL_CODEX=false \
#     --build-arg INSTALL_COPILOT=false --build-arg INSTALL_OPENCODE=false \
#     --build-arg INSTALL_DROID=false --build-arg INSTALL_HAPI=false \
#     --build-arg INSTALL_HERMES=false --build-arg INSTALL_CLOUDFLARED=false \
#     --build-arg INSTALL_CHISEL=false --build-arg INSTALL_CODEHELPER=false \
#     --build-arg INSTALL_AGY=false --build-arg INSTALL_AO=true \
#     -t clihost-ao-fixture .
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXTURES="$SCRIPT_DIR/fixtures"
IMAGE="${AO_FIXTURE_IMAGE:-clihost-ao-fixture}"
NAME="ao-fixture-$$"
VOL="ao-fixture-vol-$$"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

cleanup() {
  if [ "$KEEP" = "1" ]; then
    echo "KEEP: container '$NAME', volume '$VOL' left for inspection"
    return 0
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# CLI calls must see the daemon's run-file under the hapi home (the CLI reads
# the loopback port from $HOME/.ao/running.json).
ao_exec() { docker exec -u hapi -e HOME=/home/hapi "$NAME" ao "$@"; }
exec_hapi() { docker exec -u hapi -e HOME=/home/hapi "$NAME" "$@"; }

wait_daemon() { # seconds
  local i=0
  until ao_exec session ls >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -gt "${1:-90}" ] && return 1
    sleep 1
  done
}

daemon_pid() {
  docker exec "$NAME" grep -oE '"pid" *: *[0-9]+' /home/hapi/.ao/running.json \
    | grep -oE '[0-9]+' | head -1
}

assert_session_ids() { # id1,id2
  exec_hapi sh -c "ao session ls --include-terminated --json | python3 /tmp/count_sessions.py --expect-ids '$1'"
}

echo "== preflight =="
docker image inspect "$IMAGE" >/dev/null 2>&1 \
  || fail "image '$IMAGE' not built; see the docker build command in this file's header"
docker info >/dev/null 2>&1 || fail "docker is not running"

echo "== scenario prepare: container + project + synthetic agent =="
docker volume create "$VOL" >/dev/null
docker run -d --name "$NAME" \
  -e AO_DAEMON_ENABLED=true -e AO_PORT=3001 \
  -v "$VOL":/home/hapi \
  "$IMAGE" >/dev/null
wait_daemon 120 || { docker logs "$NAME" | tail -30; fail "daemon did not become ready"; }
pass "container up, ao daemon ready on loopback (started by entrypoint.sh)"

exec_hapi bash -c '
  git init -q -b main /home/hapi/pilot-project &&
  cd /home/hapi/pilot-project &&
  git config user.email fixture@example.com &&
  git config user.name fixture &&
  echo pilot > README.md && git add . && git commit -qm init
' || fail "pilot project repo setup failed"
ao_exec project add --path /home/hapi/pilot-project --id pilot >/dev/null \
  || fail "ao project add failed"
pass "pilot project registered"

chmod 755 "$FIXTURES/fake-claude" "$FIXTURES/driver.sh"
docker cp "$FIXTURES/fake-claude" "$NAME:/usr/local/bin/claude"
docker exec "$NAME" chmod 755 /usr/local/bin/claude
docker cp "$FIXTURES/count_sessions.py" "$NAME:/tmp/count_sessions.py"
pass "synthetic agent installed (/usr/local/bin/claude)"

echo "== scenario queue: two tasks, no client connection (Mac offline) =="
# docker exec -d returns immediately: the driver outlives the "client" the
# same way an orchestrator session outlives a disconnected Mac.
docker cp "$FIXTURES/driver.sh" "$NAME:/tmp/driver.sh"
docker exec -d -u hapi -e HOME=/home/hapi "$NAME" bash /tmp/driver.sh
pass "driver detached — zero client connections from here on"

i=0
until exec_hapi test -f /home/hapi/.hapi/fixture-driver-done; do
  i=$((i + 1))
  [ "$i" -gt 240 ] && { docker logs "$NAME" | tail -20; exec_hapi bash -c 'ls -la /home/hapi/.hapi/fixture-* 2>/dev/null; cat /home/hapi/.hapi/fixture-spawn-*.log 2>/dev/null'; fail "driver did not finish both tasks"; }
  sleep 1
done
pass "task A completed and task B started and completed (markers present)"

A_ID=$(exec_hapi cat /home/hapi/.hapi/fixture-a-id)
B_ID=$(exec_hapi cat /home/hapi/.hapi/fixture-b-id)
assert_session_ids "$A_ID,$B_ID"

# Order proof: A's completion marker predates B's start marker. A's marker is
# in A's worktree, B's start marker in B's own worktree.
A_END_MS=$(exec_hapi stat -c %Y "$(exec_hapi cat /home/hapi/.hapi/fixture-a-end-marker)")
B_START_MS=$(exec_hapi bash -c "stat -c %Y /home/hapi/.ao/data/worktrees/*/$B_ID/.fixture-start")
[ "$A_END_MS" -le "$B_START_MS" ] || fail "task B started before task A completed ($A_END_MS > $B_START_MS)"
pass "ordering proven: A end ($A_END_MS) <= B start ($B_START_MS)"

echo "== scenario restart: stop AO while the container stays up =="
PID=$(daemon_pid)
[ -n "$PID" ] || fail "could not read daemon pid from running.json"
docker exec "$NAME" kill -TERM "$PID"
i=0
while docker exec "$NAME" kill -0 "$PID" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 30 ] && fail "daemon did not exit after SIGTERM"
  sleep 1
done
pass "daemon stopped gracefully; container still up (sshd alive)"
docker exec "$NAME" pgrep -x sshd >/dev/null || fail "container sshd died with the daemon"

# Restart the daemon exactly the way the runbook documents (docs/ao-headless-pilot.md).
docker exec -d "$NAME" su hapi -c \
  'AO_PORT=3001 ao daemon >> /home/hapi/.hapi/ao-daemon.log 2>&1'
wait_daemon 90 || { docker logs "$NAME" | tail -20; fail "daemon did not come back"; }
pass "daemon restarted (same command as the runbook)"
assert_session_ids "$A_ID,$B_ID"
pass "Reconcile preserved session ids, no duplicate workers after restart"

echo "== scenario recreate: rebuild the container on the same volume =="
docker rm -f "$NAME" >/dev/null
docker run -d --name "$NAME" \
  -e AO_DAEMON_ENABLED=true -e AO_PORT=3001 \
  -v "$VOL":/home/hapi \
  "$IMAGE" >/dev/null
docker cp "$FIXTURES/count_sessions.py" "$NAME:/tmp/count_sessions.py"
wait_daemon 120 || { docker logs "$NAME" | tail -30; fail "daemon did not become ready after recreate"; }
pass "container recreated with its volume; daemon started by entrypoint"
assert_session_ids "$A_ID,$B_ID"
exec_hapi sh -c "test -f /home/hapi/.ao/data/worktrees/*/$A_ID/.fixture-end" \
  || fail "task A result marker lost across container recreation"
exec_hapi sh -c "test -f /home/hapi/.ao/data/worktrees/*/$B_ID/.fixture-end" \
  || fail "task B result marker lost across container recreation"
pass "session history and uncommitted worktree results survived recreation; no duplicate workers"

echo "== scenario reconnect: a fresh client sees the same history and ownership =="
RECONNECT_GET=$(ao_exec session get "$A_ID" --json)
printf '%s' "$RECONNECT_GET" | grep -q "$A_ID" \
  || fail "reconnected client's session get did not return session $A_ID: $RECONNECT_GET"
pass "reconnected client sees session $A_ID in the same history"
NEW_PID=$(daemon_pid)
[ -n "$NEW_PID" ] && [ "$NEW_PID" != "$PID" ] || fail "run-file ownership not refreshed (pid $NEW_PID)"
pass "same history, new daemon ownership (run-file pid $PID -> $NEW_PID)"

echo
echo "ALL FIXTURES PASSED (queue / restart / recreate / reconnect)"
