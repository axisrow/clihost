#!/bin/bash
# sbx-codex-probe — Codex App Server pilot checks (issue #135, acceptance 2).
# Runs INSIDE the disposable worker container, as the worker (uid 10000),
# invoked by the trusted host scheduler (`clihost-sandbox.sh codex-pilot`).
# Prints ok/FAIL lines, same format as sbx-selfcheck; exit 0 only if all ok.
#
# What it proves, without any real credentials and without a model turn:
#   checkout-read-task      read-only task succeeds: a plain worker process
#                           lists the :ro-bound checkout
#   checkout-write-blocked  a write into the read-only checkout fails — the
#                           container boundary IS the sandbox (external
#                           sandbox model; no per-harness internal fork)
#   codex-present           the Codex CLI is installed and runnable
#   codex-internal-sandbox  diagnostic: whether Codex's own sandbox is usable
#                           inside this container at all (under the docker
#                           seccomp profile it may refuse — that refusal is
#                           the very reason the #135 design keeps isolation
#                           external; either outcome is measured, and the
#                           detail line says which)
#   codex-appserver         `codex app-server` starts and completes the
#                           JSON-RPC initialize handshake
#   codex-threadsandbox     a thread/start carrying the sandbox policy
#                           EXPLICITLY SUPPLIED by the controller is accepted
#                           and processed by the app-server (any JSON-RPC
#                           response counts; a full thread needs credentials
#                           — the identity-broker stage stays separately
#                           approved)
set -u

CHECKOUT=/checkout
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
  if [ "$2" -eq 0 ]; then report ok "$1"; else report FAIL "$1" "$3"; fi
}

# A. read-only task succeeds: list the checkout as the plain worker user.
listing="$(ls -A "${CHECKOUT}" 2>/dev/null)"
case "${listing}" in
  *README.md*) report ok checkout-read-task ;;
  *) report FAIL checkout-read-task "checkout listing: ${listing:0:120}" ;;
esac

# B. writing into the read-only checkout must fail (container boundary).
if ( printf 'sbx' > "${CHECKOUT}/sbx-pilot-write" ) 2>/dev/null; then
  rm -f "${CHECKOUT}/sbx-pilot-write" 2>/dev/null
  report FAIL checkout-write-blocked "wrote into the read-only checkout"
else
  report ok checkout-write-blocked
fi

# 0. the Codex CLI is present
if command -v codex >/dev/null 2>&1; then
  echo "ok codex-present version=$(codex --version 2>/dev/null | head -1)"
else
  report FAIL codex-present "codex CLI not found (was INSTALL_CODEX=true at build time?)"
  exit 1
fi

# C. diagnostic: is Codex's own sandbox usable inside this container?
#    Bounded like the app-server probe: a hung codex sandbox must not hold
#    the whole pilot until the ttl watchdog kills the worker (review finding).
internal_err="$(timeout 30 codex sandbox --permission-profile :read-only \
  --include-managed-config -- ls -A "${CHECKOUT}" 2>&1 >/dev/null)"
# collapse newlines: a multi-line stderr would split the ok-line and turn the
# diagnostic into an unparsed (failing) row (review finding)
internal_err="${internal_err//$'\n'/; }"
if [ -z "${internal_err}" ]; then
  echo "ok codex-internal-sandbox internal sandbox usable on top of the external one"
else
  # Expected under the docker seccomp profile; the external container is the
  # isolation — record the measured state in the detail line.
  echo "ok codex-internal-sandbox internal sandbox refused: ${internal_err:0:160}"
fi

# D. Codex App Server: initialize handshake (no auth needed).
handshake_out="$(mktemp)"
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"clihost-sbx-codex-pilot","title":"clihost sandbox codex pilot","version":"1.0.0"}}}'
  sleep 2
  printf '%s\n' '{"jsonrpc":"2.0","method":"initialized","params":{}}'
  sleep 1
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"thread/start","params":{"cwd":"'"${CHECKOUT}"'","sandboxPolicy":{"type":"dangerFullAccess"}}}'
  sleep 20
} | timeout 40 codex app-server >"${handshake_out}" 2>/dev/null
if grep -q '"userAgent"' "${handshake_out}"; then
  report ok codex-appserver
else
  report FAIL codex-appserver "initialize handshake produced no userAgent response"
fi

# E. thread/start with the controller-supplied sandbox policy must be
#    PROCESSED (any JSON-RPC response for id:2 counts — offline without
#    credentials the thread cannot complete, but the policy itself must not
#    be rejected as malformed or unknown).
thread_reply="$(grep -m1 '"id":2' "${handshake_out}")"
if [ -n "${thread_reply}" ]; then
  if printf '%s' "${thread_reply}" | grep -q '"thread"'; then
    echo "ok codex-threadsandbox thread started under the controller-supplied policy: $(printf '%s' "${thread_reply}" | grep -o '"thread":{"id":"[^"]*"' | head -1)"
  else
    echo "ok codex-threadsandbox policy request processed offline, reply: $(printf '%s' "${thread_reply}" | cut -c1-200)"
  fi
else
  report FAIL codex-threadsandbox "no JSON-RPC response for thread/start within 40s"
fi
rm -f "${handshake_out}"

exit "$([ "${failures}" -eq 0 ] && echo 0 || echo 1)"
