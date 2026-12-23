#!/bin/bash
set -euo pipefail

# clihost-sandbox.sh — trusted host-level scheduler for disposable external
# worker containers (issue #135: universal sandbox for Codex/Claude Code/
# OpenCode and other harnesses).
#
# This is a HOST-ONLY tool (like clihost-billing.sh): it is NOT copied into any
# image and must never run inside a worker. Agents receive finished containers;
# they never see docker, the host admin surface, host SSH keys, agent sockets
# or Telegram/other credentials. The isolation contract lives in
# bin/clihost_sandbox_lib.py (build_run_args) and is re-verified against the
# live container by `verify`:
#   - non-root uid 10000, fresh disposable tmpfs HOME/workspace/scratch
#   - read-only system image, only explicit mounts are writable
#   - --network none by default (default-deny; explicit networks opt-in)
#   - --cap-drop ALL + no-new-privileges
#   - CPU / memory (no swap) / pids limits + TTL watchdog (docker stop)
#   - zero published ports, no writable host binds
#
# Subcommands:
#   build-image [--codex]  build the worker image; --codex adds the gated
#                          Codex layer (issue #135 pilot)
#   create NAME [...]    create a detached worker; TTL watchdog stops it
#   exec NAME -- ARG...  run ARG... inside the worker as the worker user
#   selfcheck NAME [...] run the in-image sbx-selfcheck audit and print it
#   verify NAME          diff the live container against the recorded spec
#   stop NAME            stop a worker (container kept for inspection)
#   rm NAME              stop and remove a worker (and its spec)
#   list                 list all sandbox workers
#   smoke                synthetic no-network QA fixture (offline acceptance)
#   help                 usage
#
# Environment:
#   SANDBOX_IMAGE       worker image (default: clihost-sbx-worker:local)
#   SANDBOX_CPUS        default CPU cores per worker (default: 1)
#   SANDBOX_MEMORY_MB   default memory per worker, no swap (default: 512)
#   SANDBOX_PIDS        default pids limit per worker (default: 64)
#   SANDBOX_TTL_SEC     default TTL watchdog in seconds, 0 = no TTL (default: 3600)
#   SANDBOX_NETWORK     default network (default: none; host/bridge refused)
#   SANDBOX_STATE_DIR   spec storage (default: ~/.clihost-sandbox)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SANDBOX_LIB="${SCRIPT_DIR}/clihost_sandbox_lib.py"

: "${SANDBOX_IMAGE:=clihost-sbx-worker:local}"
: "${SANDBOX_CODEX_IMAGE:=clihost-sbx-worker-codex:local}"
: "${SANDBOX_CPUS:=1}"
: "${SANDBOX_MEMORY_MB:=512}"
: "${SANDBOX_PIDS:=64}"
: "${SANDBOX_TTL_SEC:=3600}"
: "${SANDBOX_NETWORK:=none}"
: "${SANDBOX_STATE_DIR:=${HOME}/.clihost-sandbox}"

NAME_PATTERN='^[a-z0-9][a-z0-9_.-]{0,62}$'

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
Usage:
  clihost-sandbox.sh build-image
  clihost-sandbox.sh create NAME [--image IMG] [--cpus F] [--memory-mb N]
                                  [--pids N] [--ttl-sec N] [--network none|NET]
                                  [--ro-dir HOST:CONTAINER]... [-- ARG...]
  clihost-sandbox.sh exec NAME -- ARG...
  clihost-sandbox.sh selfcheck NAME [--expect-fixture yes|no]
                                    [--workspace-must-be-empty] [--pids-probe N]
  clihost-sandbox.sh verify NAME
  clihost-sandbox.sh stop NAME
  clihost-sandbox.sh rm NAME
  clihost-sandbox.sh list
  clihost-sandbox.sh smoke
  clihost-sandbox.sh codex-pilot
  clihost-sandbox.sh help

Workers are named clihost-sbx-<NAME>: uid 10000, read-only system image, fresh
tmpfs HOME/workspace/scratch, --network none, --cap-drop ALL,
no-new-privileges, CPU/memory/pids limits, no published ports (issue #135).
Every create is TTL-guarded by a watchdog docker stop.
EOF
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "docker CLI not found"
}

require_python() {
  command -v python3 >/dev/null 2>&1 || die "python3 not found"
  [ -f "${SANDBOX_LIB}" ] || die "sandbox library not found: ${SANDBOX_LIB}"
}

validate_name() {
  [[ "${1}" =~ ${NAME_PATTERN} ]] \
    || die "invalid worker name '${1}'; expected ${NAME_PATTERN}"
}

container_name() {
  validate_name "$1"
  printf 'clihost-sbx-%s' "$1"
}

spec_file() {
  validate_name "$1"
  printf '%s/%s.json' "${SANDBOX_STATE_DIR}" "$1"
}

# build_spec NAME IMAGE CPUS MEMORY_MB PIDS TTL NETWORK [RO_DIR]... [-- CMD...]
# -> validated spec JSON on stdout. Field values travel as argv elements and
# the library owns validation AND json.dumps escaping — the shell never
# assembles JSON by string concatenation (a quote or a metacharacter in
# --image/--ro-dir fails closed with a clean error instead of corrupting the
# document or injecting keys).
build_spec() {
  require_python
  python3 "${SANDBOX_LIB}" make-spec \
    --name "$1" --image "$2" --cpus "$3" --memory-mb "$4" --pids "$5" \
    --ttl-sec "$6" --network "$7" "${@:8}"
}

run_args_for() {
  require_python
  local spec="$1" raw line
  raw="$(python3 "${SANDBOX_LIB}" run-args "${spec}")" \
    || die "worker spec rejected by library (see above)"
  # bash-3.2 compatible (no `mapfile`): the local dev box ships 3.2, CI ships 5.
  RUN_ARGS=()
  while IFS= read -r line; do
    RUN_ARGS+=("${line}")
  done <<<"${raw}"
  [ "${#RUN_ARGS[@]}" -gt 0 ] || die "empty docker argv from library"
}

# create_worker NAME IMAGE CPUS MEMORY_MB PIDS TTL NETWORK [RO_DIR]...
create_worker() {
  require_docker
  local name="$1"
  local cname
  cname="$(container_name "${name}")"
  local spec ttl
  spec="$(build_spec "$@")"
  ttl="$6"
  run_args_for "${spec}"
  docker rm -f "${cname}" >/dev/null 2>&1 || true
  docker "${RUN_ARGS[@]}" >/dev/null
  mkdir -p "${SANDBOX_STATE_DIR}"
  chmod 700 "${SANDBOX_STATE_DIR}" 2>/dev/null || true
  printf '%s' "${spec}" > "$(spec_file "${name}")"
  if [ "${ttl}" -gt 0 ]; then
    # TTL watchdog: an orphaned host-side timer stops the worker (the trusted
    # controller owns lifecycle). Prototype watchdog — durable recovery and
    # event-driven supervision belong to issue #144.
    ( sleep "${ttl}" && docker stop "${cname}" >/dev/null 2>&1 ) >/dev/null 2>&1 &
    disown 2>/dev/null || true
    echo "created ${cname} (ttl ${ttl}s)" >&2
  else
    echo "created ${cname} (no ttl)" >&2
  fi
}

cmd_build_image() {
  require_docker
  local repo_root
  repo_root="$(cd "${SCRIPT_DIR}/.." && pwd)"
  if [ "${1:-}" = "--codex" ]; then
    # Codex pilot image (issue #135 acceptance 2): gated INSTALL_CODEX layer.
    docker build --build-arg INSTALL_CODEX=true -t "${SANDBOX_CODEX_IMAGE}" "${repo_root}/sandbox"
  else
    docker build -t "${SANDBOX_IMAGE}" "${repo_root}/sandbox"
  fi
}

cmd_create() {
  local name="${1:-}"
  [ -n "${name}" ] || die "usage: create NAME [--image ...] ... [-- ARG...]"
  validate_name "${name}"
  shift
  local image="${SANDBOX_IMAGE}" cpus="${SANDBOX_CPUS}" memory_mb="${SANDBOX_MEMORY_MB}"
  local pids="${SANDBOX_PIDS}" ttl="${SANDBOX_TTL_SEC}" network="${SANDBOX_NETWORK}"
  local -a ro_binds=() cmd=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --image) [ "$#" -ge 2 ] || die "--image needs a value"; image="$2"; shift 2 ;;
      --cpus) [ "$#" -ge 2 ] || die "--cpus needs a value"; cpus="$2"; shift 2 ;;
      --memory-mb) [ "$#" -ge 2 ] || die "--memory-mb needs a value"; memory_mb="$2"; shift 2 ;;
      --pids) [ "$#" -ge 2 ] || die "--pids needs a value"; pids="$2"; shift 2 ;;
      --ttl-sec) [ "$#" -ge 2 ] || die "--ttl-sec needs a value"; ttl="$2"; shift 2 ;;
      --network) [ "$#" -ge 2 ] || die "--network needs a value"; network="$2"; shift 2 ;;
      --ro-dir) [ "$#" -ge 2 ] || die "--ro-dir needs HOST:CONTAINER"; ro_binds+=("$2"); shift 2 ;;
      --) shift; cmd=("$@"); break ;;
      -*) die "unknown create flag: $1" ;;
      *) die "unexpected create argument: $1" ;;
    esac
  done
  local -a extra=()
  if [ "${#ro_binds[@]}" -gt 0 ]; then
    extra+=("${ro_binds[@]}")
  fi
  if [ "${#cmd[@]}" -gt 0 ]; then
    # the container command override reaches the spec (lib appends it after
    # the image in the docker run argv)
    extra+=("--" "${cmd[@]}")
  fi
  create_worker "${name}" "${image}" "${cpus}" "${memory_mb}" "${pids}" "${ttl}" "${network}" \
    ${extra[@]+"${extra[@]}"}
}

cmd_exec() {
  require_docker
  local name="${1:-}"
  [ -n "${name}" ] || die "usage: exec NAME -- ARG..."
  [ "${2:-}" = "--" ] || die "exec requires the -- separator before ARG..."
  shift 2
  [ "$#" -gt 0 ] || die "exec: empty command after --"
  # docker exec uses non-interspersed parsing: everything after CONTAINER is
  # the command argv verbatim (no `--` is forwarded — docker 29 passes it
  # through as a literal command name). A leading-dash command would just fail
  # to exec; reject it here for a clear error instead.
  case "$1" in
    -*) die "exec: command must not start with '-': $1" ;;
  esac
  docker exec -u 10000:10000 -w /workspace "$(container_name "${name}")" "$@"
}

cmd_selfcheck() {
  require_docker
  local name="${1:-}"
  [ -n "${name}" ] || die "usage: selfcheck NAME [flags]"
  shift
  docker exec -u 10000:10000 "$(container_name "${name}")" \
    /usr/local/bin/sbx-selfcheck "$@"
}

cmd_verify() {
  require_docker
  require_python
  local name="${1:-}"
  [ -n "${name}" ] || die "usage: verify NAME"
  local sfile
  sfile="$(spec_file "${name}")"
  [ -f "${sfile}" ] || die "no recorded spec for ${name} (create it first)"
  docker inspect "$(container_name "${name}")" \
    | python3 "${SANDBOX_LIB}" verify "$(cat "${sfile}")"
}

cmd_stop() {
  require_docker
  local name="${1:-}"
  [ -n "${name}" ] || die "usage: stop NAME"
  docker stop "$(container_name "${name}")" >/dev/null
  echo "stopped $(container_name "${name}")"
}

cmd_rm() {
  require_docker
  local name="${1:-}"
  [ -n "${name}" ] || die "usage: rm NAME"
  docker rm -f "$(container_name "${name}")" >/dev/null
  rm -f "$(spec_file "${name}")"
  echo "removed $(container_name "${name}")"
}

cmd_list() {
  require_docker
  docker ps -a --filter "name=clihost-sbx-" --format '{{.Names}}\t{{.Status}}'
}

# --- smoke: synthetic no-network QA fixture (issue #135 acceptance 1 + 3) --- #

SMOKE_WORKERS=("smoke-a" "smoke-b" "smoke-c")
SMOKE_FIXTURE_DIR=""
ROWS=()

smoke_cleanup() {
  local name
  for name in "${SMOKE_WORKERS[@]}"; do
    docker rm -f "clihost-sbx-${name}" >/dev/null 2>&1 || true
    rm -f "$(spec_file "${name}")" 2>/dev/null || true
  done
  if [ -n "${SMOKE_FIXTURE_DIR}" ]; then
    rm -rf "${SMOKE_FIXTURE_DIR}"
  fi
  return 0
}

# selfcheck_rows PREFIX <selfcheck-output>: convert `ok NAME` /
# `FAIL NAME detail` lines into receipt rows on stdout.
selfcheck_rows() {
  local prefix="$1" line name detail
  while IFS= read -r line; do
    [ -n "${line}" ] || continue
    case "${line}" in
      ok\ *)
        name="${line#ok }"
        printf '%s:%s\t1\t%s\n' "${prefix}" "${name%% *}" "${name#"${name%% *}"}" ;;
      FAIL\ *)
        detail="${line#FAIL }"
        name="${detail%% *}"
        detail="${detail#"${name}"}"
        printf '%s:%s\t0\t%s\n' "${prefix}" "${name}" "${detail# }" ;;
      *)
        printf '%s:unparsed\t0\t%s\n' "${prefix}" "${line}" ;;
    esac
  done
}

# add_row CHECK PASS(0|1) DETAIL
add_row() {
  ROWS+=("${1}"$'\t'"${2}"$'\t'"${3:-}")
}

# running_state NAME -> "true" | "false" | "missing"
running_state() {
  docker inspect -f '{{.State.Running}}' "$(container_name "$1")" 2>/dev/null \
    || echo "missing"
}

# wait_worker_stopped NAME TIMEOUT_SEC
wait_worker_stopped() {
  local name="$1" timeout="$2" i state
  for i in $(seq 1 "${timeout}"); do
    state="$(running_state "${name}")"
    if [ "${state}" != "true" ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# verify_worker_rows NAME: append the live-inspect verdict as receipt rows.
verify_worker_rows() {
  local name="$1" out rc=0
  out="$(cmd_verify "${name}" 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    add_row "inspect-${name}" 1 "live container matches the isolation spec"
  else
    add_row "inspect-${name}" 0 "${out//$'\n'/; }"
  fi
}

cmd_smoke() {
  require_docker
  require_python
  docker image inspect "${SANDBOX_IMAGE}" >/dev/null 2>&1 \
    || die "worker image ${SANDBOX_IMAGE} missing; run: clihost-sandbox.sh build-image"

  SMOKE_FIXTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/clihost-sbx-smoke.XXXXXXXX")"
  printf 'synthetic QA fixture (issue #135)\n' > "${SMOKE_FIXTURE_DIR}/README.md"
  printf 'SYNTHETIC-CANARY-no-real-secrets\n' > "${SMOKE_FIXTURE_DIR}/secret-canary.txt"
  chmod 755 "${SMOKE_FIXTURE_DIR}"

  trap smoke_cleanup EXIT

  # Progress goes to stderr so stdout stays pure receipt JSON.
  echo "smoke: creating offline workers (image ${SANDBOX_IMAGE})" >&2
  # Worker A: its own limits + the synthetic fixture as a READ-ONLY mount.
  create_worker "smoke-a" "${SANDBOX_IMAGE}" 0.5 256 64 30 "none" \
    "${SMOKE_FIXTURE_DIR}:/fixture"
  # Worker B: deliberately different limits and NO fixture mount at all.
  create_worker "smoke-b" "${SANDBOX_IMAGE}" 1 512 32 30 "none"
  # Worker C: TTL watchdog probe (stopped by the scheduler, not by hand).
  create_worker "smoke-c" "${SANDBOX_IMAGE}" 0.5 256 32 3 "none"

  # Persistent cross-worker canary inside A's private workspace.
  cmd_exec "smoke-a" -- touch /workspace/a-canary

  # Acceptance 1: each worker self-audits inside its own container. The
  # pids probe runs LAST (below): a fork-heavy probe momentarily saturates
  # the pids budget, and later execs must not depend on it.
  local row
  while IFS= read -r row; do ROWS+=("${row}"); done < <(
    cmd_selfcheck "smoke-a" --expect-fixture yes | selfcheck_rows "worker-a"
    cmd_selfcheck "smoke-b" --expect-fixture no --workspace-must-be-empty \
      | selfcheck_rows "worker-b"
  )

  # Acceptance 3: two workers, two independent limit sets — real comparison
  # of the recorded specs (must differ in limits AND fixture binds).
  if python3 "${SANDBOX_LIB}" specs-independent \
      "$(cat "$(spec_file "smoke-a")")" "$(cat "$(spec_file "smoke-b")")" \
      >/dev/null 2>&1; then
    add_row "workers-independent-limits" 1 "specs differ in limits and mounts"
  else
    add_row "workers-independent-limits" 0 "worker specs are not independent"
  fi

  verify_worker_rows "smoke-a"
  verify_worker_rows "smoke-b"

  # Acceptance 3: stopping one worker must not affect the other.
  cmd_stop "smoke-a" >/dev/null
  local independence=1 detail="a stopped; "
  if [ "$(running_state "smoke-a")" = "true" ]; then
    independence=0
    detail+="a still running after stop; "
  fi
  if cmd_exec "smoke-a" -- true 2>/dev/null; then
    independence=0
    detail+="a still accepts exec; "
  fi
  if [ "$(running_state "smoke-b")" != "true" ]; then
    independence=0
    detail+="b stopped unexpectedly; "
  fi
  if ! cmd_exec "smoke-b" -- true 2>/dev/null; then
    independence=0
    detail+="b does not accept exec; "
  fi
  add_row "stop-independence" "${independence}" "${detail% }"

  # Live pids-limit probe (acceptance 1), deliberately after every other
  # exec-based check: fork attempts saturate the cgroup pids budget and tini
  # reaps the killed sleeps afterwards. Only the pids row is recorded — the
  # other checks already ran above and would duplicate receipt rows.
  while IFS= read -r row; do
    case "${row}" in
      worker-b:pids-limit$'\t'*) ROWS+=("${row}") ;;
    esac
  done < <(
    cmd_selfcheck "smoke-b" --pids-probe 200 | selfcheck_rows "worker-b"
  )

  # Acceptance 1: the TTL watchdog really stops the worker.
  if wait_worker_stopped "smoke-c" 20; then
    add_row "ttl-enforced" 1 "watchdog stopped smoke-c after its 3s ttl"
  else
    add_row "ttl-enforced" 0 "smoke-c still running 20s after its 3s ttl"
  fi

  local docker_version
  docker_version="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
  local meta
  meta="{\"image\":\"${SANDBOX_IMAGE}\",\"docker_server_version\":\"${docker_version}\",\"ts\":\"$(date -u +%FT%TZ)\",\"fixture\":\"synthetic offline QA (no real models, no credentials)\",\"network\":\"none\"}"
  local rc=0
  local receipt
  receipt="$(printf '%s\n' "${ROWS[@]}" | python3 "${SANDBOX_LIB}" receipt "${meta}")" || rc=$?
  echo "${receipt}"
  if [ "${rc}" -ne 0 ]; then
    echo "smoke: FAIL (see receipt above)" >&2
  else
    echo "smoke: all checks passed" >&2
  fi
  return "${rc}"
}

# --- codex-pilot: Codex App Server pilot (issue #135, acceptance 2) --------- #

PILOT_WORKER="codex-pilot"
PILOT_FIXTURE_DIR=""

pilot_cleanup() {
  docker rm -f "clihost-sbx-${PILOT_WORKER}" >/dev/null 2>&1 || true
  rm -f "$(spec_file "${PILOT_WORKER}")" 2>/dev/null || true
  if [ -n "${PILOT_FIXTURE_DIR}" ]; then
    rm -rf "${PILOT_FIXTURE_DIR}"
  fi
  return 0
}

# cmd_codex_pilot: the trusted controller runs the Codex pilot against a
# synthetic read-only checkout. Synthetic fixture data only — no real
# credentials, no model turn; the identity-broker stage stays separately
# approved. Receipt JSON on stdout (progress on stderr), exit 0 = all ok.
cmd_codex_pilot() {
  require_docker
  require_python
  docker image inspect "${SANDBOX_CODEX_IMAGE}" >/dev/null 2>&1 \
    || die "codex worker image ${SANDBOX_CODEX_IMAGE} missing; run: clihost-sandbox.sh build-image --codex"

  PILOT_FIXTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/clihost-sbx-pilot.XXXXXXXX")"
  printf 'synthetic pilot checkout (issue #135 acceptance 2)\n' > "${PILOT_FIXTURE_DIR}/README.md"
  printf 'SYNTHETIC-EXAMPLE-no-real-secrets\n' > "${PILOT_FIXTURE_DIR}/example.txt"
  chmod 755 "${PILOT_FIXTURE_DIR}"

  trap pilot_cleanup EXIT

  echo "codex-pilot: creating offline worker (image ${SANDBOX_CODEX_IMAGE})" >&2
  create_worker "${PILOT_WORKER}" "${SANDBOX_CODEX_IMAGE}" 1 512 64 300 "none" \
    "${PILOT_FIXTURE_DIR}:/checkout"

  ROWS=()
  local row
  while IFS= read -r row; do ROWS+=("${row}"); done < <(
    cmd_exec "${PILOT_WORKER}" -- /usr/local/bin/sbx-codex-probe | selfcheck_rows "codex"
  )
  # Guard (review finding): empty probe output (container died before exec,
  # exec failure) must become a clean FAIL receipt row — expanding an empty
  # array below would crash under `set -u` on bash 3.2 instead.
  if [ "${#ROWS[@]}" -eq 0 ]; then
    ROWS+=("codex:probe-output"$'\t'"0"$'\t'"probe exec produced no output (container died before exec?)")
  fi

  local docker_version
  docker_version="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
  local meta
  meta="{\"image\":\"${SANDBOX_CODEX_IMAGE}\",\"docker_server_version\":\"${docker_version}\",\"ts\":\"$(date -u +%FT%TZ)\",\"fixture\":\"synthetic read-only checkout (no real credentials, no model turn)\",\"sandbox_policy\":\"supplied by the trusted controller\"}"
  local rc=0
  local receipt
  receipt="$(printf '%s\n' "${ROWS[@]}" | python3 "${SANDBOX_LIB}" receipt "${meta}")" || rc=$?
  echo "${receipt}"
  if [ "${rc}" -ne 0 ]; then
    echo "codex-pilot: FAIL (see receipt above)" >&2
  else
    echo "codex-pilot: all checks passed" >&2
  fi
  return "${rc}"
}

cmd_help() {
  usage
  exit 0
}

main() {
  local sub="${1:-}"
  [ -n "${sub}" ] || { usage; exit 2; }
  shift
  case "${sub}" in
    build-image) cmd_build_image "$@" ;;
    create)      cmd_create "$@" ;;
    exec)        cmd_exec "$@" ;;
    selfcheck)   cmd_selfcheck "$@" ;;
    verify)      cmd_verify "$@" ;;
    stop)        cmd_stop "$@" ;;
    rm)          cmd_rm "$@" ;;
    list)        cmd_list "$@" ;;
    smoke)       cmd_smoke "$@" ;;
    codex-pilot) cmd_codex_pilot "$@" ;;
    help|--help|-h) cmd_help "$@" ;;
    *) die "unknown subcommand: ${sub}" ;;
  esac
}

main "$@"
