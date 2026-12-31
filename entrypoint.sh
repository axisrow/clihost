#!/usr/bin/env bash
set -euo pipefail

source /usr/local/lib/clihost/env-contract.sh

# TTYD Configuration
: "${PORT:=8080}"
: "${TTYD_USER:=hapi}"
: "${TTYD_PASSWORD:=}"

: "${HAPI_HOST:=0.0.0.0}"
: "${HAPI_PORT:=80}"
: "${CLI_API_TOKEN:=}"
: "${HAPI_API_URL:=}"
: "${HAPI_RUNNER_ENABLED:=false}"
: "${DROID_DAEMON_ENABLED:=false}"
: "${DROID_COMPUTER_NAME:=}"
: "${AO_DAEMON_ENABLED:=false}"
: "${AO_PORT:=3001}"
: "${ROOT_PASSWORD:=}"
: "${TTYD_SANDBOX:=false}"

# External SSH tunnel (issue #79): pluggable provider exposing sshd (22) where
# port forwarding is unavailable (Railway/PaaS). Independent of hapi — works with
# INSTALL_HAPI=false. cloudflared is the default; chisel is the alternative.
: "${SSH_TUNNEL_ENABLED:=false}"
: "${SSH_TUNNEL_PROVIDER:=cloudflared}"
: "${CLOUDFLARE_TUNNEL_TOKEN:=}"
: "${CLOUDFLARE_TUNNEL_HOSTNAME:=}"
: "${CHISEL_SERVER:=}"
: "${CHISEL_AUTH:=}"
: "${CHISEL_REMOTE_PORT:=2222}"

# Normalize every runtime boolean before any service starts. Unknown explicit
# values fail startup instead of silently toggling a service in the opposite
# direction. Runtime ports likewise accept decimal integers only and fail on
# invalid/out-of-range input.
env_bool HAPI_RUNNER_ENABLED false
env_bool DROID_DAEMON_ENABLED false
env_bool AO_DAEMON_ENABLED false
env_bool TTYD_SANDBOX false
env_bool SSH_TUNNEL_ENABLED false
env_bool HERMES_AUTO_UPDATE true
env_positive_int PORT 8080 1024 65535
env_positive_int HAPI_PORT 80 1 65535
env_positive_int AO_PORT 3001 1 65535
env_positive_int CHISEL_REMOTE_PORT 2222 1 65535

# PASSWORD_SECRET_FILE is authoritative when supplied, matching the Python
# proxy's Docker-secret contract. An unreadable or empty file fails startup.
env_secret PASSWORD_SECRET

# Fail closed on a malformed Python-owned env var (e.g. MAX_TERMINALS,
# SECURE_COOKIES) BEFORE any destructive/idempotent-breaking startup step runs
# (cleanup_runner_state deletes persisted hapi state; Hermes/Droid/AO daemons
# get registered and started). Importing ttydproxy.config here runs the same
# strict parsing the backgrounded proxy process would hit later, but as a
# side-effect-free preflight check in this shell — not after state has already
# been torn down and daemons started, which would otherwise repeat those
# destructive actions on every crash-loop restart before failing closed.
# mktemp -u only *names* a unique path; opening it with the shell's O_CREAT|
# O_EXCL redirection guard (noclobber) is what actually matters here — a fixed,
# predictable /tmp path let an unprivileged user pre-plant a symlink before this
# root-run redirection ever opens it, and a plain `2>path` follows an existing
# symlink and truncates its target before python3 even runs. `mktemp` gives an
# unpredictable name so nothing can be pre-planted, and `set -C` (noclobber)
# makes the shell refuse to open the target at all if anything (symlink or
# regular file) already exists there — belt and suspenders.
clihost_preflight_err="$(mktemp -u /tmp/clihost-config-preflight.XXXXXXXX.err)"
(
  set -C
  if ! PYTHONPATH=/app python3 -c 'import ttydproxy.config' 2>"${clihost_preflight_err}"; then
    echo "ERROR: invalid TTYD proxy configuration (see below); aborting before any runner state is touched" >&2
    cat -- "${clihost_preflight_err}" >&2
    rm -f -- "${clihost_preflight_err}"
    exit 1
  fi
)
clihost_preflight_status=$?
rm -f -- "${clihost_preflight_err}"
[ "${clihost_preflight_status}" -eq 0 ] || exit "${clihost_preflight_status}"

# Generate a random secret only when neither PASSWORD_SECRET nor its
# authoritative *_FILE source supplied one.
if [ -z "${PASSWORD_SECRET:-}" ]; then
  PASSWORD_SECRET=$(openssl rand -hex 32)
  echo "Generated random PASSWORD_SECRET (set PASSWORD_SECRET environment variable to persist across restarts)"
fi

HAPI_USER="${HAPI_USER:-hapi}"
HAPI_USER_HOME="/home/${HAPI_USER}"
: "${CLEANUP_ROOT:=${HAPI_USER_HOME}}"
: "${HAPI_HOME:=${HAPI_USER_HOME}/.hapi}"
: "${UPLOAD_DIR:=${CLEANUP_ROOT}/.uploads}"

# SSH host key store (issue #143): on the persistent home volume by default so
# sshd fingerprints survive container recreation. Override with an absolute
# path (e.g. a dedicated mounted volume) if the keys must live elsewhere.
: "${SSH_HOST_KEYS_DIR:=${HAPI_USER_HOME}/.ssh-host-keys}"
HAPI_RUN_PATH="/usr/local/bin:/usr/bin:/bin"
# Only seed provider settings when the operator explicitly selects a template.
CLAUDE_SETTINGS_TEMPLATE="${CLAUDE_SETTINGS_TEMPLATE:-}"

echo "Starting clihost container..."

# Warn loudly if the persistent volume is mounted at the parent /home instead of
# /home/hapi (issue #69). A Docker volume is seeded from the image only while
# empty, so a /home volume that survives one deploy stops being re-seeded — the
# entrypoint then recreates /home/hapi/.claude empty on top of it and the saved
# Claude Code login is lost on every redeploy ("auth keeps resetting"). We detect
# it from /proc/mounts: a separate mount AT /home with no separate mount at
# /home/hapi means the volume is one level too high. Warn only (never abort) —
# the container is still usable, the user just won't get credential persistence.
warn_if_volume_mounted_at_parent_home() {
  [ -r /proc/mounts ] || return 0
  # A mount line's 2nd field is the mountpoint; match it exactly.
  if awk '$2 == "/home" {found=1} END {exit !found}' /proc/mounts \
     && ! awk '$2 == "/home/hapi" {found=1} END {exit !found}' /proc/mounts; then
    echo "================================================================" >&2
    echo "WARNING: a volume is mounted at /home, NOT at /home/hapi." >&2
    echo "  Claude Code credentials (and other home-dir state) will NOT" >&2
    echo "  persist across redeploys: a non-empty /home volume is no longer" >&2
    echo "  seeded from the image, so ~/.claude is recreated empty each time" >&2
    echo "  and the login keeps resetting (issue #69)." >&2
    echo "  Fix: mount the persistent volume at exactly /home/hapi." >&2
    echo "  MIGRATION: this /home volume already holds your data under its" >&2
    echo "  'hapi/' subdir. If you simply retarget the SAME volume to" >&2
    echo "  /home/hapi, that data ends up at /home/hapi/hapi/ and stays" >&2
    echo "  invisible to the app. First move the volume's 'hapi/' contents" >&2
    echo "  up to its root (or copy them into a fresh /home/hapi volume)." >&2
    echo "================================================================" >&2
  fi
}
warn_if_volume_mounted_at_parent_home

# Guarantee HAPI_USER owns its own $HOME (issue #65). On a fresh/empty /home
# volume the very first `mkdir -p` of a subdir (e.g. .config/gh) creates the
# parent /home/hapi as root, and a later `chown -R` on the subdir never touches
# the parent — leaving /home/hapi root:root (755) so hapi cannot write into its
# own home. Fix the home dir itself before creating anything underneath it.
# Non-recursive on purpose: subdirs may legitimately be owned by other UIDs.
ensure_home_owned() {
  mkdir -p "${HAPI_USER_HOME}"
  chown "${HAPI_USER}:${HAPI_USER}" "${HAPI_USER_HOME}"
}

ensure_dir_owned() {
  local path="$1"
  mkdir -p "${path}"
  chown -R "${HAPI_USER}:${HAPI_USER}" "${path}"
  # `mkdir -p path/to/leaf` creates intermediate parents as root; chown -R above
  # only reaches the leaf. Walk back up to HAPI_USER_HOME so parents created by
  # this call (e.g. .config when making .config/gh) end up hapi-owned too.
  local parent="${path}"
  while parent="$(dirname "${parent}")"; do
    case "${parent}" in
      "${HAPI_USER_HOME}"/*) chown "${HAPI_USER}:${HAPI_USER}" "${parent}" ;;
      *) break ;;
    esac
  done
}

ensure_ssh_dir() {
  local ssh_dir="${HAPI_USER_HOME}/.ssh"
  # Runs as root before the privilege drop, and /home/hapi is hapi-writable via
  # the persistent volume. A hapi-planted ~/.ssh *symlink* (e.g. -> /etc or another
  # tenant's home) would be dereferenced by chown -R / chmod, letting root re-perm /
  # re-own an attacker-chosen target (arbitrary-path chmod+chown). Bail on any
  # pre-existing symlink, and only touch a real, non-symlink directory. Mirrors the
  # symlink hardening in ensure_claude_settings / uploads.py.
  if [ -L "${ssh_dir}" ]; then
    echo "WARNING: ${ssh_dir} is a symlink; refusing to chmod/chown it" >&2
    return 0
  fi
  if [ -e "${ssh_dir}" ] && [ ! -d "${ssh_dir}" ]; then
    echo "WARNING: ${ssh_dir} exists but is not a directory; leaving it alone" >&2
    return 0
  fi
  ensure_dir_owned "${ssh_dir}"
  # Re-check after mkdir -p (defence in depth) before the root chmod follows the path.
  if [ -d "${ssh_dir}" ] && [ ! -L "${ssh_dir}" ]; then
    chmod 700 "${ssh_dir}"
  fi
}

ensure_gitconfig_file() {
  local gitconfig_file="${HAPI_USER_HOME}/.gitconfig"
  if [ ! -e "${gitconfig_file}" ] && [ ! -L "${gitconfig_file}" ]; then
    : > "${gitconfig_file}"
    chown "${HAPI_USER}:${HAPI_USER}" "${gitconfig_file}"
  fi
}

ensure_local_bin_env() {
  LOCAL_BIN_DIR="${HAPI_USER_HOME}/.local/bin"
  LOCAL_BIN_ENV="${LOCAL_BIN_DIR}/env"
  mkdir -p "${LOCAL_BIN_DIR}"
  chown "${HAPI_USER}:${HAPI_USER}" "${HAPI_USER_HOME}/.local" "${LOCAL_BIN_DIR}"
  if [ ! -e "${LOCAL_BIN_ENV}" ]; then
    cat > "${LOCAL_BIN_ENV}" <<'EOF'
# Compatibility shim for shell startup files that source ~/.local/bin/env.
case ":${PATH}:" in
  *":${HOME}/.local/bin:"*) ;;
  *) export PATH="${HOME}/.local/bin:${PATH}" ;;
esac
EOF
    chmod 0644 "${LOCAL_BIN_ENV}"
    chown "${HAPI_USER}:${HAPI_USER}" "${LOCAL_BIN_ENV}"
  fi
}

ensure_claude_settings() {
  local claude_dir="${HAPI_USER_HOME}/.claude"
  local settings_file="${claude_dir}/settings.json"
  # This runs as root before the privilege drop, and /home/hapi is writable by
  # the (untrusted in multi-tenant forks) hapi user via the persistent volume.
  # So treat ANY pre-existing destination as hands-off and never follow symlinks:
  # gating only on `! -f` would let a hapi-planted settings.json *symlink* (e.g.
  # -> a directory or /etc) pass the check, and the root `cp`/`chown` would then
  # follow it — writing the template through the link and chowning its target
  # (arbitrary-path write + ownership change). Mirrors the symlink hardening in
  # uploads.py. Bail unless .claude is a real (non-symlink) dir and settings.json
  # is genuinely absent (also rejecting a dangling/symlink settings.json via -L).
  if [ ! -d "${claude_dir}" ] || [ -L "${claude_dir}" ]; then return 0; fi
  if [ -e "${settings_file}" ] || [ -L "${settings_file}" ]; then return 0; fi
  if [ ! -f "${CLAUDE_SETTINGS_TEMPLATE}" ]; then return 0; fi
  # cp over a guaranteed-absent, non-symlink path; restrictive mode up front so a
  # future credential-bearing template never lands world-readable (default umask).
  cp "${CLAUDE_SETTINGS_TEMPLATE}" "${settings_file}"
  chmod 600 "${settings_file}"
  chown "${HAPI_USER}:${HAPI_USER}" "${settings_file}"
}

# SSH host keys (issue #143): sshd fingerprints must survive container
# recreation, but /etc/ssh lives in the ephemeral container layer and the image
# ships no baked keys (stripped at build time). Keys are therefore kept in
# SSH_HOST_KEYS_DIR and installed into /etc/ssh at every startup:
#   - empty store          -> generate a fresh ed25519/ECDSA/RSA set (first run;
#                             two instances from one image get different keys);
#   - complete valid store -> reuse it (fingerprints preserved);
#   - anything else        -> fail startup loudly with the reason, never
#                             silently replace keys.
ensure_ssh_host_keys() {
  local key_dir="${SSH_HOST_KEYS_DIR}"
  local key_types="ed25519 ecdsa rsa"
  local key key_path present missing
  case "${key_dir}" in
    /*) ;;
    *)
      echo "ERROR: SSH_HOST_KEYS_DIR='${key_dir}' must be an absolute path" >&2
      return 1
      ;;
  esac
  # Root-run path under a user-writable home: refuse symlinks / non-dirs BEFORE
  # any root chmod/chown follows the path (repo symlink-guard rule), and
  # re-check after mkdir for defence in depth (mirrors ensure_ssh_dir).
  if [ -L "${key_dir}" ] || { [ -e "${key_dir}" ] && [ ! -d "${key_dir}" ]; }; then
    echo "ERROR: SSH_HOST_KEYS_DIR='${key_dir}' is a symlink or not a directory; refusing to touch it" >&2
    return 1
  fi
  if [ ! -d "${key_dir}" ]; then
    mkdir -p "${key_dir}"
    echo "SSH host key store created at ${key_dir}"
  fi
  if [ -L "${key_dir}" ] || [ ! -d "${key_dir}" ]; then
    echo "ERROR: SSH_HOST_KEYS_DIR='${key_dir}' is not a usable directory; refusing to continue" >&2
    return 1
  fi
  # Host keys belong to root: a hapi-owned store means the directory entry was
  # swapped between runs (hapi owns /home/hapi and could rename/plant it).
  # Fail instead of trusting or silently taking over its contents.
  if [ "$(stat -c '%u' "${key_dir}")" != "0" ]; then
    echo "ERROR: SSH_HOST_KEYS_DIR='${key_dir}' is not owned by root; refusing to use or replace it (fix with: chown root:root '${key_dir}')" >&2
    return 1
  fi
  chmod 700 "${key_dir}"
  present=0
  missing=""
  for key in ${key_types}; do
    key_path="${key_dir}/ssh_host_${key}_key"
    # Symlink/non-regular-file guard (repo rule: root chmod must never follow a
    # symlink): a planted link is tampering, count it loudly, never follow it.
    if [ -L "${key_path}" ]; then
      echo "ERROR: SSH host key '${key_path}' is a symlink; refusing to touch it" >&2
      return 1
    fi
    if [ -f "${key_path}" ]; then
      present=$((present + 1))
    else
      missing="${missing} ssh_host_${key}_key"
    fi
  done
  if [ "${present}" -eq 0 ]; then
    for key in ${key_types}; do
      if [ -e "${key_dir}/ssh_host_${key}_key.pub" ]; then
        echo "ERROR: SSH host key store '${key_dir}' has a .pub file (ssh_host_${key}_key.pub) without its private key; refusing to guess the intended identity" >&2
        return 1
      fi
    done
    echo "Generating new SSH host keys in ${key_dir}"
    for key in ${key_types}; do
      ssh-keygen -q -t "${key}" -N "" -f "${key_dir}/ssh_host_${key}_key" >/dev/null
    done
  elif [ "${present}" -ne 3 ]; then
    echo "ERROR: SSH host key store '${key_dir}' is incomplete (missing:${missing}); refusing to start with a partially replaced host identity" >&2
    return 1
  fi
  for key in ${key_types}; do
    key_path="${key_dir}/ssh_host_${key}_key"
    chmod 600 "${key_path}"
    if ! ssh-keygen -y -f "${key_path}" >/dev/null; then
      echo "ERROR: SSH host key '${key_path}' is corrupt or unreadable; refusing to replace it silently (deliberate rotation = delete the store, see README)" >&2
      return 1
    fi
    install -m 600 -o root -g root "${key_path}" "/etc/ssh/ssh_host_${key}_key"
  done
  echo "SSH host keys loaded from ${key_dir} (fingerprints preserved)"
}

# Run a program as the hapi user, dropping root privileges. The program and its
# arguments are passed as separate argv elements (NOT interpolated into an
# `sh -c` string), so values containing shell metacharacters (quotes, $(),
# backticks, ;) can never be executed as code. The former string-based
# `run_as_hapi` (which interpolated its argument into `sh -c`) was removed in
# favor of this argv form for droid/ao/hapi startup — a latent root-context
# command-injection surface even though callers guarded their inputs (#101/#9).
#
# Secrets (tunnel token/auth) must NEVER appear in argv — not even briefly as an
# `env NAME=VALUE` argument — because argv is world-readable via `ps` /
# `/proc/<pid>/cmdline` for the lifetime of every process in the launch chain.
# Instead, the caller EXPORTS each secret into this launcher's own environment and
# passes only its NAME (before the `--` separator) to document the contract. We
# rely on util-linux runuser's documented default (WITHOUT --login it does NOT
# clear the environment — it only sets HOME/SHELL), so an exported secret is
# inherited across the privilege drop with its VALUE never entering any argv. This
# matches the repo's no-secrets-in-argv invariant (cf. ROOT_PASSWORD heredoc,
# PASSWORD_SECRET file). (--whitelist-environment is intentionally NOT used: it is
# a no-op without --login.) Non-secret vars (HOME/PATH/HAPI_HOME) are set via
# `env` since they are not sensitive; PATH in particular must be forced because
# runuser would otherwise leave the caller's root PATH in place.
run_as_hapi_argv() {
  # Consume (and ignore) the documented secret NAMES up to the `--` separator;
  # they are inherited from the exported environment, not passed here.
  while [ "$1" != "--" ]; do
    shift
  done
  shift  # drop the "--" separator
  runuser -u "${HAPI_USER}" -- env \
    HOME="${HAPI_USER_HOME}" PATH="${HAPI_RUN_PATH}" HAPI_HOME="${HAPI_HOME}" \
    "$@"
}

cleanup_runner_state() {
  local paths=(
    "${HAPI_USER_HOME}/.hapi/runner.state.json"
    "${HAPI_USER_HOME}/runner.state.json"
    "${HAPI_USER_HOME}/.hapi/runner.state.json.lock"
    "${HAPI_USER_HOME}/runner.state.json.lock"
    "${HAPI_USER_HOME}/.hapi/settings.json"
    "${HAPI_USER_HOME}/settings.json"
  )
  local path
  for path in "${paths[@]}"; do
    rm -f "${path}" 2>/dev/null || true
  done
}

# Background services are deliberately not supervised.  This launcher only
# proves that the child survived its initial exec window; after startup, sshd is
# the sole container-lifetime process (see docs/service-lifecycle.md).
background_service_is_alive() {
  kill -0 "$1" 2>/dev/null
}

start_background_service() {
  local service_name="$1"
  local log_file="$2"
  local pid_variable="$3"
  shift 3

  echo "Starting ${service_name} in background${log_file:+ (logs: ${log_file})}..."
  if [ -n "${log_file}" ]; then
    "$@" >>"${log_file}" 2>&1 &
  else
    "$@" &
  fi
  local child_pid=$!
  printf -v "${pid_variable}" '%s' "${child_pid}"

  # Give exec failures (missing runtime dependencies, bad argv, etc.) a chance
  # to become visible without turning this into an ongoing supervisor loop.
  sleep 0.1
  if background_service_is_alive "${child_pid}"; then
    echo "${service_name} started with PID: ${child_pid}"
  else
    wait "${child_pid}" 2>/dev/null || true
    echo "WARNING: ${service_name} exited during startup; continuing without it" >&2
  fi
}

check_service_readiness() {
  local service_name="$1"
  shift
  if "$@"; then
    echo "${service_name} readiness check passed"
    return 0
  fi
  echo "WARNING: ${service_name} readiness check failed; continuing without confirmed readiness" >&2
  return 1
}

configure_droid_daemon() {
  if [ -z "${DROID_COMPUTER_NAME}" ]; then
    echo "ERROR: DROID_DAEMON_ENABLED=true requires DROID_COMPUTER_NAME for non-interactive registration" >&2
    return 1
  fi
  case "${DROID_COMPUTER_NAME}" in
    *[!A-Za-z0-9_.-]*)
      echo "ERROR: DROID_COMPUTER_NAME may only contain letters, numbers, dot, underscore, and dash" >&2
      return 1
      ;;
  esac

  echo "Registering Droid computer '${DROID_COMPUTER_NAME}'..."
  if ! run_as_hapi_argv -- droid computer register "${DROID_COMPUTER_NAME}" -y 2>&1; then
    echo "ERROR: Droid computer registration failed; daemon not started" >&2
    return 1
  fi

  DROID_DAEMON_LOG="${HAPI_HOME}/droid-daemon.log"
  : > "${DROID_DAEMON_LOG}"
  chown "${HAPI_USER}:${HAPI_USER}" "${DROID_DAEMON_LOG}"
}

configure_ao_daemon() {
  # AO_PORT is already validated numeric (1-65535) by env_positive_int up top,
  # before any destructive/idempotent-breaking startup step ran.
  AO_DAEMON_LOG="${HAPI_HOME}/ao-daemon.log"
}

# Headless AO pilot contract (issue #144): AO durable state (SQLite DB, session
# worktrees, artifacts) and the daemon run-file must live on the persistent
# /home/hapi volume. By construction they do — the daemon runs with
# HOME=${HAPI_USER_HOME}, so unset AO_DATA_DIR/AO_RUN_FILE default to
# ~/.ao/... on the volume. An operator-supplied AO_DATA_DIR/AO_RUN_FILE
# pointing OUTSIDE the home dir would strand state on the container's
# ephemeral layer: it survives a daemon restart but is silently lost on
# container recreate. Warn-only (same posture as
# warn_if_volume_mounted_at_parent_home — the defaults need no opt-in).
warn_if_ao_state_outside_home() {
  local path
  for path in "${AO_DATA_DIR:-}" "${AO_RUN_FILE:-}"; do
    [ -n "${path}" ] || continue
    case "${path}" in
      "${HAPI_USER_HOME}"|"${HAPI_USER_HOME}"/*) ;;
      *)
        echo "WARNING: AO state path '${path}' is outside ${HAPI_USER_HOME}; AO state will NOT survive container recreation (issue #144 expects durable state on the /home/hapi volume)" >&2
        ;;
    esac
  done
}

configure_ssh_tunnel() {
  # CHISEL_REMOTE_PORT is already validated numeric (1-65535) by env_positive_int
  # up top, before any destructive/idempotent-breaking startup step ran.
  SSH_TUNNEL_LOG="${HAPI_HOME}/ssh-tunnel.log"
  touch "${SSH_TUNNEL_LOG}"
  chown "${HAPI_USER}:${HAPI_USER}" "${SSH_TUNNEL_LOG}"
}

configure_ttyd_proxy() {
  # PORT is already validated numeric (1024-65535) by env_positive_int up top,
  # before any destructive/idempotent-breaking startup step ran.
  ensure_dir_owned "${UPLOAD_DIR}"
  PROXY_SECRET_FILE="/run/ttyd-proxy.secret"
  install -m 400 -o "${TTYD_USER}" /dev/null "${PROXY_SECRET_FILE}"
  printf '%s' "${PASSWORD_SECRET}" > "${PROXY_SECRET_FILE}"
  unset PASSWORD_SECRET
}

configure_hapi_server() {
  HAPI_SERVER_LOG="${HAPI_HOME}/server.log"
  : > "${HAPI_SERVER_LOG}"
  chown "${HAPI_USER}:${HAPI_USER}" "${HAPI_SERVER_LOG}"
}

ensure_home_owned
ensure_dir_owned "${HAPI_USER_HOME}/.config/gh"
ensure_dir_owned "${HAPI_USER_HOME}/.claude"
ensure_ssh_dir
ensure_gitconfig_file
ensure_local_bin_env
ensure_claude_settings

# Ensure tmux config exists (volume mount may overwrite it)
if [ ! -f "${HAPI_USER_HOME}/.tmux.conf" ]; then
  cp /etc/skel/.tmux.conf "${HAPI_USER_HOME}/.tmux.conf" 2>/dev/null || \
    echo "set -g mouse on" > "${HAPI_USER_HOME}/.tmux.conf"
  chown "${HAPI_USER}:${HAPI_USER}" "${HAPI_USER_HOME}/.tmux.conf"
fi

# Setup sshd (started as main process via CMD in Dockerfile). Host keys are
# provisioned from the persistent store (issue #143) — not into the ephemeral
# /etc/ssh layer, which changed fingerprints on every recreation.
mkdir -p /var/run/sshd
ensure_ssh_host_keys

# Configure root SSH access if ROOT_PASSWORD is set
if [ -n "${ROOT_PASSWORD}" ]; then
  # Heredoc keeps the password out of every process cmdline (/proc/<pid>/cmdline)
  chpasswd <<EOF
root:${ROOT_PASSWORD}
EOF
  sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
  sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  echo "Root SSH access enabled"
fi

cleanup_runner_state

# Update Hermes Agent to latest version
if [ "${HERMES_AUTO_UPDATE:-true}" != "false" ] && command -v hermes &>/dev/null; then
  echo "Updating Hermes Agent..."
  HERMES_UPDATE_DIR=""
  # The subshell keeps the parent cwd intact when any step fails.
  if HERMES_UPDATE_DIR=$(mktemp -d) && (
       git clone --depth 1 https://github.com/NousResearch/hermes-agent.git "$HERMES_UPDATE_DIR" &&
       cd "$HERMES_UPDATE_DIR" &&
       pip install --break-system-packages '.[all,messaging]'
     ); then
    echo "Hermes Agent updated"
  else
    echo "Hermes Agent update failed, using installed version"
  fi
  if [ -n "${HERMES_UPDATE_DIR}" ]; then
    rm -rf "${HERMES_UPDATE_DIR}"
  fi
fi

ensure_dir_owned "${HAPI_HOME}"

# Start Droid daemon with remote access in background
if [ "${DROID_DAEMON_ENABLED}" = "true" ]; then
  if PATH="${HAPI_RUN_PATH}" command -v droid >/dev/null 2>&1; then
    configure_droid_daemon
    start_background_service "Droid daemon" "${DROID_DAEMON_LOG}" DROID_DAEMON_PID \
      run_as_hapi_argv -- stdbuf -oL droid daemon --remote-access
  else
    echo "droid CLI not found; skipping droid daemon startup" >&2
  fi
else
  echo "Droid daemon disabled (set DROID_DAEMON_ENABLED=true to enable remote access)"
fi

# Start agent-orchestrator daemon (issue #72, closes #61). Loopback-only
# 127.0.0.1:${AO_PORT} by design (no AO_HOST / auth / TLS) — external access is via
# the existing SSH tunnel (#79) + `ssh -L 127.0.0.1:3001:127.0.0.1:3001`.
# Independent of hapi (binary built into the image in #83), like the droid daemon.
#
# The loopback bind is enforced by the `ao` binary itself, NOT by this script:
# verified against the binary, the listen address is hardcoded to 127.0.0.1
# (`ao daemon` exposes no --host/--listen flag and honors no AO_HOST env), and it
# range-validates AO_PORT on its own. So there is nothing here to pass to keep it
# on loopback. If a future `ao` upgrade ever adds a bind-host knob or changes the
# default, this no-auth/no-TLS daemon could be exposed on a published port — re-check
# that the hardcoded-loopback invariant still holds before bumping the pinned ao ref.
if [ "${AO_DAEMON_ENABLED}" = "true" ]; then
  configure_ao_daemon
  warn_if_ao_state_outside_home
  if PATH="${HAPI_RUN_PATH}" command -v ao >/dev/null 2>&1; then
    : > "${AO_DAEMON_LOG}"
    chown "${HAPI_USER}:${HAPI_USER}" "${AO_DAEMON_LOG}"
    start_background_service "ao daemon on 127.0.0.1:${AO_PORT}" \
      "${AO_DAEMON_LOG}" AO_DAEMON_PID \
      run_as_hapi_argv -- env "AO_PORT=${AO_PORT}" stdbuf -oL ao daemon
  else
    echo "ao CLI not found; skipping ao daemon startup" >&2
  fi
else
  echo "ao daemon disabled (set AO_DAEMON_ENABLED=true to enable agent-orchestrator remote access)"
fi

# Start external SSH tunnel (issue #79). Pluggable provider, gated by
# SSH_TUNNEL_ENABLED, started here (next to — not inside — the hapi block) so it
# runs independently of hapi (works with INSTALL_HAPI=false), like the droid
# daemon. Connection string for the dashboard (#80) is built from env (neither
# provider prints the public hostname to its log) and written to SSH_URL_FILE.
SSH_URL_FILE="${HAPI_USER_HOME}/ssh-url"
# Drop any stale connection string up front (persistent /home volume may carry one
# from a previous run / provider); recreated below only when a tunnel starts.
rm -f "${SSH_URL_FILE}" 2>/dev/null || true
if [ "${SSH_TUNNEL_ENABLED}" = "true" ]; then
  configure_ssh_tunnel
  case "${SSH_TUNNEL_PROVIDER}" in
    cloudflared)
      if PATH="${HAPI_RUN_PATH}" command -v cloudflared >/dev/null 2>&1; then
        if [ -z "${CLOUDFLARE_TUNNEL_TOKEN}" ]; then
          echo "WARNING: SSH_TUNNEL_PROVIDER=cloudflared requires CLOUDFLARE_TUNNEL_TOKEN; skipping tunnel startup" >&2
        else
          # Secret hygiene: cloudflared reads the token natively from TUNNEL_TOKEN.
          # We EXPORT it into this launcher's env and pass only its NAME to
          # run_as_hapi_argv; runuser (no --login) inherits it across the privilege
          # drop, so the token VALUE never appears in any argv (`ps`/`/proc/<pid>/
          # cmdline`), not even briefly as an `env NAME=VALUE` arg. argv-based launch
          # (no `sh -c` string) also means no env value can be interpreted as shell code.
          # Logging via a plain redirect (not `| tee`) keeps $! pointing at the
          # tunnel process itself, so an immediate exit isn't masked by a live tee.
          TUNNEL_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN}" \
          start_background_service "cloudflared tunnel" "${SSH_TUNNEL_LOG}" \
            SSH_TUNNEL_PID run_as_hapi_argv TUNNEL_TOKEN -- \
            stdbuf -oL cloudflared tunnel --no-autoupdate run
          # Public hostname is configured in the Cloudflare dashboard, not logged,
          # so the dashboard connection string comes from env.
          if [ -n "${CLOUDFLARE_TUNNEL_HOSTNAME}" ]; then
            printf 'ssh -o ProxyCommand="cloudflared access ssh --hostname %%h" %s@%s\n' \
              "${HAPI_USER}" "${CLOUDFLARE_TUNNEL_HOSTNAME}" > "${SSH_URL_FILE}"
            chown "${HAPI_USER}:${HAPI_USER}" "${SSH_URL_FILE}"
            echo "SSH connection: $(cat "${SSH_URL_FILE}")"
          else
            echo "WARNING: CLOUDFLARE_TUNNEL_HOSTNAME not set; dashboard SSH connection string unavailable" >&2
          fi
        fi
      else
        echo "WARNING: cloudflared binary not found; skipping SSH tunnel startup" >&2
      fi
      ;;
    chisel)
      if PATH="${HAPI_RUN_PATH}" command -v chisel >/dev/null 2>&1; then
        if [ -z "${CHISEL_SERVER}" ]; then
          echo "WARNING: SSH_TUNNEL_PROVIDER=chisel requires CHISEL_SERVER; skipping tunnel startup" >&2
        else
          # AUTH (user:pass) is read natively by chisel from the env. We EXPORT it
          # and pass only its NAME to run_as_hapi_argv; runuser (no --login)
          # inherits it, so the value never lands in argv. argv-based launch
          # prevents shell interpretation of CHISEL_SERVER/CHISEL_REMOTE_PORT.
          # Logging via redirect (not tee) keeps $! on the chisel process.
          # CHISEL_REMOTE_PORT is validated numeric above so the R:<port>:... spec
          # can't be corrupted.
          AUTH="${CHISEL_AUTH}" \
          start_background_service "chisel client" "${SSH_TUNNEL_LOG}" \
            SSH_TUNNEL_PID run_as_hapi_argv AUTH -- \
            stdbuf -oL chisel client --max-retry-count -1 \
            "${CHISEL_SERVER}" "R:${CHISEL_REMOTE_PORT}:localhost:22"
          # Public endpoint is deterministic: the chisel server's host + the
          # reverse-forwarded port (CHISEL_REMOTE_PORT).
          CHISEL_HOST="$(printf '%s' "${CHISEL_SERVER}" | sed -E 's#^[A-Za-z]+://##; s#[:/].*$##')"
          printf 'ssh -p %s %s@%s\n' "${CHISEL_REMOTE_PORT}" "${HAPI_USER}" "${CHISEL_HOST}" > "${SSH_URL_FILE}"
          chown "${HAPI_USER}:${HAPI_USER}" "${SSH_URL_FILE}"
          echo "SSH connection: $(cat "${SSH_URL_FILE}")"
        fi
      else
        echo "WARNING: chisel binary not found; skipping SSH tunnel startup" >&2
      fi
      ;;
    *)
      echo "ERROR: SSH_TUNNEL_PROVIDER='${SSH_TUNNEL_PROVIDER}' is invalid; must be 'cloudflared' or 'chisel'" >&2
      exit 1
      ;;
  esac
else
  echo "SSH tunnel disabled (set SSH_TUNNEL_ENABLED=true to expose sshd externally)"
fi

# Start TTYD HTTP proxy (manages TTYD processes dynamically; drops root and
# runs as TTYD_USER). The secret goes through a TTYD_USER-only file (Docker
# *_FILE convention) so it never appears in the proxy's /proc/<pid>/environ.
configure_ttyd_proxy
# Drop PASSWORD_SECRET from this shell's environment before launching the proxy.
# runuser (without --login) inherits the caller's whole environment, so an
# operator-supplied `-e PASSWORD_SECRET=...` would otherwise land in the proxy's
# /proc/<pid>/environ — readable by any TTYD_USER process (including terminal
# shells) and enough to forge session/CSRF tokens. The file above (mode 400,
# owner TTYD_USER) is the only channel; CLAUDE.md guarantees the secret "never
# appears in the proxy's environment". PASSWORD_SECRET is unused past this point.
PORT="${PORT}" \
TTYD_USER="${TTYD_USER}" \
TTYD_PASSWORD="${TTYD_PASSWORD}" \
PASSWORD_SECRET_FILE="${PROXY_SECRET_FILE}" \
CLEANUP_ROOT="${CLEANUP_ROOT}" \
HAPI_HOME="${HAPI_HOME}" \
TTYD_SANDBOX="${TTYD_SANDBOX}" \
runuser -u "${TTYD_USER}" -- python3 /app/ttyd_proxy.py &
PROXY_PID=$!

# Fail closed if the proxy dies immediately after launch — deliberately NOT
# routed through start_background_service (which warns and continues): the
# strict env contract (#113) makes ttydproxy.config raise on a malformed value
# for a Python-owned var (e.g. MAX_TERMINALS, SECURE_COOKIES) that the
# shell-side env-contract.sh does not itself validate. Without a fail-closed
# check here the container would keep running (sshd stays up via the
# unconditional `exec` below) with its only HTTP service dead and no
# supervision to catch it.
sleep 1
if ! kill -0 "${PROXY_PID}" 2>/dev/null; then
  echo "ERROR: TTYD HTTP proxy exited immediately after startup; check the error above (e.g. an invalid env value)" >&2
  exit 1
fi

# Drop any stale dashboard URL up front. On a persistent /home/hapi volume a URL
# from a previous hapi-enabled image would otherwise make the dashboard render an
# old relay link/token even when hapi is now absent (INSTALL_HAPI=false). It is
# recreated below only after a fresh relay URL + token are observed.
HAPI_URL_FILE="${HAPI_USER_HOME}/url"
rm -f "${HAPI_URL_FILE}" 2>/dev/null || true

if PATH="${HAPI_RUN_PATH}" command -v hapi >/dev/null 2>&1; then
  # Start hapi server with relay in background (logs to file, force TCP relay)
  # Truncate-or-create the log at startup (`: >`, not `touch`): the launch now
  # appends via `>>` instead of the old `| tee` which truncated on open, so
  # without this a persistent-volume server.log would keep stale relay URLs
  # across restarts (a brief window where the /home/hapi/url fallback pairs a
  # fresh token with an old URL) and grow unbounded. `: >` restores the old
  # truncate semantics. Also makes the URL-extraction loop's -f check pass.
  configure_hapi_server
  start_background_service "Hapi server --relay" "${HAPI_SERVER_LOG}" \
    HAPI_SERVER_PID run_as_hapi_argv -- env HAPI_RELAY_FORCE_TCP=true \
    stdbuf -oL hapi server --relay

  # Build the legacy connection URL file by delegating to the SAME builder the
  # dashboard uses (ttydproxy.views.build_hapi_url_from_runtime), instead of a
  # second bash reimplementation. The two copies had already drifted — bash took
  # the FIRST relay URL (head -1) while views took the LAST, and bash left the
  # token un-encoded while views quote()s it — so a token with &/+/% produced a
  # broken /home/hapi/url that disagreed with the working on-demand dashboard
  # link (#101/#12). One builder = no drift.
  HAPI_SETTINGS_FILE="${HAPI_HOME}/settings.json"
  (
    for i in $(seq 1 60); do
      if [ -f "${HAPI_SERVER_LOG}" ] && [ -f "${HAPI_SETTINGS_FILE}" ]; then
        # PYTHONPATH=/app makes the ttydproxy package importable (same layout as
        # `python3 /app/ttyd_proxy.py`). The helper returns the URL or nothing.
        FULL_URL=$(PYTHONPATH=/app python3 -c '
import sys
from ttydproxy.views import build_hapi_url_from_runtime
log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
settings = open(sys.argv[2], encoding="utf-8", errors="replace").read()
url = build_hapi_url_from_runtime(log, settings)
if url:
    print(url)
' "${HAPI_SERVER_LOG}" "${HAPI_SETTINGS_FILE}" 2>/dev/null || true)
        if [ -n "$FULL_URL" ]; then
          echo "$FULL_URL" > "${HAPI_URL_FILE}"
          chown "${HAPI_USER}:${HAPI_USER}" "${HAPI_URL_FILE}"
          # Secret hygiene (issue #145): the URL embeds the bearer token in its
          # query string, so it is stored ONLY in the URL file — the documented
          # link storage the dashboard reads back. It must never be echoed to
          # the container's stdout/stderr (startup/diagnostic logs).
          echo "Hapi connection URL written to ${HAPI_URL_FILE} (token not logged; open the dashboard or read the file)"
          break
        fi
      fi
      sleep 1
    done
    # Visible failure path: if the loop ran out without writing the URL file,
    # the relay log never produced a matching URL (B12) — don't fail silently.
    if [ ! -f "${HAPI_URL_FILE}" ]; then
      echo "WARNING: could not build hapi connection URL after 60s; relay log did not contain a matching URL" >&2
    fi
  ) &

  # Start hapi runner if enabled (reads config from volume)
  if [ "${HAPI_RUNNER_ENABLED}" = "true" ]; then
    echo "Starting hapi runner..."
    if ! run_as_hapi_argv -- hapi runner start 2>&1; then
      echo '=== RUNNER START FAILED ===' >&2
    fi

    # Verify runner is running
    echo "Checking hapi runner status..."
    if ! check_service_readiness "Hapi runner" \
      run_as_hapi_argv -- hapi runner status 2>&1; then
      echo '=== RUNNER NOT RUNNING ===' >&2
      echo 'Running hapi doctor for diagnostics:' >&2
      run_as_hapi_argv -- hapi doctor 2>&1 || true
    fi
    echo "Hapi runner startup complete"
  else
    echo "Hapi runner disabled (set HAPI_RUNNER_ENABLED=true to enable)"
    echo "Config created by 'hapi server --relay' - run 'hapi runner start' manually if needed"
  fi
else
  echo "WARNING: hapi CLI not found; skipping hapi server --relay startup" >&2
  if [ "${HAPI_RUNNER_ENABLED}" = "true" ]; then
    echo "WARNING: HAPI_RUNNER_ENABLED=true but hapi CLI is not installed; skipping hapi runner startup" >&2
  else
    echo "Hapi runner disabled (set HAPI_RUNNER_ENABLED=true to enable)"
  fi
fi

# Run the Docker CMD (sshd by default) or an operator-supplied override as the
# main process.
exec "$@"
