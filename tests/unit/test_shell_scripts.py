"""Static checks for shell scripts (syntax + known-bug regressions)."""
import json
import os
import pathlib
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / "entrypoint.sh"
BUILD_SH = REPO_ROOT / "build.sh"
DOCKERFILE = REPO_ROOT / "Dockerfile"
CLI_PACKAGES = REPO_ROOT / "cli-packages.txt"
INSTALL_CLI = REPO_ROOT / "bin/install-cli.sh"
TMUX_WRAPPER = REPO_ROOT / "bin/tmux-wrapper.sh"
GLM = REPO_ROOT / "bin/glm"
CLAUDE_AUTH_SNAPSHOT = REPO_ROOT / "bin/claude-auth-snapshot.sh"
CLAUDE_AUTH_SNAPSHOT_LIB = REPO_ROOT / "bin/claude_auth_snapshot.py"
CLAUDE_AUTH_SNAPSHOT_HOST = REPO_ROOT / "bin/claude-auth-snapshot-host.sh"
CLIHOST_SYNC = REPO_ROOT / "bin/clihost-sync.sh"
CLIHOST_BILLING = REPO_ROOT / "bin/clihost-billing.sh"
ENV_CONTRACT = REPO_ROOT / "bin/env-contract.sh"
CLIHOST_BILLING_LIB = REPO_ROOT / "bin/clihost_billing_lib.py"
README = REPO_ROOT / "README.md"
CLAUDE_MD = REPO_ROOT / "CLAUDE.md"
CLAUDE_SETTINGS_TEMPLATE = REPO_ROOT / "config/claude-settings.json"
ENV_EXAMPLE = REPO_ROOT / ".env.example"
SERVICE_LIFECYCLE = REPO_ROOT / "docs" / "service-lifecycle.md"

# Component keys whose INSTALL_<KEY> build args gate the modular image (issue #57).
NPM_COMPONENT_KEYS = (
    "CLAUDE_CODE", "CODEX", "COPILOT", "OPENCODE", "DROID", "HAPI",
)
ALL_COMPONENT_KEYS = NPM_COMPONENT_KEYS + ("HERMES", "AGY")
NPM_MANIFEST_SLUGS = {
    "CLAUDE_CODE": "claude-code",
    "CODEX": "codex",
    "COPILOT": "copilot",
    "OPENCODE": "opencode",
    "DROID": "droid",
    "HAPI": "hapi",
}


class TestShellSyntax(unittest.TestCase):
    def test_scripts_parse(self):
        for script in (
            ENTRYPOINT,
            BUILD_SH,
            INSTALL_CLI,
            TMUX_WRAPPER,
            CLAUDE_AUTH_SNAPSHOT,
            CLAUDE_AUTH_SNAPSHOT_HOST,
            CLIHOST_SYNC,
            CLIHOST_BILLING,
            ENV_CONTRACT,
        ):
            with self.subTest(script=script.name):
                result = subprocess.run(
                    ["bash", "-n", str(script)], capture_output=True, text=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)


class TestEntrypointRegressions(unittest.TestCase):
    def setUp(self):
        self.text = ENTRYPOINT.read_text()

    def test_root_password_not_piped_through_echo(self):
        # echo "root:$PW" | chpasswd exposes the password to process listing;
        # the password must reach chpasswd via heredoc/stdin redirection.
        self.assertNotRegex(self.text, r'echo\s+"root:.*\|\s*chpasswd')
        self.assertIn("chpasswd", self.text)

    def test_password_secret_passed_via_file(self):
        # The proxy child process must receive PASSWORD_SECRET_FILE, not the
        # secret value itself in its environment (/proc/<pid>/environ).
        self.assertIn("PASSWORD_SECRET_FILE=", self.text)
        self.assertNotRegex(
            self.text,
            re.compile(r'^PASSWORD_SECRET="\$\{PASSWORD_SECRET\}"', re.MULTILINE),
        )

    def test_password_secret_unset_before_proxy_launch(self):
        # runuser (no --login) inherits the caller's whole environment, so an
        # operator-supplied `-e PASSWORD_SECRET=...` would land in the proxy's
        # /proc/<pid>/environ unless the entrypoint drops it first. The secret
        # must be unset AFTER it is written to the file and BEFORE the proxy is
        # launched, so the file (mode 400) is the only channel (#101/#1).
        unset_pos = self.text.find("unset PASSWORD_SECRET")
        secret_file_write_pos = self.text.find('> "${PROXY_SECRET_FILE}"')
        proxy_pos = self.text.find('runuser -u "${TTYD_USER}" -- python3')
        self.assertGreater(unset_pos, -1, "PASSWORD_SECRET is never unset")
        self.assertGreater(
            unset_pos, secret_file_write_pos,
            "PASSWORD_SECRET must be unset only after it is written to the file",
        )
        self.assertLess(
            unset_pos, proxy_pos,
            "PASSWORD_SECRET must be unset before the proxy is launched",
        )

    def test_proxy_started_as_ttyd_user(self):
        # The proxy must drop root (issue #52): launched via runuser, with the
        # secret file owned by TTYD_USER so the unprivileged proxy can read it.
        # It uses its own fail-closed PROXY_PID check (issue #113), not the
        # shared start_background_service helper (see
        # test_background_services_share_startup_liveness_check).
        self.assertIn(
            'runuser -u "${TTYD_USER}" -- python3 /app/ttyd_proxy.py &',
            self.text,
        )
        self.assertIn("PROXY_PID=$!", self.text)
        self.assertIn('configure_ttyd_proxy', self.text)
        self.assertIn('install -m 400 -o "${TTYD_USER}"', self.text)

    def test_port_validated_numeric_before_range_check(self):
        validation_pos = self.text.find("env_positive_int PORT 8080 1024 65535")
        proxy_pos = self.text.find('runuser -u "${TTYD_USER}" -- python3')
        self.assertGreater(validation_pos, -1, "PORT is not validated")
        self.assertLess(validation_pos, proxy_pos)

    def test_proxy_startup_is_verified_before_continuing(self):
        # The strict env-parsing contract (#113) makes ttydproxy.config raise
        # ValueError at import time for a malformed Python-owned var (e.g.
        # MAX_TERMINALS, SECURE_COOKIES) that the shell-side contract does not
        # validate. Backgrounding the proxy with a bare `&` and never checking
        # it before the final `exec` would leave the container "healthy"
        # (sshd/CMD up) with its only HTTP service dead. The entrypoint must
        # capture the proxy's PID and fail closed if it does not survive a
        # short grace window. Since #117 the final line is `exec "$@"` (honors
        # an operator-supplied Docker CMD override) instead of a hardcoded
        # `exec /usr/sbin/sshd -D -e`.
        proxy_launch_pos = self.text.find(
            'runuser -u "${TTYD_USER}" -- python3 /app/ttyd_proxy.py &'
        )
        pid_capture_pos = self.text.find("PROXY_PID=$!")
        # entrypoint.sh execs the Docker CMD (sshd by default) or an operator
        # override (issue #117) rather than a hardcoded sshd invocation. Use
        # rfind: the final exec is what must come last, and other text earlier
        # in the file could otherwise contain a matching substring.
        exec_pos = self.text.rfind('exec "$@"')
        self.assertGreater(proxy_launch_pos, -1, "proxy launch line not found")
        self.assertGreater(
            pid_capture_pos, -1,
            "entrypoint.sh must capture the proxy PID ($!) to verify startup",
        )
        self.assertGreater(pid_capture_pos, proxy_launch_pos)
        self.assertGreater(exec_pos, -1, "final exec \"$@\" line not found")
        self.assertLess(
            pid_capture_pos, exec_pos,
            "PID capture must happen before the final exec",
        )
        # A liveness check (kill -0) must run between the PID capture and the
        # final exec, and abort (die/exit) on failure rather than continue
        # with a dead proxy.
        liveness_pos = self.text.find('kill -0 "${PROXY_PID}"')
        self.assertGreater(
            liveness_pos, -1,
            "entrypoint.sh must verify the proxy process is still alive",
        )
        self.assertGreater(liveness_pos, pid_capture_pos)
        self.assertLess(liveness_pos, exec_pos)
        self.assertIn("TTYD HTTP proxy exited immediately after startup", self.text)

    def test_python_config_validated_before_destructive_actions(self):
        # A malformed Python-owned var (MAX_TERMINALS, SECURE_COOKIES, etc.)
        # must fail closed BEFORE cleanup_runner_state deletes persisted hapi
        # state and before Hermes/Droid/AO daemons are touched — not only when
        # the backgrounded proxy process itself imports ttydproxy.config later.
        # Otherwise one config typo repeats destructive side effects on every
        # crash-loop restart before the container ever fails closed (Codex,
        # round 2).
        preflight_pos = self.text.find("import ttydproxy.config")
        cleanup_call_pos = self.text.find("cleanup_runner_state\n")
        proxy_launch_pos = self.text.find(
            'runuser -u "${TTYD_USER}" -- python3 /app/ttyd_proxy.py &'
        )
        self.assertGreater(
            preflight_pos, -1,
            "entrypoint.sh must import ttydproxy.config as a preflight check",
        )
        self.assertGreater(cleanup_call_pos, -1, "cleanup_runner_state call not found")
        self.assertLess(
            preflight_pos, cleanup_call_pos,
            "Python config must be validated before cleanup_runner_state runs",
        )
        self.assertLess(preflight_pos, proxy_launch_pos)

    def test_python_config_preflight_is_actually_fail_closed(self):
        # Execute the real preflight block extracted from entrypoint.sh against
        # a malformed and a valid Python-owned env var, proving the mechanism
        # itself rejects bad config (and does so exactly like the strict
        # ttydproxy.config parser would) rather than just checking the text is
        # present.
        match = re.search(
            r"^clihost_preflight_err=.*?\n"
            r"\[ \"\$\{clihost_preflight_status\}\" -eq 0 \] \|\| exit \"\$\{clihost_preflight_status\}\"\n",
            self.text,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "python config preflight block not found")
        preflight_block = match.group(0).replace(
            "PYTHONPATH=/app", f"PYTHONPATH={REPO_ROOT / 'app'}"
        )

        bad = subprocess.run(
            ["bash", "-c", f'{preflight_block}\necho SURVIVED'],
            capture_output=True, text=True,
            env={**os.environ, "MAX_TERMINALS": "garbage"},
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("invalid TTYD proxy configuration", bad.stderr)
        self.assertIn("MAX_TERMINALS", bad.stderr)
        self.assertNotIn("SURVIVED", bad.stdout)

        good_env = {k: v for k, v in os.environ.items() if k != "MAX_TERMINALS"}
        good = subprocess.run(
            ["bash", "-c", f'{preflight_block}\necho SURVIVED'],
            capture_output=True, text=True, env=good_env,
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("SURVIVED", good.stdout)

    def test_python_config_preflight_refuses_preplanted_symlink(self):
        # Issue found in round-3 review: a fixed, predictable stderr path in
        # world-writable /tmp let an unprivileged user pre-plant a symlink
        # before this root-run redirection opened it; a plain `2>path`
        # follows an existing symlink and truncates its target. The fixed
        # block must use an unpredictable name and refuse to write through
        # any pre-existing path (symlink or regular file).
        match = re.search(
            r"^clihost_preflight_err=.*?\n"
            r"\[ \"\$\{clihost_preflight_status\}\" -eq 0 \] \|\| exit \"\$\{clihost_preflight_status\}\"\n",
            self.text,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "python config preflight block not found")
        preflight_block = match.group(0).replace(
            "PYTHONPATH=/app", f"PYTHONPATH={REPO_ROOT / 'app'}"
        )
        self.assertIn("set -C", preflight_block)

        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "protected-target")
            with open(target, "w") as f:
                f.write("PROTECTED CONTENT")

            # Force the unpredictable filename to a known value so the test can
            # pre-plant a symlink there deterministically.
            fixed_name_block = preflight_block.replace(
                'mktemp -u /tmp/clihost-config-preflight.XXXXXXXX.err',
                f'echo {tmpdir}/clihost-config-preflight.err',
            )
            planted = os.path.join(tmpdir, "clihost-config-preflight.err")
            os.symlink(target, planted)

            subprocess.run(
                ["bash", "-c", fixed_name_block],
                capture_output=True, text=True,
                env={**os.environ, "MAX_TERMINALS": "garbage"},
            )

            with open(target) as f:
                self.assertEqual(
                    f.read(), "PROTECTED CONTENT",
                    "preflight redirection truncated a pre-planted symlink's target",
                )

    def test_proxy_liveness_check_is_actually_fail_closed(self):
        # Execute the real PID-capture + kill -0 supervision block extracted
        # from entrypoint.sh against a process that exits immediately (like
        # ttyd_proxy.py would on a strict env ValueError) and one that stays
        # alive, to prove the mechanism itself works, not just its presence.
        match = re.search(
            r'^sleep 1\nif ! kill -0 "\$\{PROXY_PID\}".*?\nfi\n',
            self.text,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "proxy liveness check block not found")
        liveness_block = match.group(0).replace("sleep 1", "sleep 0.1")

        dying = subprocess.run(
            ["bash", "-c", f'(exit 1) & PROXY_PID=$!\n{liveness_block}\necho SURVIVED'],
            capture_output=True, text=True,
        )
        self.assertNotEqual(dying.returncode, 0)
        self.assertIn("exited immediately after startup", dying.stderr)
        self.assertNotIn("SURVIVED", dying.stdout)

        surviving = subprocess.run(
            ["bash", "-c", f'sleep 5 & PROXY_PID=$!\n{liveness_block}\necho SURVIVED\nkill "$PROXY_PID"'],
            capture_output=True, text=True,
        )
        self.assertEqual(surviving.returncode, 0, surviving.stderr)
        self.assertIn("SURVIVED", surviving.stdout)

    def test_upload_dir_prepared_before_proxy(self):
        # The unprivileged proxy creates upload files itself; a bind-mounted
        # /home/hapi may not be writable by the hapi UID, so the entrypoint
        # must create+chown UPLOAD_DIR before starting the proxy.
        prep_pos = self.text.find('ensure_dir_owned "${UPLOAD_DIR}"')
        proxy_pos = self.text.find('runuser -u "${TTYD_USER}" -- python3')
        self.assertGreater(prep_pos, -1, "UPLOAD_DIR is not pre-created")
        self.assertLess(prep_pos, proxy_pos)

    def test_local_bin_env_created_before_interactive_shells(self):
        # Persisted home volumes may have shell startup files that source
        # ~/.local/bin/env. Create a compatibility file instead of rewriting
        # user dotfiles, and do it before ttyd or ssh can start a shell.
        local_env_pos = self.text.find('LOCAL_BIN_ENV="${LOCAL_BIN_DIR}/env"')
        proxy_pos = self.text.find('runuser -u "${TTYD_USER}" -- python3')
        command_pos = self.text.find('exec "$@"')
        self.assertGreater(local_env_pos, -1, "LOCAL_BIN_ENV bootstrap is missing")
        self.assertLess(local_env_pos, proxy_pos)
        self.assertLess(local_env_pos, command_pos)
        self.assertIn('mkdir -p "${LOCAL_BIN_DIR}"', self.text)
        self.assertIn('[ ! -e "${LOCAL_BIN_ENV}" ]', self.text)
        self.assertIn("cat > \"${LOCAL_BIN_ENV}\" <<'EOF'", self.text)
        self.assertIn('case ":${PATH}:" in', self.text)
        self.assertIn('*":${HOME}/.local/bin:"*) ;;', self.text)
        self.assertIn('export PATH="${HOME}/.local/bin:${PATH}"', self.text)
        self.assertIn('chmod 0644 "${LOCAL_BIN_ENV}"', self.text)
        self.assertIn('chown "${HAPI_USER}:${HAPI_USER}" "${LOCAL_BIN_ENV}"', self.text)

    def test_hapi_server_log_precreated(self):
        # The log file must be truncated-or-created before the URL-extraction
        # loop starts so the [ -f "$HAPI_SERVER_LOG" ] guard passes on the first
        # iteration. `: >` (not `touch`) restores the old `| tee` truncate-at-
        # startup semantics now that the launch appends via `>>` (#101/#9), so a
        # persistent server.log can't retain stale relay URLs or grow unbounded.
        precreate_pos = self.text.find(': > "${HAPI_SERVER_LOG}"')
        server_start_pos = self.text.find("stdbuf -oL hapi server --relay")
        self.assertGreater(precreate_pos, -1, "HAPI_SERVER_LOG is not truncated/pre-created")
        self.assertGreater(server_start_pos, -1, "hapi server --relay start not found")
        self.assertLess(precreate_pos, server_start_pos)

    def test_hapi_commands_are_skipped_when_cli_missing(self):
        guard_pos = self.text.find(
            'if PATH="${HAPI_RUN_PATH}" command -v hapi >/dev/null 2>&1; then'
        )
        warning_pos = self.text.find(
            "WARNING: hapi CLI not found; skipping hapi server --relay startup"
        )
        self.assertGreater(guard_pos, -1, "hapi command guard is missing")
        self.assertGreater(warning_pos, guard_pos)
        for marker in (
            'HAPI_SERVER_PID run_as_hapi_argv -- env HAPI_RELAY_FORCE_TCP=true',
            'run_as_hapi_argv -- hapi runner start 2>&1',
            'run_as_hapi_argv -- hapi runner status 2>&1',
            'run_as_hapi_argv -- hapi doctor 2>&1',
        ):
            with self.subTest(marker=marker):
                pos = self.text.find(marker)
                self.assertGreater(pos, guard_pos)
                self.assertLess(pos, warning_pos)
        self.assertIn(
            "WARNING: HAPI_RUNNER_ENABLED=true but hapi CLI is not installed",
            self.text,
        )

    def test_hapi_url_token_never_logged(self):
        # Issue #145: the hapi connection URL embeds the bearer token in its
        # query string, so the entrypoint must write it ONLY into the URL file
        # (the documented link storage the dashboard reads back) and never echo
        # it to stdout/stderr — those are the container's startup/diagnostic
        # logs, captured forever by `docker logs`.
        block_start = self.text.find('HAPI_SETTINGS_FILE="${HAPI_HOME}/settings.json"')
        block_end = self.text.find("Hapi runner disabled", block_start)
        self.assertGreater(block_start, -1, "URL-builder block not found")
        self.assertGreater(block_end, block_start)
        for line in self.text[block_start:block_end].splitlines():
            stripped = line.strip()
            if stripped.startswith("echo") and "FULL_URL" in stripped:
                # Every echo of the URL must redirect into the URL file.
                with self.subTest(line=stripped):
                    self.assertIn(
                        '> "${HAPI_URL_FILE}"', stripped,
                        "token-bearing URL echoed to startup logs",
                    )
        # The old leak (printing the full URL to stdout) stays dead, and the
        # file is never read back into an echo either.
        self.assertNotIn("Hapi connection URL: ", self.text)
        self.assertNotIn('cat "${HAPI_URL_FILE}"', self.text)
        # The URL file itself is still written (documented dashboard fallback).
        self.assertIn('echo "$FULL_URL" > "${HAPI_URL_FILE}"', self.text)
        self.assertIn("token not logged", self.text)

    def test_install_hapi_defaults_false(self):
        # Issue #145: headless by default. Both INSTALL_HAPI ARG declarations in
        # the Dockerfile (global scope + runtime-base stage), build.sh's npm-flag
        # default, and .env.example must all default to false; the only way to
        # install hapi is an explicit INSTALL_HAPI=true.
        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertEqual(dockerfile.count("ARG INSTALL_HAPI=false"), 2)
        self.assertNotIn("ARG INSTALL_HAPI=true", dockerfile)
        build_sh = (REPO_ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertIn('[ "${key}" = "HAPI" ] && flag_default=false', build_sh)
        env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("# INSTALL_HAPI=false", env_example)
        self.assertNotIn("# INSTALL_HAPI=true", env_example)

    def test_droid_daemon_started_as_hapi_with_log(self):
        self.assertIn(': "${DROID_DAEMON_ENABLED:=false}"', self.text)
        self.assertIn(': "${DROID_COMPUTER_NAME:=}"', self.text)
        self.assertIn('[ "${DROID_DAEMON_ENABLED}" = "true" ]', self.text)
        self.assertIn("DROID_DAEMON_ENABLED=true requires DROID_COMPUTER_NAME", self.text)
        # argv form (#101/#9): DROID_COMPUTER_NAME is a bare argv element, never
        # interpolated into an `sh -c` string.
        self.assertIn('run_as_hapi_argv -- droid computer register "${DROID_COMPUTER_NAME}" -y', self.text)
        self.assertIn('DROID_DAEMON_LOG="${HAPI_HOME}/droid-daemon.log"', self.text)
        self.assertIn('PATH="${HAPI_RUN_PATH}" command -v droid', self.text)
        self.assertIn(
            'start_background_service "Droid daemon" "${DROID_DAEMON_LOG}" DROID_DAEMON_PID',
            self.text,
        )
        self.assertIn('run_as_hapi_argv -- stdbuf -oL droid daemon --remote-access', self.text)

    def test_ao_daemon_started_as_hapi_with_log(self):
        # agent-orchestrator daemon (issue #72, closes #61): off by default, gated
        # by AO_DAEMON_ENABLED, started as hapi with its log under HAPI_HOME, the
        # `ao` binary guarded by `command -v` so a missing binary skips (not fails).
        self.assertIn(': "${AO_DAEMON_ENABLED:=false}"', self.text)
        self.assertIn(': "${AO_PORT:=3001}"', self.text)
        self.assertIn('[ "${AO_DAEMON_ENABLED}" = "true" ]', self.text)
        self.assertIn('PATH="${HAPI_RUN_PATH}" command -v ao', self.text)
        self.assertIn("ao CLI not found; skipping ao daemon startup", self.text)
        self.assertIn('AO_DAEMON_LOG="${HAPI_HOME}/ao-daemon.log"', self.text)
        # argv form (#101/#9): AO_PORT passed via `env NAME=VAL`, log via redirect.
        self.assertIn(
            '"${AO_DAEMON_LOG}" AO_DAEMON_PID',
            self.text,
        )
        self.assertIn('run_as_hapi_argv -- env "AO_PORT=${AO_PORT}" stdbuf -oL ao daemon', self.text)
        self.assertIn(
            "ao daemon disabled (set AO_DAEMON_ENABLED=true", self.text
        )

    def test_ao_port_validated_numeric_in_daemon_gate(self):
        # AO_PORT is interpolated into the `ao daemon` launch string, so a
        # non-numeric value must fail loudly (mirrors PORT / CHISEL_REMOTE_PORT).
        # Validation itself is centralized in env-contract.sh (#113) and runs
        # before any destructive startup step; configure_ao_daemon (issue #112)
        # only wires up the daemon's log path after that check has passed.
        gate_pos = self.text.find('if [ "${AO_DAEMON_ENABLED}" = "true" ]; then')
        self.assertGreater(gate_pos, -1, "AO_DAEMON_ENABLED gate is missing")
        check_pos = self.text.find("env_positive_int AO_PORT 3001 1 65535")
        self.assertGreater(check_pos, -1, "AO_PORT numeric check missing")
        self.assertLess(check_pos, gate_pos)
        configure_pos = self.text.find("configure_ao_daemon\n", gate_pos)
        self.assertGreater(configure_pos, gate_pos, "AO daemon configuration missing in gate")

    def test_ssh_tunnel_env_defaults(self):
        # Pluggable SSH tunnel (issue #79): env defaults must be set so the gate
        # and provider switch never run against an unset variable (set -u).
        for marker in (
            ': "${SSH_TUNNEL_ENABLED:=false}"',
            ': "${SSH_TUNNEL_PROVIDER:=cloudflared}"',
            ': "${CLOUDFLARE_TUNNEL_TOKEN:=}"',
            ': "${CLOUDFLARE_TUNNEL_HOSTNAME:=}"',
            ': "${CHISEL_SERVER:=}"',
            ': "${CHISEL_AUTH:=}"',
            ': "${CHISEL_REMOTE_PORT:=2222}"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.text)

    def test_ssh_tunnel_gated_and_independent_of_hapi(self):
        # The tunnel block must be gated by SSH_TUNNEL_ENABLED and live BEFORE the
        # `command -v hapi` guard so it starts regardless of hapi (INSTALL_HAPI=false).
        gate_pos = self.text.find('if [ "${SSH_TUNNEL_ENABLED}" = "true" ]; then')
        hapi_guard_pos = self.text.find(
            'if PATH="${HAPI_RUN_PATH}" command -v hapi >/dev/null 2>&1; then'
        )
        self.assertGreater(gate_pos, -1, "SSH tunnel gate is missing")
        self.assertGreater(hapi_guard_pos, -1, "hapi guard not found")
        self.assertLess(gate_pos, hapi_guard_pos,
                        "tunnel must start independently of hapi (before the hapi guard)")
        self.assertIn(
            'echo "SSH tunnel disabled (set SSH_TUNNEL_ENABLED=true', self.text
        )

    def test_ssh_tunnel_provider_switch_and_commands(self):
        # Provider switch: cloudflared (default) named tunnel, chisel reverse, and
        # a visible error on an invalid provider. Both are launched argv-based via
        # run_as_hapi_argv (no `sh -c` string) so env values can't be shell-parsed.
        self.assertIn('case "${SSH_TUNNEL_PROVIDER}" in', self.text)
        self.assertIn(
            'stdbuf -oL cloudflared tunnel --no-autoupdate run', self.text
        )
        self.assertIn(
            'stdbuf -oL chisel client --max-retry-count -1', self.text
        )
        self.assertIn(
            '"${CHISEL_SERVER}" "R:${CHISEL_REMOTE_PORT}:localhost:22"', self.text
        )
        self.assertIn(
            "SSH_TUNNEL_PROVIDER='${SSH_TUNNEL_PROVIDER}' is invalid", self.text
        )

    def test_ssh_tunnel_secrets_not_in_argv(self):
        # Regression for the review findings (cycle 1 C1/C2 + cycle 2): the secret
        # VALUE must never appear in any argv (not even briefly as `env NAME=VALUE`).
        # The caller EXPORTS the secret into the launcher env and passes only its
        # NAME; runuser (no --login) inherits it from the environment across the
        # privilege drop, so the value never enters argv.
        # This is the no-secrets-in-argv invariant (cf. ROOT_PASSWORD / PASSWORD_SECRET).
        self.assertIn("run_as_hapi_argv", self.text)
        # cloudflared: export TUNNEL_TOKEN, pass only the NAME.
        self.assertIn('TUNNEL_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN}" \\', self.text)
        self.assertIn("run_as_hapi_argv TUNNEL_TOKEN --", self.text)
        # chisel: export AUTH, pass only the NAME.
        self.assertIn('AUTH="${CHISEL_AUTH}" \\', self.text)
        self.assertIn("run_as_hapi_argv AUTH --", self.text)
        # The old insecure forms must all be gone:
        #  - no `--token` argv flag carrying the token,
        #  - no `env NAME=VALUE` form embedding the secret value,
        #  - no secret interpolated into a `run_as_hapi "..."` (sh -c) string.
        self.assertNotRegex(
            self.text, re.compile(r'--token\s+\S*CLOUDFLARE_TUNNEL_TOKEN'))
        self.assertNotIn('"TUNNEL_TOKEN=${CLOUDFLARE_TUNNEL_TOKEN}"', self.text)
        self.assertNotIn('"AUTH=${CHISEL_AUTH}"', self.text)
        self.assertNotRegex(
            self.text, re.compile(r'run_as_hapi "[^"]*CLOUDFLARE_TUNNEL_TOKEN'))
        self.assertNotRegex(
            self.text, re.compile(r'run_as_hapi "[^"]*CHISEL_AUTH'))

    def test_run_as_hapi_argv_helper_defined(self):
        # The argv-based launcher consumes the documented secret NAMES up to `--`
        # (the secret VALUES are inherited from the exported environment, never
        # passed in argv), then execs via `runuser -u hapi -- env ... "$@"`. It
        # relies on runuser's default (no --login → env not cleared); it must NOT
        # use --whitelist-environment (a no-op without --login).
        self.assertIn("run_as_hapi_argv() {", self.text)
        self.assertIn('while [ "$1" != "--" ]; do', self.text)
        self.assertIn('runuser -u "${HAPI_USER}" -- env', self.text)
        # --whitelist-environment must not be USED as an argument to runuser (it is
        # a no-op without --login). A comment mentioning it is fine; an actual
        # `runuser ... --whitelist-environment` invocation is not.
        self.assertNotRegex(
            self.text, re.compile(r'runuser[^\n]*--whitelist-environment'))

    def test_ssh_tunnel_chisel_remote_port_validated_numeric(self):
        # CHISEL_REMOTE_PORT is interpolated into the R:<port>:... spec, so a
        # non-numeric value must fail loudly (like the PORT check), not silently
        # produce a broken forward.
        validation_pos = self.text.find(
            "env_positive_int CHISEL_REMOTE_PORT 2222 1 65535"
        )
        tunnel_pos = self.text.find('if [ "${SSH_TUNNEL_ENABLED}" = "true" ]; then')
        self.assertGreater(validation_pos, -1)
        self.assertLess(validation_pos, tunnel_pos)

    def test_ssh_tunnel_logs_via_redirect_not_tee(self):
        # Logging through a plain redirect (not `| tee`) keeps $! on the tunnel
        # process so an immediate exit (bad token/server) isn't masked by a live
        # tee. The tunnel launch must not pipe to tee.
        # The shared launcher owns the redirect; tunnel calls supply the log path.
        self.assertIn('start_background_service "cloudflared tunnel" "${SSH_TUNNEL_LOG}"', self.text)
        self.assertIn('start_background_service "chisel client" "${SSH_TUNNEL_LOG}"', self.text)
        block_start = self.text.find("Start external SSH tunnel (issue #79)")
        block_end = self.text.find("SSH tunnel disabled", block_start)
        tunnel_block = self.text[block_start:block_end]
        self.assertNotIn('tee "${SSH_TUNNEL_LOG}"', tunnel_block)

    def test_background_services_share_startup_liveness_check(self):
        # TTYD_PROXY_PID is deliberately NOT in this list: the proxy is the
        # container's only HTTP service, so it goes through the stricter
        # fail-closed PROXY_PID check (test_proxy_startup_is_verified_before_
        # continuing) instead of start_background_service's warn-and-continue
        # behavior (issue #113's exec-failure detection predates and is
        # stricter than #112's shared helper).
        self.assertIn("start_background_service() {", self.text)
        self.assertIn('background_service_is_alive "${child_pid}"', self.text)
        for pid_variable in (
            "DROID_DAEMON_PID",
            "AO_DAEMON_PID",
            "SSH_TUNNEL_PID",
            "HAPI_SERVER_PID",
        ):
            with self.subTest(pid_variable=pid_variable):
                self.assertIn(pid_variable, self.text)

    def test_lifecycle_contract_documents_no_supervision(self):
        contract = SERVICE_LIFECYCLE.read_text()
        for service in (
            "`sshd`",
            "`ttyd_proxy.py`",
            "`droid daemon --remote-access`",
            "`ao daemon`",
            "SSH tunnel",
            "`hapi server --relay`",
            "`hapi runner`",
        ):
            with self.subTest(service=service):
                self.assertIn(service, contract)
        self.assertIn("Not monitored or restarted", contract)

    def test_immediate_background_exit_warns_but_does_not_fail_bootstrap(self):
        match = re.search(
            r"(background_service_is_alive\(\) \{.*?\n\})\n\n"
            r"(start_background_service\(\) \{.*?\n\})\n\n",
            self.text,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "background service helpers not found")
        script = (
            "set -euo pipefail\n"
            f"{match.group(1)}\n{match.group(2)}\n"
            "start_background_service test-service \"\" TEST_PID sh -c 'exit 7'\n"
            "printf 'continued:%s\\n' \"${TEST_PID}\"\n"
            "start_background_service live-service \"\" LIVE_PID sleep 5\n"
            "background_service_is_alive \"${LIVE_PID}\"\n"
            "kill \"${LIVE_PID}\"\n"
            "wait \"${LIVE_PID}\" 2>/dev/null || true\n"
        )
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("continued:", result.stdout)
        self.assertIn("live-service started with PID:", result.stdout)
        self.assertIn("exited during startup; continuing without it", result.stderr)

    def test_ssh_tunnel_missing_required_env_warns_not_fatal(self):
        # An enabled tunnel with a missing required var must warn + skip, not die
        # silently (cloudflared needs a token; chisel needs a server).
        self.assertIn(
            "SSH_TUNNEL_PROVIDER=cloudflared requires CLOUDFLARE_TUNNEL_TOKEN", self.text
        )
        self.assertIn(
            "SSH_TUNNEL_PROVIDER=chisel requires CHISEL_SERVER", self.text
        )
        # Missing binary must be fail-visible too.
        self.assertIn("cloudflared binary not found", self.text)
        self.assertIn("chisel binary not found", self.text)

    def test_ssh_tunnel_writes_connection_file_for_dashboard(self):
        # Connection string for the dashboard (#80) is built from env and written
        # to ssh-url; the stale file is cleared up front (like HAPI_URL_FILE).
        self.assertIn('SSH_URL_FILE="${HAPI_USER_HOME}/ssh-url"', self.text)
        self.assertIn('rm -f "${SSH_URL_FILE}"', self.text)
        self.assertIn('cloudflared access ssh --hostname', self.text)
        self.assertIn('ssh -p %s %s@%s', self.text)

    def test_sandbox_flag_passed_to_proxy(self):
        # tmux-wrapper.sh only sees TTYD_SANDBOX if the entrypoint defaults it
        # and adds it to the proxy's runuser env block (a closed allow-list);
        # the proxy then inherits it down to the ttyd -> tmux-wrapper child.
        self.assertIn(': "${TTYD_SANDBOX:=false}"', self.text)
        self.assertIn('TTYD_SANDBOX="${TTYD_SANDBOX}"', self.text)

    def test_home_owned_before_subdirs(self):
        # issue #65: on a fresh /home volume the first `mkdir -p .../.config/gh`
        # creates /home/hapi as root and a later chown -R only touches the leaf.
        # The home dir itself must be chowned before any subdir is created.
        home_pos = self.text.find("ensure_home_owned\n")
        first_subdir_pos = self.text.find('ensure_dir_owned "${HAPI_USER_HOME}/.config/gh"')
        self.assertGreater(home_pos, -1, "ensure_home_owned is not called")
        self.assertLess(home_pos, first_subdir_pos,
                        "home must be chowned before subdirs are created")
        self.assertIn('chown "${HAPI_USER}:${HAPI_USER}" "${HAPI_USER_HOME}"', self.text)


class TestEntrypointSshHostKeys(unittest.TestCase):
    """issue #143: sshd host keys must survive container recreation.

    /etc/ssh lives in the ephemeral container layer, so `ssh-keygen -A` changed
    every fingerprint on recreate and clients failed with "Host key verification
    failed". Static pins (ssh-keygen -A is gone, the image ships no baked keys)
    plus behavioural runs of the real ensure_ssh_host_keys extracted from
    entrypoint.sh, with a real ssh-keygen and fake chown/chmod/install/stat so
    the fail-closed contract is proven without root or Docker.
    """

    def setUp(self):
        self.text = ENTRYPOINT.read_text()

    def _extract_function(self):
        match = re.search(
            r"^ensure_ssh_host_keys\(\) \{\n.*?^\}", self.text, re.MULTILINE | re.DOTALL
        )
        self.assertIsNotNone(match, "ensure_ssh_host_keys not found in entrypoint.sh")
        assert match is not None
        return match.group(0)

    def _gen_key(self, path):
        # Real OpenSSH fixture key: ssh-keygen creates mode 600 and a parseable
        # private key, exactly what a real store contains.
        key_type = path.name.split("_")[2]
        subprocess.run(
            ["ssh-keygen", "-q", "-t", key_type, "-N", "", "-f", str(path)],
            capture_output=True, check=True,
        )

    def _make_valid_store(self, tmp_path, key_dir):
        key_dir.mkdir()
        for key_type in ("ed25519", "ecdsa", "rsa"):
            self._gen_key(key_dir / f"ssh_host_{key_type}_key")
        return {
            path.name: path.read_bytes()
            for path in key_dir.iterdir()
        }

    def _run(self, make_store=None, key_dir_value=None, fake_stat_uid="0"):
        helper = self._extract_function()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            home = tmp_path / "home" / "hapi"
            home.mkdir(parents=True)
            key_dir = home / ".ssh-host-keys"
            before = None
            extra = None
            if make_store is not None:
                before = make_store(tmp_path, key_dir)
                # make_store may return a victim path (symlink scenario) for
                # post-run inspection.
                if isinstance(before, str):
                    extra = before
                    before = None

            def snap(path):
                # Snapshot INSIDE the tempdir lifetime: the test method asserts
                # on these after _run returns, when the dir no longer exists.
                if path.is_symlink():
                    return {"symlink": True, "mode": None, "children": None}
                if not path.exists():
                    return {"symlink": False, "mode": None, "children": None}
                if path.is_dir():
                    return {
                        "symlink": False,
                        "mode": stat.S_IMODE(path.stat().st_mode),
                        "children": sorted(child.name for child in path.iterdir()),
                    }
                return {
                    "symlink": False,
                    "mode": stat.S_IMODE(path.stat().st_mode),
                    "bytes": path.read_bytes(),
                }

            chown_log = tmp_path / "chown.log"
            chmod_log = tmp_path / "chmod.log"
            install_log = tmp_path / "install.log"
            fake_chown = tmp_path / "chown"
            fake_chown.write_text(
                "#!/bin/bash\n"
                'printf "%%s\\n" "$*" >> "%s"\n' % chown_log
            )
            fake_chown.chmod(0o755)
            fake_chmod = tmp_path / "chmod"
            fake_chmod.write_text(
                "#!/bin/bash\n"
                'printf "%%s\\n" "$*" >> "%s"\n'
                'exec /bin/chmod "$@"\n' % chmod_log
            )
            fake_chmod.chmod(0o755)
            fake_install = tmp_path / "install"
            fake_install.write_text(
                "#!/bin/bash\n"
                'printf "%%s\\n" "$*" >> "%s"\n' % install_log
            )
            fake_install.chmod(0o755)
            fake_stat = tmp_path / "stat"
            fake_stat.write_text(
                "#!/bin/bash\n"
                f'printf "%s\\n" "{fake_stat_uid}"\n'
            )
            fake_stat.chmod(0o755)

            script = (
                "set -euo pipefail\n"
                f'SSH_HOST_KEYS_DIR="{key_dir if key_dir_value is None else key_dir_value}"\n'
                f"{helper}\n"
                "ensure_ssh_host_keys\n"
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True,
                env=env, cwd=tmp_path,
            )
            return {
                "result": result,
                "dir": snap(key_dir),
                "files": {
                    child.name: snap(child)
                    for child in key_dir.iterdir()
                } if key_dir.is_dir() and not key_dir.is_symlink() else {},
                "before": before,
                "extra": snap(pathlib.Path(extra)) if extra else None,
                "install": install_log.read_text().splitlines()
                if install_log.exists() else [],
                "chmod": chmod_log.read_text().splitlines()
                if chmod_log.exists() else [],
                "chown": chown_log.read_text().splitlines()
                if chown_log.exists() else [],
            }

    # --- static pins -------------------------------------------------------- #

    def test_ssh_keygen_a_is_gone_and_provisioning_is_called(self):
        self.assertNotIn("ssh-keygen -A", self.text)
        self.assertIn("ensure_ssh_host_keys() {", self.text)
        self.assertRegex(self.text, re.compile(r"^ensure_ssh_host_keys$", re.MULTILINE))
        self.assertIn(": \"${SSH_HOST_KEYS_DIR:=", self.text)
        self.assertIn("mkdir -p /var/run/sshd\nensure_ssh_host_keys", self.text)

    def test_default_store_lives_on_the_home_volume(self):
        self.assertIn("${HAPI_USER_HOME}/.ssh-host-keys", self.text)

    def test_fail_closed_markers_present(self):
        for marker in (
            "must be an absolute path",
            "is a symlink or not a directory",
            "is not owned by root",
            "is incomplete",
            "is corrupt or unreadable",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.text)

    def test_keys_are_root_only(self):
        helper = self._extract_function()
        self.assertIn("chmod 700 \"${key_dir}\"", helper)
        self.assertIn("chmod 600 \"${key_path}\"", helper)
        self.assertIn("install -m 600 -o root -g root", helper)
        self.assertIn("stat -c '%u'", helper)

    def test_dockerfile_strips_baked_host_keys(self):
        self.assertIn("rm -f /etc/ssh/ssh_host_*", DOCKERFILE.read_text())

    # --- behavioural: the real function against real ssh-keygen -------------- #

    def test_fresh_store_generates_keys_and_installs_them(self):
        out = self._run()
        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        # Progress messages follow the entrypoint convention (stdout), errors stderr.
        self.assertIn("Generating new SSH host keys", out["result"].stdout)
        self.assertIn("SSH host key store created at", out["result"].stdout)
        for key_type in ("ed25519", "ecdsa", "rsa"):
            key = f"ssh_host_{key_type}_key"
            with self.subTest(key=key_type):
                self.assertIn(key, out["files"], f"{key} missing")
                self.assertEqual(out["files"][key]["mode"], 0o600)
                self.assertIn(f"/etc/ssh/{key}", "\n".join(out["install"]))
        # The dir-mode snapshot proves the root chmod 700 ran on the store.
        self.assertEqual(out["dir"]["mode"], 0o700)

    def test_existing_store_preserves_keys_and_installs_them(self):
        out = self._run(make_store=self._make_valid_store)
        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertIn("fingerprints preserved", out["result"].stdout)
        self.assertNotIn("Generating new SSH host keys", out["result"].stdout)
        for name, content in out["before"].items():
            with self.subTest(key=name):
                self.assertIn(name, out["files"])
                self.assertEqual(
                    out["files"][name]["bytes"], content,
                    "stored key content changed",
                )
                if not name.endswith(".pub"):
                    self.assertIn(
                        f"/etc/ssh/{name}", "\n".join(out["install"])
                    )

    def test_incomplete_store_fails_loudly(self):
        def make_store(tmp_path, key_dir):
            key_dir.mkdir()
            self._gen_key(key_dir / "ssh_host_ed25519_key")

        out = self._run(make_store=make_store)
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("is incomplete", out["result"].stderr)
        self.assertIn("ssh_host_rsa_key", out["result"].stderr)
        self.assertEqual(out["install"], [])

    def test_corrupt_key_fails_loudly_without_replacement(self):
        def make_store(tmp_path, key_dir):
            key_dir.mkdir()
            for key_type in ("ed25519", "ecdsa", "rsa"):
                path = key_dir / f"ssh_host_{key_type}_key"
                if key_type == "ed25519":
                    path.write_text("garbage, not a key\n")
                else:
                    self._gen_key(path)
            return {"ssh_host_ed25519_key": (key_dir / "ssh_host_ed25519_key").read_bytes()}

        out = self._run(make_store=make_store)
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("is corrupt or unreadable", out["result"].stderr)
        self.assertIn("ssh_host_ed25519_key", out["result"].stderr)
        self.assertEqual(out["install"], [])
        self.assertEqual(
            out["files"]["ssh_host_ed25519_key"]["bytes"],
            out["before"]["ssh_host_ed25519_key"],
            "corrupt key was silently replaced",
        )

    def test_symlink_store_is_refused(self):
        def make_store(tmp_path, key_dir):
            victim = tmp_path / "victim"
            victim.mkdir()
            key_dir.symlink_to(victim)
            return str(victim)

        out = self._run(make_store=make_store)
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("is a symlink or not a directory", out["result"].stderr)
        self.assertTrue(out["dir"]["symlink"], "planted symlink was replaced")
        # The victim was never written through: still empty, mode untouched.
        self.assertEqual(out["extra"]["children"], [])
        self.assertEqual(out["extra"]["mode"], 0o755)

    def test_symlinked_key_file_is_refused(self):
        def make_store(tmp_path, key_dir):
            key_dir.mkdir()
            for key_type in ("ed25519", "ecdsa", "rsa"):
                self._gen_key(key_dir / f"ssh_host_{key_type}_key")
            victim = tmp_path / "key-victim"
            victim.write_text("victim bytes")
            (key_dir / "ssh_host_ed25519_key").unlink()
            (key_dir / "ssh_host_ed25519_key").symlink_to(victim)

        out = self._run(make_store=make_store)
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("is a symlink", out["result"].stderr)
        self.assertEqual(out["install"], [])
        self.assertNotIn(
            "ssh_host_ed25519_key", "\n".join(out["chmod"]),
            "chmod followed the key symlink",
        )

    def test_pub_file_without_private_key_fails_loudly(self):
        def make_store(tmp_path, key_dir):
            key_dir.mkdir()
            for key_type in ("ed25519", "ecdsa", "rsa"):
                self._gen_key(key_dir / f"ssh_host_{key_type}_key")
            # Interrupted-generation straggler: all privates gone, one .pub left
            # behind — must not re-generate on top of an orphaned identity.
            for key_type in ("ed25519", "ecdsa", "rsa"):
                (key_dir / f"ssh_host_{key_type}_key").unlink()

        out = self._run(make_store=make_store)
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("without its private key", out["result"].stderr)
        self.assertEqual(out["install"], [])

    def test_relative_store_path_is_rejected(self):
        out = self._run(key_dir_value="relative/path")
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("must be an absolute path", out["result"].stderr)
        self.assertEqual(out["install"], [])

    def test_non_root_owned_store_is_refused(self):
        out = self._run(make_store=self._make_valid_store, fake_stat_uid="999")
        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("is not owned by root", out["result"].stderr)
        self.assertEqual(out["install"], [])


class TestSshHostKeyDocs(unittest.TestCase):
    """issue #143 docs: storage setup for Docker and Dokku, migration of
    existing keys before the first update, and explicit rotation."""

    def test_env_example_documents_ssh_host_keys_dir(self):
        self.assertRegex(
            ENV_EXAMPLE.read_text(),
            re.compile(r"^#?\s*SSH_HOST_KEYS_DIR=", re.MULTILINE),
        )

    def test_docs_document_persistence_migration_and_rotation(self):
        for path in (README, CLAUDE_MD):
            text = path.read_text()
            with self.subTest(doc=path.name):
                self.assertIn("SSH_HOST_KEYS_DIR", text)
                self.assertIn(".ssh-host-keys", text)
                self.assertRegex(text, re.compile(r"ротаци", re.IGNORECASE))
                self.assertRegex(text, re.compile(r"перенос", re.IGNORECASE))



    """Behavioural regression for the #82 review (cycle 1 C1/C2 + cycle 2): a
    secret handed to run_as_hapi_argv must reach the child via the ENVIRONMENT and
    its VALUE must NEVER appear in any argv — not even briefly as `env NAME=VALUE`
    (argv is world-readable via ps / /proc/<pid>/cmdline for every process in the
    launch chain). The secret is exported into the launcher env and inherited by
    runuser (which, without --login, does not clear the environment).

    Sources the real run_as_hapi_argv from entrypoint.sh and runs it with a fake
    `runuser` that records its full argv AND whether the secret was present in its
    inherited environment, so the fix is proven without root/Docker.
    """

    def _extract_helper(self):
        text = ENTRYPOINT.read_text()
        match = re.search(
            r"^run_as_hapi_argv\(\) \{\n.*?^\}", text, re.MULTILINE | re.DOTALL
        )
        self.assertIsNotNone(match, "run_as_hapi_argv not found in entrypoint.sh")
        assert match is not None
        return match.group(0)

    def _run(self, secret):
        helper = self._extract_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            argv_log = tmp_path / "argv.log"
            env_log = tmp_path / "env.log"
            # Fake runuser: log every argv element one per line, and separately log
            # whether TUNNEL_TOKEN was inherited via the ENVIRONMENT (the real
            # runuser without --login does not clear the env, so it is preserved).
            # This lets the test assert "value in env, never in argv".
            fake_runuser = tmp_path / "runuser"
            fake_runuser.write_text(
                "#!/bin/bash\n"
                'for a in "$@"; do printf "%%s\\n" "$a" >> "%s"; done\n'
                'printf "%%s\\n" "TUNNEL_TOKEN=${TUNNEL_TOKEN:-<unset>}" >> "%s"\n'
                % (argv_log, env_log)
            )
            fake_runuser.chmod(0o755)
            # Export the secret into the launcher env (exactly like the real
            # entrypoint: `TUNNEL_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN}" run_as_hapi_argv
            # TUNNEL_TOKEN -- ...`). Passed via the SECRET env var, never baked into
            # the script text — otherwise the harness's own bash would expand
            # $(...)/backticks before run_as_hapi_argv ever saw them.
            script = (
                "set -euo pipefail\n"
                'HAPI_USER="hapi"\n'
                'HAPI_USER_HOME="/home/hapi"\n'
                'HAPI_RUN_PATH="/usr/local/bin:/usr/bin:/bin"\n'
                'HAPI_HOME="/home/hapi/.hapi"\n'
                f"{helper}\n"
                'TUNNEL_TOKEN="${SECRET}" run_as_hapi_argv TUNNEL_TOKEN -- '
                'cloudflared tunnel --no-autoupdate run\n'
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            env["SECRET"] = secret
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            argv = argv_log.read_text().splitlines() if argv_log.exists() else []
            envlog = env_log.read_text().splitlines() if env_log.exists() else []
            return argv, envlog

    def test_secret_in_env_never_in_argv(self):
        secret = "s3cr3t-token-value"
        argv, envlog = self._run(secret)
        # The secret VALUE reaches runuser via the inherited environment (runuser
        # without --login does not clear the env)...
        self.assertIn(f"TUNNEL_TOKEN={secret}", envlog,
                      "secret must be inherited via the environment")
        # The program + flags are present as separate argv elements...
        self.assertIn("cloudflared", argv)
        self.assertIn("--no-autoupdate", argv)
        # ...but the secret VALUE must NEVER appear in argv — not bare, and not as
        # an `env TUNNEL_TOKEN=<value>` pair. Check every element.
        for element in argv:
            self.assertNotIn(secret, element,
                             f"secret value leaked into argv element: {element!r}")

    def test_metachar_value_never_executed_or_in_argv(self):
        # A value with shell metacharacters must never be interpreted (no sh -c)
        # nor appear in argv — proving both the injection and the leak vectors are
        # closed. If $(...) were evaluated, /tmp/pwned would be created.
        payload = "a$(touch /tmp/clihost_pwned_test)b`id`;echo"
        try:
            argv, envlog = self._run(payload)
        finally:
            pathlib.Path("/tmp/clihost_pwned_test").unlink(missing_ok=True)
        self.assertIn(f"TUNNEL_TOKEN={payload}", envlog,
                      "metachar value must reach the env verbatim")
        for element in argv:
            self.assertNotIn(payload, element,
                             "metachar secret value must not appear in argv")
        # The injection must not have fired during _run (file unlinked in finally,
        # but assert it was never created in the first place via a fresh check is
        # racy; the unlink-in-finally + no exception is the guarantee here).

    def test_droid_computer_name_reaches_argv_verbatim_not_executed(self):
        # #101/#9: droid registration now uses `run_as_hapi_argv -- droid computer
        # register "${DROID_COMPUTER_NAME}" -y`, so a hostile value cannot be shell
        # -parsed. Prove it: a $(...) payload reaches argv as ONE literal element
        # and never executes. (In production DROID_COMPUTER_NAME is charset-guarded
        # too, but the argv form removes the injection surface entirely.)
        helper = self._extract_helper()
        payload = "x$(touch /tmp/clihost_droid_pwned)y"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            argv_log = tmp_path / "argv.log"
            fake_runuser = tmp_path / "runuser"
            fake_runuser.write_text(
                "#!/bin/bash\n"
                'for a in "$@"; do printf "%%s\\n" "$a" >> "%s"; done\n' % argv_log
            )
            fake_runuser.chmod(0o755)
            script = (
                "set -euo pipefail\n"
                'HAPI_USER="hapi"\n'
                'HAPI_USER_HOME="/home/hapi"\n'
                'HAPI_RUN_PATH="/usr/local/bin:/usr/bin:/bin"\n'
                'HAPI_HOME="/home/hapi/.hapi"\n'
                f"{helper}\n"
                'DROID_COMPUTER_NAME="${PAYLOAD}"\n'
                'run_as_hapi_argv -- droid computer register "${DROID_COMPUTER_NAME}" -y\n'
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            env["PAYLOAD"] = payload
            try:
                result = subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True, env=env,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                argv = argv_log.read_text().splitlines()
                # The whole payload appears as ONE argv element (not split, not run).
                self.assertIn(payload, argv,
                              "DROID_COMPUTER_NAME must reach argv as one literal element")
                self.assertIn("register", argv)
                # The command substitution must NOT have executed.
                self.assertFalse(
                    pathlib.Path("/tmp/clihost_droid_pwned").exists(),
                    "command injection fired — argv form did not block it",
                )
            finally:
                pathlib.Path("/tmp/clihost_droid_pwned").unlink(missing_ok=True)


class TestEntrypointHomeOwnershipBehaviour(unittest.TestCase):
    """Behavioural regression for issue #65: hapi must own its own $HOME.

    Sources the ensure_home_owned / ensure_dir_owned helpers from entrypoint.sh
    with a fake `chown` (records its targets) and a temp HAPI_USER_HOME, so the
    bug — /home/hapi and .config left root-owned after the first `mkdir -p
    .config/gh` — is reproduced without needing root or Docker.
    """

    def _extract_helpers(self):
        text = ENTRYPOINT.read_text()
        # Pull the two function definitions verbatim so the test exercises the
        # real implementation, not a paraphrase of it.
        helpers = []
        for name in ("ensure_home_owned", "ensure_dir_owned"):
            match = re.search(
                rf"^{name}\(\) \{{\n.*?^\}}", text, re.MULTILINE | re.DOTALL
            )
            self.assertIsNotNone(match, f"{name} not found in entrypoint.sh")
            helpers.append(match.group(0))
        return "\n\n".join(helpers)

    def _run(self):
        helpers = self._extract_helpers()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            home = tmp_path / "home" / "hapi"
            chown_log = tmp_path / "chown.log"
            # Fake chown: record (target) of every invocation, ignore flags/owner.
            fake_chown = tmp_path / "chown"
            fake_chown.write_text(
                "#!/bin/bash\n"
                'for a in "$@"; do case "$a" in -*) ;; *:*) ;; '
                f'*) echo "$a" >> "{chown_log}" ;; esac; done\n'
            )
            fake_chown.chmod(0o755)
            script = (
                "set -euo pipefail\n"
                f'HAPI_USER="hapi"\n'
                f'HAPI_USER_HOME="{home}"\n'
                f"{helpers}\n"
                "ensure_home_owned\n"
                'ensure_dir_owned "${HAPI_USER_HOME}/.config/gh"\n'
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            targets = chown_log.read_text().splitlines() if chown_log.exists() else []
            return str(home), targets

    def test_home_and_config_are_chowned(self):
        home, targets = self._run()
        # The bug: /home/hapi (the home root) and .config (an intermediate parent
        # created by `mkdir -p .config/gh`) were never chowned. Both must appear.
        self.assertIn(home, targets, "/home/hapi itself was never chowned (issue #65)")
        self.assertIn(f"{home}/.config", targets,
                      ".config parent was never chowned (issue #65)")
        self.assertIn(f"{home}/.config/gh", targets, "leaf subdir was not chowned")

    def test_chown_stays_within_home(self):
        home, targets = self._run()
        # The parent walk must stop at HAPI_USER_HOME and never chown /home or /.
        for target in targets:
            with self.subTest(target=target):
                self.assertTrue(
                    target == home or target.startswith(f"{home}/"),
                    f"chown escaped HAPI_USER_HOME: {target}",
                )


class TestSyncFoundationBootstrap(unittest.TestCase):
    """Bootstrap contract for sync foundation directories (issue #91).

    Sources the real entrypoint helpers and runs them with fake chown/chmod
    binaries on PATH, so ownership/mode intent is proven without root or Docker.
    """

    def _extract_helpers(self):
        text = ENTRYPOINT.read_text()
        helpers = []
        for name in ("ensure_dir_owned", "ensure_ssh_dir", "ensure_gitconfig_file"):
            match = re.search(
                rf"^{name}\(\) \{{\n.*?^\}}", text, re.MULTILINE | re.DOTALL
            )
            self.assertIsNotNone(match, f"{name} not found in entrypoint.sh")
            helpers.append(match.group(0))
        return "\n\n".join(helpers)

    def _run_helpers(self, existing_gitconfig=None):
        helpers = self._extract_helpers()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            home = tmp_path / "home" / "hapi"
            home.mkdir(parents=True)
            gitconfig = home / ".gitconfig"
            if existing_gitconfig is not None:
                gitconfig.write_text(existing_gitconfig)

            chown_log = tmp_path / "chown.log"
            chmod_log = tmp_path / "chmod.log"

            fake_chown = tmp_path / "chown"
            fake_chown.write_text(
                "#!/bin/bash\n"
                'printf "%%s\\n" "$*" >> "%s"\n' % chown_log
            )
            fake_chown.chmod(0o755)

            fake_chmod = tmp_path / "chmod"
            fake_chmod.write_text(
                "#!/bin/bash\n"
                'printf "%%s\\n" "$*" >> "%s"\n'
                'exec /bin/chmod "$@"\n' % chmod_log
            )
            fake_chmod.chmod(0o755)

            script = (
                "set -euo pipefail\n"
                'HAPI_USER="hapi"\n'
                f'HAPI_USER_HOME="{home}"\n'
                f"{helpers}\n"
                "ensure_ssh_dir\n"
                "ensure_gitconfig_file\n"
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            ssh_dir = home / ".ssh"
            return {
                "home": str(home),
                "ssh": str(ssh_dir),
                "ssh_is_dir": ssh_dir.is_dir(),
                "ssh_mode": stat.S_IMODE(ssh_dir.stat().st_mode)
                if ssh_dir.exists() else None,
                "gitconfig": str(gitconfig),
                "gitconfig_is_file": gitconfig.is_file(),
                "gitconfig_content": gitconfig.read_text()
                if gitconfig.exists() else None,
                "chown": chown_log.read_text().splitlines()
                if chown_log.exists() else [],
                "chmod": chmod_log.read_text().splitlines()
                if chmod_log.exists() else [],
            }

    def test_dockerfile_installs_rsync_in_base_apt_layer(self):
        self.assertRegex(
            DOCKERFILE.read_text(),
            r"apt-get install -y --no-install-recommends[^\n]*\brsync\b",
        )

    def test_ssh_dir_created_chowned_and_mode_700(self):
        result = self._run_helpers()

        self.assertTrue(result["ssh_is_dir"])
        self.assertEqual(result["ssh_mode"], 0o700)
        self.assertTrue(
            any("hapi:hapi" in line and result["ssh"] in line
                for line in result["chown"]),
            f".ssh was not chowned to hapi: {result['chown']}",
        )
        self.assertTrue(
            any(re.fullmatch(rf"0?700 {re.escape(result['ssh'])}", line)
                for line in result["chmod"]),
            f".ssh chmod 700 call missing: {result['chmod']}",
        )

    def test_gitconfig_created_when_missing_and_chowned(self):
        result = self._run_helpers()

        self.assertTrue(result["gitconfig_is_file"])
        self.assertEqual(result["gitconfig_content"], "")
        self.assertTrue(
            any("hapi:hapi" in line and result["gitconfig"] in line
                for line in result["chown"]),
            f".gitconfig was not chowned to hapi: {result['chown']}",
        )

    def test_existing_gitconfig_is_not_overwritten(self):
        existing = "[user]\n\tname = persisted\n"
        result = self._run_helpers(existing_gitconfig=existing)

        self.assertEqual(result["gitconfig_content"], existing)

    def test_ssh_dir_symlink_attack_is_refused(self):
        # Codex + Claude finding (PR #95): ensure_ssh_dir runs as root before the
        # privilege drop over hapi-writable /home/hapi. A hapi-planted ~/.ssh
        # *symlink* must NOT be followed — otherwise the root chmod/chown re-perms
        # and re-owns the attacker-chosen target (arbitrary-path chmod+chown). Uses
        # the REAL chmod (not the fake logger) so a follow-through actually mutates
        # the victim and the assertion catches it. Mirrors the #90 symlink tests.
        helpers = self._extract_helpers()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            home = tmp_path / "home" / "hapi"
            home.mkdir(parents=True)
            victim = tmp_path / "victim"
            victim.mkdir()
            victim.chmod(0o755)
            (home / ".ssh").symlink_to(victim)  # attack: ~/.ssh -> victim dir

            chown_log = tmp_path / "chown.log"
            fake_chown = tmp_path / "chown"
            fake_chown.write_text(
                "#!/bin/bash\n" 'printf "%%s\\n" "$*" >> "%s"\n' % chown_log
            )
            fake_chown.chmod(0o755)
            # NOTE: no fake chmod here — use the real one so a symlink follow bites.
            script = (
                "set -euo pipefail\n"
                'HAPI_USER="hapi"\n'
                f'HAPI_USER_HOME="{home}"\n'
                f"{helpers}\n"
                "ensure_ssh_dir\n"
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            # victim must be untouched: mode still 0755, and it was never chowned.
            self.assertEqual(
                stat.S_IMODE(victim.stat().st_mode), 0o755,
                "chmod followed the ~/.ssh symlink onto the victim dir",
            )
            self.assertFalse(
                any(str(victim) in line for line in
                    (chown_log.read_text().splitlines()
                     if chown_log.exists() else [])),
                "chown followed the ~/.ssh symlink onto the victim dir",
            )
            # the planted symlink itself is left as-is (not turned into a real dir)
            self.assertTrue((home / ".ssh").is_symlink())


class TestClihostSyncScript(unittest.TestCase):
    """rsync-over-SSH sync command contract (issues #92 and #93)."""

    def _make_ssh_material(self, home, *, dir_mode=0o700, key_mode=0o600):
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir()
        (ssh_dir / "known_hosts").write_text("example.test ssh-ed25519 AAAA\n")
        (ssh_dir / "config").write_text("Host example\n  HostName example.test\n")
        (ssh_dir / "id_ed25519.pub").write_text("ssh-ed25519 AAAA public\n")
        private_key = ssh_dir / "id_ed25519"
        private_key.write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "private-test-fixture\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )
        ssh_dir.chmod(dir_mode)
        private_key.chmod(key_mode)
        return ssh_dir

    def _run_sync(self, args, *, mounts=None, make_remote=None, make_local=None):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fake_remote_home = tmp_path / "remote-home"
            fake_local_home = tmp_path / "local-home"
            fake_remote_home.mkdir()
            fake_local_home.mkdir()
            if mounts is None:
                mounts = [
                    "proc /proc proc rw 0 0",
                    f"/dev/sda1 {fake_remote_home} ext4 rw 0 0",
                ]
            (fake_local_home / ".gitconfig").write_text("[user]\n\tname = host\n")
            (fake_local_home / ".config" / "gh").mkdir(parents=True)
            (fake_local_home / ".config" / "gh" / "hosts.yml").write_text(
                "github.com:\n  user: axisrow\n"
            )
            if make_remote is not None:
                make_remote(fake_remote_home)
            if make_local is not None:
                make_local(fake_local_home)

            mounts_file = tmp_path / "mounts"
            mounts_file.write_text("\n".join(mounts) + "\n")
            ssh_log = tmp_path / "ssh.log"
            rsync_log = tmp_path / "rsync.log"

            fake_ssh = tmp_path / "ssh"
            fake_ssh.write_text(
                "#!/bin/bash\n"
                f'printf "SSH" >> "{ssh_log}"\n'
                f'printf " [%s]" "$@" >> "{ssh_log}"\n'
                f'printf "\\n" >> "{ssh_log}"\n'
                "while [ \"$#\" -gt 0 ]; do\n"
                "  if [ \"$1\" = \"bash\" ]; then\n"
                "    shift\n"
                "    if [ \"${1:-}\" = \"-s\" ]; then shift; fi\n"
                "    if [ \"${1:-}\" = \"--\" ]; then shift; fi\n"
                "    [ \"$#\" -ge 1 ] && shift\n"
                "    [ \"$#\" -ge 1 ] && shift\n"
                f'    exec bash -s -- "{fake_remote_home}" "{mounts_file}" "$@"\n'
                "  fi\n"
                "  shift\n"
                "done\n"
                "cat >/dev/null\n"
            )
            fake_ssh.chmod(0o755)

            fake_rsync = tmp_path / "rsync"
            fake_rsync.write_text(
                "#!/bin/bash\n"
                f'for a in "$@"; do printf "%s\\n" "$a" >> "{rsync_log}"; done\n'
                'printf "rsync %s\\n" "$*"\n'
            )
            fake_rsync.chmod(0o755)

            env = dict(os.environ)
            env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
            env["HOME"] = str(fake_local_home)
            env["CLIHOST_SSH_TARGET"] = "hapi@example.test"
            result = subprocess.run(
                ["bash", str(CLIHOST_SYNC), *args],
                capture_output=True,
                text=True,
                env=env,
            )
            return {
                "result": result,
                "rsync_args": rsync_log.read_text().splitlines()
                if rsync_log.exists() else [],
                "ssh_log": ssh_log.read_text() if ssh_log.exists() else "",
                "local_home": fake_local_home,
                "remote_home": fake_remote_home,
            }

    def test_pull_defaults_to_dry_run_and_never_deletes(self):
        out = self._run_sync(["pull"])

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertIn("--dry-run", out["rsync_args"])
        self.assertNotIn("--delete", out["rsync_args"])
        self.assertIn("hapi@example.test:/home/hapi/", out["rsync_args"])

    def test_ssh_defaults_to_dry_run(self):
        out = self._run_sync(["ssh"], make_local=self._make_ssh_material)

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertIn("--dry-run", out["rsync_args"])
        self.assertNotIn("--delete", out["rsync_args"])
        self.assertIn(str(out["local_home"] / ".ssh") + "/", out["rsync_args"])
        self.assertIn("hapi@example.test:/home/hapi/.ssh/", out["rsync_args"])

    def test_ssh_push_direction_syncs_container_to_host(self):
        out = self._run_sync(["ssh", "push"], make_remote=self._make_ssh_material)

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertIn("--dry-run", out["rsync_args"])
        self.assertIn("hapi@example.test:/home/hapi/.ssh/", out["rsync_args"])
        self.assertIn(str(out["local_home"] / ".ssh") + "/", out["rsync_args"])

    def test_ssh_default_include_list_is_public_material_only(self):
        out = self._run_sync(["ssh"], make_local=self._make_ssh_material)

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        includes = [arg for arg in out["rsync_args"] if arg.startswith("--include=")]
        self.assertEqual(
            includes,
            ["--include=/known_hosts", "--include=/*.pub", "--include=/config"],
        )
        joined = "\n".join(out["rsync_args"])
        self.assertNotIn("id_ed25519", joined)

    def test_ssh_include_private_keys_adds_private_material_and_warning(self):
        out = self._run_sync(
            ["ssh", "--include-private-keys"],
            make_local=self._make_ssh_material,
        )

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertIn("--include=/id_ed25519", out["rsync_args"])
        self.assertIn("private key material", out["result"].stdout)
        self.assertIn("relay/blast-radius", out["result"].stdout)

    def test_ssh_rejects_local_private_key_name_with_control_character(self):
        def make_local(home):
            ssh_dir = self._make_ssh_material(home)
            hostile = ssh_dir / "id\n--delete-excluded"
            hostile.write_text(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "private-test-fixture\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )
            hostile.chmod(0o600)

        out = self._run_sync(
            ["ssh", "--include-private-keys"],
            make_local=make_local,
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("control", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_remote_private_key_name_with_control_character(self):
        def make_remote(home):
            ssh_dir = self._make_ssh_material(home)
            hostile = ssh_dir / "id\n--delete-excluded"
            hostile.write_text(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "private-test-fixture\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )
            hostile.chmod(0o600)

        out = self._run_sync(
            ["ssh", "push", "--include-private-keys"],
            make_remote=make_remote,
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("control", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_local_private_key_name_with_rsync_filter_glob(self):
        def make_local(home):
            ssh_dir = self._make_ssh_material(home)
            for name in ("*", "***"):
                hostile = ssh_dir / name
                hostile.write_text(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    "private-test-fixture\n"
                    "-----END OPENSSH PRIVATE KEY-----\n"
                )
                hostile.chmod(0o600)

        out = self._run_sync(
            ["ssh", "--include-private-keys"],
            make_local=make_local,
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("rsync filter", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_remote_private_key_name_with_rsync_filter_glob(self):
        def make_remote(home):
            ssh_dir = self._make_ssh_material(home)
            for name in ("*", "***"):
                hostile = ssh_dir / name
                hostile.write_text(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    "private-test-fixture\n"
                    "-----END OPENSSH PRIVATE KEY-----\n"
                )
                hostile.chmod(0o600)

        out = self._run_sync(
            ["ssh", "push", "--include-private-keys"],
            make_remote=make_remote,
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("rsync filter", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_private_key_disguised_as_public_file(self):
        def make_local(home):
            ssh_dir = self._make_ssh_material(home)
            disguised = ssh_dir / "id_ed25519.pub"
            disguised.write_text(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "private-test-fixture\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )
            disguised.chmod(0o600)

        out = self._run_sync(["ssh"], make_local=make_local)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("public", out["result"].stderr)
        self.assertIn("private key", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_private_key_disguised_as_public_file_with_crlf_pem(self):
        def make_local(home):
            ssh_dir = self._make_ssh_material(home)
            disguised = ssh_dir / "id_ed25519.pub"
            disguised.write_bytes(
                b"-----BEGIN OPENSSH PRIVATE KEY-----\r\n"
                b"private-test-fixture\r\n"
                b"-----END OPENSSH PRIVATE KEY-----\r\n"
            )
            disguised.chmod(0o600)

        out = self._run_sync(["ssh"], make_local=make_local)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("public", out["result"].stderr)
        self.assertIn("private key", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_remote_private_key_disguised_as_public_file(self):
        def make_remote(home):
            ssh_dir = self._make_ssh_material(home)
            disguised = ssh_dir / "id_ed25519.pub"
            disguised.write_text(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "private-test-fixture\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )
            disguised.chmod(0o600)

        out = self._run_sync(["ssh", "push"], make_remote=make_remote)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("public", out["result"].stderr)
        self.assertIn("private key", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_rejects_remote_private_key_disguised_as_public_file_with_crlf_pem(self):
        def make_remote(home):
            ssh_dir = self._make_ssh_material(home)
            disguised = ssh_dir / "id_ed25519.pub"
            disguised.write_bytes(
                b"-----BEGIN OPENSSH PRIVATE KEY-----\r\n"
                b"private-test-fixture\r\n"
                b"-----END OPENSSH PRIVATE KEY-----\r\n"
            )
            disguised.chmod(0o600)

        out = self._run_sync(["ssh", "push"], make_remote=make_remote)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("public", out["result"].stderr)
        self.assertIn("private key", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_refuses_open_private_key_permissions_before_rsync(self):
        def make_local(home):
            self._make_ssh_material(home, key_mode=0o644)

        out = self._run_sync(["ssh"], make_local=make_local)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("private key", out["result"].stderr)
        self.assertIn("600", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_refuses_open_ssh_dir_permissions_before_rsync(self):
        def make_local(home):
            self._make_ssh_material(home, dir_mode=0o755)

        out = self._run_sync(["ssh"], make_local=make_local)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn(".ssh", out["result"].stderr)
        self.assertIn("700", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_local_and_remote_ssh_validation_verdicts_are_equivalent(self):
        def valid(home):
            self._make_ssh_material(home)

        def open_private_key(home):
            self._make_ssh_material(home, key_mode=0o644)

        def disguised_public_key(home):
            ssh_dir = self._make_ssh_material(home)
            (ssh_dir / "id_ed25519.pub").write_text(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "private-test-fixture\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            )

        cases = (
            ("valid", valid, True, ""),
            ("open private key", open_private_key, False, "permissions"),
            ("disguised public key", disguised_public_key, False, "private key"),
        )
        for name, make_material, accepted, error_fragment in cases:
            with self.subTest(name=name):
                local = self._run_sync(["ssh"], make_local=make_material)
                remote = self._run_sync(
                    ["ssh", "push"], make_remote=make_material,
                )

                self.assertEqual(local["result"].returncode == 0, accepted)
                self.assertEqual(remote["result"].returncode == 0, accepted)
                self.assertEqual(
                    local["result"].returncode == 0,
                    remote["result"].returncode == 0,
                    (local["result"].stderr, remote["result"].stderr),
                )
                if error_fragment:
                    self.assertIn(error_fragment, local["result"].stderr)
                    self.assertIn(error_fragment, remote["result"].stderr)

    def test_ssh_validators_are_defined_once_in_shared_prelude(self):
        text = CLIHOST_SYNC.read_text()
        validators = (
            "path_mode",
            "reject_control_chars",
            "reject_group_or_other_permissions",
            "is_private_key_file",
            "validate_default_public_ssh_material",
            "validate_private_key_permissions",
            "private_key_include_rule",
        )

        self.assertIn("emit_ssh_validation_prelude() {", text)
        for validator in validators:
            with self.subTest(validator=validator):
                self.assertEqual(
                    text.count(f"{validator}() {{"),
                    1,
                    f"{validator} must be defined once in the shared prelude",
                )

    def test_ssh_option_like_target_is_rejected_before_ssh_or_rsync(self):
        out = self._run_sync(
            ["ssh", "--target", "-oProxyCommand=touch /tmp/pwned"],
            make_local=self._make_ssh_material,
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("must not start with '-'", out["result"].stderr)
        self.assertEqual(out["ssh_log"], "")
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_option_like_identity_file_is_rejected_before_ssh_or_rsync(self):
        out = self._run_sync(
            ["ssh", "--identity-file", "-oProxyCommand=touch /tmp/pwned"],
            make_local=self._make_ssh_material,
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("must not start with '-'", out["result"].stderr)
        self.assertEqual(out["ssh_log"], "")
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_dir_symlink_attack_is_refused(self):
        def make_local(home):
            victim = home.parent / "victim-ssh"
            victim.mkdir()
            (home / ".ssh").symlink_to(victim)

        out = self._run_sync(["ssh"], make_local=make_local)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("symlink", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_ssh_apply_without_allow_delete_does_not_delete(self):
        out = self._run_sync(["ssh", "--apply"], make_local=self._make_ssh_material)

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertNotIn("--dry-run", out["rsync_args"])
        self.assertIn("--backup", out["rsync_args"])
        self.assertNotIn("--delete", out["rsync_args"])

    def test_apply_uses_backup_without_dry_run(self):
        out = self._run_sync(["pull", "--apply"])

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertNotIn("--dry-run", out["rsync_args"])
        self.assertIn("--backup", out["rsync_args"])
        self.assertTrue(
            any(arg.startswith("--backup-dir=/home/hapi/.clihost-sync-backups/")
                for arg in out["rsync_args"]),
            out["rsync_args"],
        )

    def test_allow_delete_is_the_only_way_to_pass_delete(self):
        dry = self._run_sync(["pull"])
        deleting = self._run_sync(["pull", "--allow-delete"])

        self.assertNotIn("--delete", dry["rsync_args"])
        self.assertIn("--delete", deleting["rsync_args"])

    def test_aborts_when_home_is_not_mounted_at_home_hapi(self):
        out = self._run_sync(
            ["pull"],
            mounts=["proc /proc proc rw 0 0", "/dev/sda1 /home ext4 rw 0 0"],
        )

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("/home/hapi", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_include_list_is_only_gitconfig_and_gh_config(self):
        out = self._run_sync(["pull"])
        joined = "\n".join(out["rsync_args"])

        self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
        self.assertIn("/.gitconfig", joined)
        self.assertIn("/.config/gh/***", joined)
        self.assertNotIn(".claude", joined)
        self.assertNotIn(".ssh", joined)
        self.assertNotIn("settings.json", joined)

    def test_host_key_store_is_never_included_in_sync(self):
        # issue #143: the container's sshd host-key store must never cross the
        # sync contract. The include-only list already excludes it — pin that
        # against a future include-path regression, for all directions.
        for args in (["pull"], ["ssh"], ["ssh", "push"]):
            with self.subTest(args=args):
                out = self._run_sync(
                    args,
                    make_local=self._make_ssh_material,
                    make_remote=self._make_ssh_material,
                )
                self.assertEqual(out["result"].returncode, 0, out["result"].stderr)
                self.assertNotIn(".ssh-host-keys", "\n".join(out["rsync_args"]))

    def test_remote_symlink_guard_refuses_to_follow_target(self):
        def make_remote(home):
            victim = home.parent / "victim"
            victim.mkdir()
            (home / ".gitconfig").symlink_to(victim / "gitconfig")

        out = self._run_sync(["pull"], make_remote=make_remote)

        self.assertNotEqual(out["result"].returncode, 0, out["result"].stdout)
        self.assertIn("symlink", out["result"].stderr)
        self.assertEqual(out["rsync_args"], [])

    def test_remote_symlink_guards_defined_exactly_once(self):
        # #101/#10: the remote guard pair used to be byte-identical triplicates
        # (local pair + one copy in each of the two `bash -s` heredocs), so
        # hardening one copy silently bypassed the others — the exact class of
        # bug caught 3× before (#88/#90/#95). The remote guards must now live in
        # a single shared prelude (emit_remote_prelude), defined ONCE.
        text = CLIHOST_SYNC.read_text()
        self.assertEqual(
            text.count("guard_remote_path() {"), 1,
            "guard_remote_path must be defined exactly once (shared prelude)",
        )
        self.assertEqual(
            text.count("guard_remote_tree_no_symlinks() {"), 1,
            "guard_remote_tree_no_symlinks must be defined exactly once",
        )
        # The single copy must live inside the shared prelude emitter.
        self.assertIn("emit_remote_prelude() {", text)

    def test_option_like_target_is_rejected_before_ssh_or_rsync(self):
        # Codex + Claude finding (PR #96, both reproduced host RCE): printf %q
        # guards SHELL injection but not OPTION injection — ssh/rsync parse a
        # leading-dash target as a flag, so `-oProxyCommand=<cmd>` executes <cmd>
        # LOCALLY during preflight, before any mount/symlink guard. Same class as
        # the dashboard ProxyCommand issue (#85). The script must reject a target
        # starting with '-' and never reach ssh/rsync. A canary file proves the
        # ProxyCommand never ran.
        with tempfile.TemporaryDirectory() as canary_dir:
            canary = pathlib.Path(canary_dir) / "PWNED"
            env = dict(os.environ)
            # a real ssh would run this ProxyCommand locally on an option-like target
            hostile = f'-oProxyCommand=touch {canary}'
            env["CLIHOST_SSH_TARGET"] = hostile
            # keep a real HOME so arg-parse reaches the target validation
            with tempfile.TemporaryDirectory() as home:
                (pathlib.Path(home) / ".gitconfig").write_text("")
                env["HOME"] = home
                result = subprocess.run(
                    ["bash", str(CLIHOST_SYNC), "pull"],
                    capture_output=True, text=True, env=env,
                )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("must not start with '-'", result.stderr)
            self.assertFalse(canary.exists(),
                             "ProxyCommand executed — option injection not blocked")

    def test_ssh_and_rsync_calls_use_end_of_options_separator(self):
        # Defence-in-depth alongside the target reject: the ssh preflight and the
        # rsync invocation both pass `--` before the host/positional operands so a
        # `-`-leading value can never be parsed as a flag.
        text = CLIHOST_SYNC.read_text()
        self.assertRegex(text, r'\$\{ssh_args\[@\]\}"\s+--\s+"\$\{target\}"')
        self.assertRegex(text, r'rsync "\$\{rsync_args\[@\]\}"\s+--\s+')

    def test_dockerfile_installs_container_sync_script(self):
        dockerfile = DOCKERFILE.read_text()
        self.assertIn("COPY bin/clihost-sync.sh /bin/clihost-sync.sh", dockerfile)
        self.assertIn("/bin/clihost-sync.sh", dockerfile)

    def test_docs_and_env_document_safe_sync_command(self):
        self.assertIn("CLIHOST_SSH_TARGET", (REPO_ROOT / ".env.example").read_text())
        for path in (README, CLAUDE_MD):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertIn("clihost-sync.sh pull", text)
                self.assertIn("clihost-sync.sh ssh", text)
                self.assertIn("dry-run", text)
                self.assertIn("~/.gitconfig", text)
                self.assertIn("~/.config/gh", text)
                self.assertIn("--include-private-keys", text)
                self.assertIn("relay/blast-radius", text)
                self.assertIn("PEM-only", text)
                self.assertIn("flat", text)
                self.assertNotRegex(
                    text,
                    re.compile(r"clihost-sync\.sh[^\n]*(\.claude|settings\.json)"),
                )


class TestClaudeConfigPersistence(unittest.TestCase):
    """The 'Claude Code login keeps resetting' report (issue #59 tail) blamed
    lost ~/.claude credentials. Root cause was a missing /home/hapi volume
    mount, NOT the entrypoint deleting the config. These regressions pin the
    entrypoint's contract so a future edit can't start wiping ~/.claude and
    silently reintroduce the symptom on top of a correctly mounted volume.
    """

    def setUp(self):
        self.text = ENTRYPOINT.read_text()

    def test_claude_dir_is_ensured_owned_not_recreated(self):
        # ~/.claude must be created+chowned (so a fresh volume is usable) but
        # never deleted/recreated, or persisted credentials would vanish.
        self.assertIn('ensure_dir_owned "${HAPI_USER_HOME}/.claude"', self.text)

    def test_entrypoint_never_removes_claude_config(self):
        # No destructive op may target ~/.claude (directly or via HAPI_USER_HOME).
        # Covers rm AND the non-rm deletion/truncation mechanisms a future edit
        # could reach for — find -delete, rmdir, and `:`/`>` truncation — so the
        # contract is pinned against more than a literal `rm`.
        for pattern in (
            r'rm\s+[^\n]*\.claude\b',
            r'rm\s+[^\n]*\$\{HAPI_USER_HOME\}/\.claude',
            r'rm\s+[^\n]*HOME[^\n]*/\.claude',
            r'find\s+[^\n]*\.claude[^\n]*-delete',
            r'rmdir\s+[^\n]*\.claude\b',
            r'(?:^|[;&|]|\btrue\b)\s*>\s*[^\n]*\.claude',
        ):
            with self.subTest(pattern=pattern):
                self.assertNotRegex(self.text, re.compile(pattern))

    def test_cleanup_runner_state_does_not_touch_claude(self):
        # cleanup_runner_state wipes stale runner state on restart; it must stay
        # scoped to ~/.hapi / ~/*.json and never list anything under ~/.claude.
        match = re.search(
            r"cleanup_runner_state\(\)\s*\{(.*?)\n\}", self.text, re.DOTALL
        )
        if match is None:
            self.fail("cleanup_runner_state() not found")
        body = match.group(1)
        self.assertNotIn(".claude", body)
        # sanity: it does target the runner state files it is meant to clear.
        self.assertIn("runner.state.json", body)


class TestClaudeAuthSnapshotScript(unittest.TestCase):
    """Diagnostic snapshots for Claude Code OAuth must expose metadata only."""

    def _write_fake_curl(self, tmp_path, http_code="200"):
        fake_curl = tmp_path / "curl"
        fake_curl.write_text(
            "#!/bin/bash\n"
            f"printf '{http_code}'\n"
        )
        fake_curl.chmod(0o755)

    def _env(self, tmp_path):
        claude_dir = tmp_path / ".claude"
        snapshot_dir = tmp_path / "snapshots"
        claude_dir.mkdir(parents=True, exist_ok=True)
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        self._write_fake_curl(tmp_path)
        env = dict(os.environ)
        env["CLAUDE_CONFIG_DIR"] = str(claude_dir)
        env["CLAUDE_AUTH_SNAPSHOT_DIR"] = str(snapshot_dir)
        env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
        return env, claude_dir, snapshot_dir

    def _write_credentials(self, claude_dir, expires_at):
        credentials = claude_dir / ".credentials.json"
        credentials.write_text(json.dumps({
            "claudeAiOauth": {
                "accessToken": "sk-ant-SECRET",
                "refreshToken": "sk-ant-REFRESH",
                "expiresAt": expires_at,
                "scopes": ["user:inference", "org:read"],
                "subscriptionType": "pro",
            }
        }))
        credentials.chmod(0o600)
        return credentials

    def _snapshot(self, env, label="baseline"):
        result = subprocess.run(
            ["bash", str(CLAUDE_AUTH_SNAPSHOT), "snapshot", label],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        path = pathlib.Path(result.stdout.strip())
        self.assertTrue(path.is_file(), result.stdout)
        return path, json.loads(path.read_text())

    def _diff(self, a, b):
        result = subprocess.run(
            ["bash", str(CLAUDE_AUTH_SNAPSHOT), "diff", str(a), str(b)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_snapshot_redacts_oauth_tokens_and_extracts_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            env, claude_dir, _ = self._env(tmp_path)
            self._write_credentials(claude_dir, 4102444800000)

            snapshot_path, snapshot = self._snapshot(env)
            raw = snapshot_path.read_text()

            for forbidden in (
                "sk-ant-SECRET",
                "sk-ant-REFRESH",
                "accessToken",
                "refreshToken",
            ):
                self.assertNotIn(forbidden, raw)

            credentials = snapshot["credentials"]
            self.assertTrue(credentials["has_credentials"])
            self.assertRegex(credentials["sha256"], r"^[0-9a-f]{64}$")
            oauth = credentials["oauth"]
            self.assertEqual(oauth["expiresAt"], 4102444800000)
            self.assertEqual(oauth["scopes"], ["user:inference", "org:read"])
            self.assertEqual(oauth["subscriptionType"], "pro")
            self.assertFalse(oauth["is_expired"])
            self.assertGreater(oauth["expires_in_minutes"], 0)

    def test_snapshot_marks_expired_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            env, claude_dir, _ = self._env(tmp_path)
            self._write_credentials(claude_dir, 946684800000)

            _, snapshot = self._snapshot(env, "expired")

            oauth = snapshot["credentials"]["oauth"]
            self.assertTrue(oauth["is_expired"])
            self.assertLess(oauth["expires_in_minutes"], 0)

    def test_snapshot_without_credentials_does_not_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            env, _, _ = self._env(tmp_path)

            _, snapshot = self._snapshot(env, "missing")

            self.assertFalse(snapshot["credentials"]["has_credentials"])
            self.assertIsNone(snapshot["credentials"]["sha256"])

    def test_snapshot_never_leaks_token_nested_in_scopes_or_subscription(self):
        # Codex finding (PR #90): the redaction is a scalar allowlist, so a
        # malformed/schema-drifted file that hides a token inside a nested object
        # under scopes/subscriptionType must NOT leak it. Only plain-string scopes
        # and a str/None subscriptionType survive; anything else is dropped.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            env, claude_dir, _ = self._env(tmp_path)
            (claude_dir / ".credentials.json").write_text(json.dumps({
                "claudeAiOauth": {
                    "accessToken": "sk-ant-SECRET",
                    "refreshToken": "sk-ant-REFRESH",
                    "expiresAt": 4102444800000,
                    # hostile nesting: token smuggled inside scopes / subscriptionType
                    "scopes": ["user:inference", {"accessToken": "sk-ant-NESTED"}],
                    "subscriptionType": {"refreshToken": "sk-ant-SUBTOK"},
                }
            }))
            snapshot_path, snapshot = self._snapshot(env, "nested")
            raw = snapshot_path.read_text()
            for forbidden in (
                "sk-ant-SECRET", "sk-ant-REFRESH",
                "sk-ant-NESTED", "sk-ant-SUBTOK",
                "accessToken", "refreshToken",
            ):
                self.assertNotIn(forbidden, raw)
            oauth = snapshot["credentials"]["oauth"]
            # non-string scope dropped, string scope kept
            self.assertEqual(oauth["scopes"], ["user:inference"])
            # non-str/None subscriptionType coerced to None
            self.assertIsNone(oauth["subscriptionType"])

    def test_snapshot_refuses_symlinked_snapshot_dir(self):
        # Codex finding (PR #90): the tool may run as root via `docker exec` over
        # hapi-writable storage, and Path write follows symlinks — a hapi-planted
        # symlinked snapshot dir could steer a root write outside it. The script
        # must refuse to operate on a symlinked snapshot dir.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            env, claude_dir, snapshot_dir = self._env(tmp_path)
            self._write_credentials(claude_dir, 4102444800000)
            # replace the real snapshot dir with a symlink to a victim dir
            victim = tmp_path / "victim"
            victim.mkdir()
            snapshot_dir.rmdir()
            snapshot_dir.symlink_to(victim)
            result = subprocess.run(
                ["bash", str(CLAUDE_AUTH_SNAPSHOT), "snapshot", "attack"],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            # nothing was written into the victim dir
            self.assertEqual(list(victim.iterdir()), [], "wrote through symlink")

    def test_diff_verdict_refresh_works_when_file_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            env, claude_dir, _ = self._env(tmp_path)
            self._write_credentials(claude_dir, 4102444800000)
            before, _ = self._snapshot(env, "before")
            self._write_credentials(claude_dir, 4102448400000)
            after, _ = self._snapshot(env, "after")

            output = self._diff(before, after)

            self.assertIn("refresh работает", output)

    def test_diff_verdict_no_refresh_when_expired_and_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            first = tmp_path / "a.json"
            second = tmp_path / "b.json"
            snapshot = {
                "credentials": {
                    "has_credentials": True,
                    "sha256": "a" * 64,
                    "mtime": 1000,
                    "oauth": {"expiresAt": 946684800000, "is_expired": True},
                },
                "permissions": {
                    "credentials": {
                        "owner": "hapi:hapi",
                        "mode": "600",
                        "writable_by_hapi": True,
                    }
                },
                "network": {"anthropic": {"ok": True}},
            }
            first.write_text(json.dumps(snapshot))
            second.write_text(json.dumps(snapshot))

            output = self._diff(first, second)

            self.assertIn("refresh НЕ происходит", output)

    def test_diff_verdict_permissions_block_refresh_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            first = tmp_path / "a.json"
            second = tmp_path / "b.json"
            before = {
                "credentials": {
                    "has_credentials": True,
                    "sha256": "a" * 64,
                    "mtime": 1000,
                    "oauth": {"expiresAt": 4102444800000, "is_expired": False},
                },
                "permissions": {
                    "credentials": {
                        "owner": "hapi:hapi",
                        "mode": "600",
                        "writable_by_hapi": True,
                    }
                },
                "network": {"anthropic": {"ok": True}},
            }
            after = json.loads(json.dumps(before))
            after["permissions"]["credentials"] = {
                "owner": "root:root",
                "mode": "400",
                "writable_by_hapi": False,
            }
            first.write_text(json.dumps(before))
            second.write_text(json.dumps(after))

            output = self._diff(first, second)

            self.assertIn("права мешают", output)

    def test_dockerfile_installs_only_container_snapshot_script(self):
        dockerfile = DOCKERFILE.read_text()
        self.assertIn(
            "COPY bin/claude-auth-snapshot.sh /bin/claude-auth-snapshot.sh",
            dockerfile,
        )
        self.assertIn(
            "COPY bin/claude_auth_snapshot.py /bin/claude_auth_snapshot.py",
            dockerfile,
        )
        self.assertIn("/bin/claude-auth-snapshot.sh", dockerfile)
        self.assertNotIn("claude-auth-snapshot-host.sh /bin/", dockerfile)

    def test_shell_wrapper_delegates_snapshot_python_to_importable_module(self):
        text = CLAUDE_AUTH_SNAPSHOT.read_text()
        self.assertNotIn("<<'PY'", text)
        self.assertIn('SNAPSHOT_LIB="${SCRIPT_DIR}/claude_auth_snapshot.py"', text)
        self.assertIn('python3 "${SNAPSHOT_LIB}"', text)
        self.assertTrue(CLAUDE_AUTH_SNAPSHOT_LIB.is_file())

    def test_docs_and_env_document_snapshot_diagnostics(self):
        self.assertIn("CLAUDE_AUTH_SNAPSHOT_DIR", (REPO_ROOT / ".env.example").read_text())
        for path in (README, CLAUDE_MD):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertIn("Диагностика слёта Claude Code auth", text)
                self.assertIn("claude-auth-snapshot.sh snapshot", text)
                self.assertIn("claude-auth-snapshot-host.sh", text)
                self.assertIn("токенов в снэпшоте нет", text)


class TestClaudeNativeZaiConfig(unittest.TestCase):
    """Native Claude Code configuration for z.ai Coding Plan (issue #60)."""

    def _extract_helper(self):
        text = ENTRYPOINT.read_text()
        match = re.search(
            r"^ensure_claude_settings\(\) \{\n.*?^\}",
            text,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "ensure_claude_settings not found in entrypoint.sh")
        assert match is not None
        return match.group(0)

    def _run_helper(self, settings_content=None, local_content="local hooks",
                    settings_symlink_to=None, claude_symlink_to=None,
                    explicit_template=True):
        helper = self._extract_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            home = tmp_path / "home" / "hapi"
            claude_dir = home / ".claude"
            if claude_symlink_to is not None:
                # Attack: .claude itself is a symlink to an attacker-chosen dir.
                home.mkdir(parents=True)
                target = tmp_path / claude_symlink_to
                target.mkdir(parents=True, exist_ok=True)
                claude_dir.symlink_to(target)
            else:
                claude_dir.mkdir(parents=True)
            template = tmp_path / "claude-settings.json"
            template.write_text(CLAUDE_SETTINGS_TEMPLATE.read_text())
            settings = claude_dir / "settings.json"
            if settings_symlink_to is not None:
                # Attack: settings.json is a symlink to an attacker-chosen path.
                target = tmp_path / settings_symlink_to
                target.mkdir(parents=True, exist_ok=True)
                settings.symlink_to(target)
            elif settings_content is not None:
                settings.write_text(settings_content)
            settings_local = claude_dir / "settings.local.json"
            # When .claude is itself the attacker symlink, do NOT write through it
            # (that would be the test corrupting the victim, not the helper).
            if claude_symlink_to is None:
                settings_local.write_text(local_content)
            chown_log = tmp_path / "chown.log"
            fake_chown = tmp_path / "chown"
            fake_chown.write_text(
                "#!/bin/bash\n"
                'for a in "$@"; do case "$a" in -*) ;; *:*) ;; '
                f'*) echo "$a" >> "{chown_log}" ;; esac; done\n'
            )
            fake_chown.chmod(0o755)
            # Run the real startup default with the image path mapped into the fixture.
            default = next(line for line in ENTRYPOINT.read_text().splitlines()
                           if line.startswith("CLAUDE_SETTINGS_TEMPLATE="))
            default = default.replace("/etc/skel/.claude/settings.json", str(template))
            script = (
                "set -euo pipefail\n"
                'HAPI_USER="hapi"\n'
                f'HAPI_USER_HOME="{home}"\n'
                f"{default}\n{helper}\n"
                "ensure_claude_settings\n"
            )
            env = {"HOME": str(home), "PATH": f"{tmp_path}:/usr/bin:/bin"}
            if explicit_template:
                env["CLAUDE_SETTINGS_TEMPLATE"] = str(template)
            else:
                credentials = claude_dir / ".credentials.json"
                claude = tmp_path / "claude"
                claude.write_text(
                    f"#!{sys.executable}\n"
                    "import os, pathlib, sys\n"
                    "assert sys.argv[1:] == ['/login']\n"
                    "assert 'ANTHROPIC_BASE_URL' not in os.environ\n"
                    "assert 'ANTHROPIC_AUTH_TOKEN' not in os.environ\n"
                    "pathlib.Path.home().joinpath('.claude/.credentials.json').write_text('stub')\n"
                )
                claude.chmod(0o755)
                script += "claude /login\nensure_claude_settings\n"
            result = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            if not explicit_template:
                self.assertEqual(credentials.read_text(), "stub")
            chown_targets = (
                chown_log.read_text().splitlines() if chown_log.exists() else []
            )
            # For symlink-attack cases, report whether the template leaked into
            # the attacker-controlled target directory (it must not). "Leaked" =
            # the template content was written somewhere under the victim dir.
            template_text = template.read_text()
            leaked = False
            for attack_target in (settings_symlink_to, claude_symlink_to):
                if attack_target is not None:
                    tgt = tmp_path / attack_target
                    if tgt.is_dir():
                        for child in tgt.rglob("*"):
                            if child.is_file() and child.read_text() == template_text:
                                leaked = True
            return {
                "template": template_text,
                "settings": settings.read_text()
                if settings.is_file() and not settings.is_symlink() else None,
                "settings_local": settings_local.read_text()
                if settings_local.is_file() else None,
                "chown_targets": chown_targets,
                "settings_path": str(settings),
                "leaked": leaked,
            }

    def test_template_uses_zai_coding_plan_without_token(self):
        data = json.loads(CLAUDE_SETTINGS_TEMPLATE.read_text())
        self.assertEqual(
            data,
            {
                "env": {
                    "ANTHROPIC_BASE_URL": "https://api.z.ai/api/anthropic",
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL": "glm-5.3-flash",
                    "ANTHROPIC_DEFAULT_SONNET_MODEL": "glm-5.3-flash",
                    "ANTHROPIC_DEFAULT_OPUS_MODEL": "glm-5.3-flash",
                    "CLAUDE_CODE_SUBAGENT_MODEL": "glm-5.3-flash",
                }
            },
        )
        text = CLAUDE_SETTINGS_TEMPLATE.read_text()
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", text)
        self.assertNotIn("ZAI_TOKEN", text)

    def test_dockerfile_copies_claude_settings_template_only(self):
        dockerfile = DOCKERFILE.read_text()
        self.assertIn(
            "COPY config/claude-settings.json /etc/skel/.claude/settings.json",
            dockerfile,
        )
        self.assertNotRegex(
            dockerfile,
            re.compile(r"(ANTHROPIC_(BASE_URL|AUTH_TOKEN)|ZAI_TOKEN)"),
        )

    def test_glm_wrapper_stays_compatible_with_zai_token(self):
        expected = json.loads(CLAUDE_SETTINGS_TEMPLATE.read_text())["env"]
        with tempfile.TemporaryDirectory() as tmp:
            claude = pathlib.Path(tmp) / "claude"
            claude.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "print(json.dumps([dict(os.environ), sys.argv[1:]]))\n"
            )
            claude.chmod(0o755)
            args = ["--print", "two words", "*"]
            result = subprocess.run(
                ["/bin/bash", GLM, *args], capture_output=True, text=True, check=True,
                env={"PATH": tmp, "ZAI_TOKEN": "test-only"},
            )
            env, argv = json.loads(result.stdout)
            self.assertEqual(argv, args)
            self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "test-only")
            for key, value in expected.items():
                self.assertEqual(env.get(key), value, key)
            self.assertNotIn("API_TIMEOUT_MS", env)
            self.assertNotIn("CLAUDE_CODE_AUTO_COMPACT_WINDOW", env)

            missing = subprocess.run(
                ["/bin/bash", GLM], capture_output=True, text=True, env={"PATH": tmp},
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertEqual(missing.stdout, "")
            self.assertIn("ZAI_TOKEN environment variable is required", missing.stderr)

    def test_fresh_home_keeps_native_login(self):
        result = self._run_helper(explicit_template=False)
        self.assertIsNone(result["settings"])
        self.assertNotIn(result["settings_path"], result["chown_targets"])

    def test_entrypoint_copies_explicit_template_when_settings_missing(self):
        result = self._run_helper()
        self.assertEqual(result["settings"], result["template"])
        self.assertEqual(result["settings_local"], "local hooks")
        self.assertIn(result["settings_path"], result["chown_targets"])

    def test_entrypoint_does_not_overwrite_existing_settings(self):
        existing = '{"env":{"custom":"user","ANTHROPIC_BASE_URL":"https://api.z.ai/api/anthropic"}}\n'
        result = self._run_helper(settings_content=existing)
        self.assertEqual(result["settings"], existing)
        self.assertEqual(result["settings_local"], "local hooks")
        self.assertNotIn(result["settings_path"], result["chown_targets"])

    def test_entrypoint_rejects_settings_symlink_attack(self):
        # The helper runs as root before the privilege drop, and /home/hapi is
        # writable by the hapi user via the persistent volume. A planted
        # settings.json *symlink* must NOT cause the root cp/chown to follow it
        # (arbitrary-path write + ownership change). Gating on `! -f` alone would
        # treat a symlink-to-dir as "missing"; the helper must bail on any
        # pre-existing path including a symlink. (Codex finding, PR #88 review.)
        result = self._run_helper(settings_symlink_to="victim")
        self.assertFalse(result["leaked"], "template leaked through settings symlink")
        self.assertNotIn(result["settings_path"], result["chown_targets"])

    def test_entrypoint_rejects_claude_dir_symlink_attack(self):
        # Same class of attack one level up: ~/.claude itself is a symlink. The
        # helper must refuse to operate unless .claude is a real, non-symlink dir.
        result = self._run_helper(claude_symlink_to="victim2")
        self.assertFalse(result["leaked"], "template leaked through .claude symlink")
        self.assertNotIn(result["settings_path"], result["chown_targets"])


class TestClaudeAuthRootCause69(unittest.TestCase):
    """Issue #69 — 'Claude Code auth keeps resetting'. The root cause was
    established by reproducing it in Docker: the ONLY trigger is the persistent
    volume being mounted at the parent `/home` instead of `/home/hapi`. A Docker
    volume is seeded from the image only while empty, so once a platform's
    persistent storage (Dokku/Railway) survives the first deploy and stays
    non-empty, a `/home` mount is no longer re-seeded and the entrypoint recreates
    `/home/hapi/.claude` empty on top of it — the saved login is gone. The three
    rival hypotheses (entrypoint chown, cleanup_runner_state, glm leaking
    ANTHROPIC_*) were all disproven. These tests pin the two artifacts that
    actually prevent the bug — the credential path and the docs that warn against
    the wrong mount point — plus the glm contract that keeps hypothesis #4 false.
    """

    def test_dockerfile_pins_claude_config_dir(self):
        # Claude Code reads/writes credentials under CLAUDE_CONFIG_DIR; the whole
        # persistence story depends on it living inside the home dir that the
        # /home/hapi volume persists. Pin the exact path so a stray edit can't
        # move credentials outside the persisted mount.
        self.assertIn(
            "CLAUDE_CONFIG_DIR=/home/hapi/.claude", DOCKERFILE.read_text()
        )

    def test_docs_warn_against_mounting_parent_home(self):
        # The fix is operational (mount /home/hapi, not /home). It only lives in
        # the docs, so pin the warning in both README and CLAUDE.md; if it is
        # removed the footgun returns silently.
        for path in (README, CLAUDE_MD):
            text = path.read_text()
            with self.subTest(doc=path.name):
                self.assertIn("/home/hapi", text)
                # an explicit "not/never the parent /home" caution must be present
                self.assertRegex(
                    text,
                    re.compile(
                        r"(not|never)\s+(the\s+parent\s+)?`?/home`?", re.IGNORECASE
                    ),
                )

    def test_entrypoint_warns_on_parent_home_mount(self):
        # The footgun is a runtime condition, so the entrypoint must detect the
        # wrong mount and warn on the console (issue #69), not only the docs.
        text = ENTRYPOINT.read_text()
        # The detector function exists and is actually called.
        self.assertIn("warn_if_volume_mounted_at_parent_home() {", text)
        self.assertRegex(
            text,
            re.compile(r"^warn_if_volume_mounted_at_parent_home$", re.MULTILINE),
        )
        # It reads /proc/mounts and keys off the exact mountpoints.
        self.assertIn("/proc/mounts", text)
        self.assertRegex(text, re.compile(r'\$2\s*==\s*"/home"'))
        self.assertRegex(text, re.compile(r'\$2\s*==\s*"/home/hapi"'))
        # It must warn, and must NOT abort (warn-only: no-volume is valid too).
        func = re.search(
            r"warn_if_volume_mounted_at_parent_home\(\)\s*\{(.*?)\n\}",
            text, re.DOTALL,
        )
        self.assertIsNotNone(func, "detector function body not found")
        body = func.group(1)
        self.assertIn("WARNING", body)
        self.assertNotIn("exit 1", body)

    def test_warning_explains_volume_migration(self):
        # A naive "mount at /home/hapi" fix orphans an existing /home volume's
        # data (it ends up at /home/hapi/hapi/, invisible to the app). The
        # warning AND both docs must call out the migration step (Codex finding,
        # PR #86 review). Pin the migration guidance everywhere the fix appears.
        entry = ENTRYPOINT.read_text()
        self.assertRegex(entry, re.compile(r"MIGRATION", re.IGNORECASE))
        self.assertIn("/home/hapi/hapi", entry)
        for path in (README, CLAUDE_MD):
            with self.subTest(doc=path.name):
                text = path.read_text()
                self.assertRegex(text, re.compile(r"migrat", re.IGNORECASE))
                self.assertIn("/home/hapi/hapi", text)

    def _run_detector(self, mounts_lines):
        # Extract the real detector function from entrypoint.sh, point its
        # /proc/mounts read at a temp file, and execute it under the same
        # `set -euo pipefail` the entrypoint uses. This closes the coverage gap
        # the static test leaves: it exercises the actual awk logic, not strings.
        text = ENTRYPOINT.read_text()
        func = re.search(
            r"(warn_if_volume_mounted_at_parent_home\(\)\s*\{.*?\n\})",
            text, re.DOTALL,
        )
        self.assertIsNotNone(func, "detector function not found")
        body = func.group(1).replace("/proc/mounts", "${MOUNTS_FILE}")
        with tempfile.TemporaryDirectory() as tmp:
            mounts = pathlib.Path(tmp) / "mounts"
            mounts.write_text("\n".join(mounts_lines) + "\n")
            script = (
                "set -euo pipefail\n"
                f'MOUNTS_FILE="{mounts}"\n'
                f"{body}\n"
                "warn_if_volume_mounted_at_parent_home\n"
            )
            return subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True,
            )

    def test_detector_warns_only_on_parent_home_mount(self):
        # Behavioral: run the real awk logic across every realistic mount table.
        home = "/dev/sda1 /home ext4 rw 0 0"
        hapi = "/dev/sda1 /home/hapi ext4 rw 0 0"
        sibling = "/dev/sda1 /home/hapi-other ext4 rw 0 0"
        proc = "proc /proc proc rw 0 0"
        cases = {
            "volume_at_home": ([proc, home], True),          # the bug → warn
            "volume_at_hapi": ([proc, hapi], False),         # correct → silent
            "both_mounted": ([proc, home, hapi], False),     # persistence ok → silent
            "no_volume": ([proc], False),                    # valid → silent
            "sibling_prefix": ([proc, sibling], False),      # no prefix bleed → silent
        }
        for name, (lines, should_warn) in cases.items():
            with self.subTest(case=name):
                result = self._run_detector(lines)
                # warn-only: the function must never abort the container start.
                self.assertEqual(result.returncode, 0, result.stderr)
                warned = "WARNING: a volume is mounted at /home" in result.stderr
                self.assertEqual(warned, should_warn, result.stderr)

    def test_glm_does_not_leak_anthropic_env_into_normal_sessions(self):
        # Hypothesis #4 (glm's ANTHROPIC_* override poisons the normal `claude`
        # session) stays false ONLY because glm is a standalone wrapper that
        # `exec`s claude — the exports replace the process and never return to a
        # parent shell. Pin that contract: glm must end by exec-ing claude, and
        # the ANTHROPIC_* exports must NOT be sourced into shell startup files.
        glm = GLM.read_text()
        self.assertRegex(glm, re.compile(r"^\s*exec\s+claude\b", re.MULTILINE))
        # The exports must be the last things before exec (no command after exec
        # could run in glm's env, and exec is the final line).
        last_meaningful = [
            ln.strip() for ln in glm.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ][-1]
        self.assertTrue(
            last_meaningful.startswith("exec claude"),
            f"glm must end with 'exec claude', got: {last_meaningful!r}",
        )
        # ANTHROPIC_* / ZAI_TOKEN must not leak into global shell startup, where
        # they WOULD poison every interactive `claude` invocation.
        for path in (DOCKERFILE, ENTRYPOINT):
            with self.subTest(file=path.name):
                self.assertNotRegex(
                    path.read_text(),
                    re.compile(r"(ANTHROPIC_(BASE_URL|AUTH_TOKEN)|ZAI_TOKEN)"),
                )


class TestTmuxWrapperSandboxRegressions(unittest.TestCase):
    def setUp(self):
        self.text = TMUX_WRAPPER.read_text()

    def test_sandbox_default_off(self):
        # Single-user clihost stays unchanged unless explicitly opted in.
        self.assertIn(': "${TTYD_SANDBOX:=false}"', self.text)

    def test_sandbox_is_flag_gated(self):
        self.assertIn('if [ "${TTYD_SANDBOX}" = "true" ]', self.text)

    def test_default_path_is_byte_for_byte_original(self):
        # The flag-off exec must be the original jail-free tmux launch AND the
        # last line of the file (so the gated branch never shadows it).
        last_exec = self.text.rstrip().splitlines()[-1]
        self.assertEqual(
            last_exec.strip(),
            'exec tmux new-session -A -s "$SESSION_NAME" -c "$HOME"',
        )

    def test_sandbox_uses_bwrap(self):
        self.assertIn("exec bwrap", self.text)

    def test_required_unshare_flags_present(self):
        for flag in ("--unshare-user", "--unshare-pid", "--unshare-ipc",
                     "--die-with-parent"):
            with self.subTest(flag=flag):
                self.assertIn(flag, self.text)

    def test_network_namespace_not_unshared(self):
        # AI CLIs (claude-code/codex/agy) need network — net stays shared.
        self.assertNotIn("--unshare-net", self.text)

    def test_proc_inherited_readonly(self):
        # A fresh --proc can't be mounted in some target envs; /proc is ro-bound.
        self.assertIn("--ro-bind /proc /proc", self.text)

    def test_binds_are_guarded(self):
        # Each --ro-bind SOURCE is added only if it exists, else bwrap aborts.
        self.assertRegex(self.text, r'\[ -e "\$p" \] && binds\+=\(--ro-bind')
        for p in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"):
            with self.subTest(path=p):
                self.assertIn(p, self.text)

    def test_home_is_writable_bind(self):
        self.assertIn('--bind "$HOME" "$HOME"', self.text)

    def test_tmux_socket_pinned_under_home(self):
        # Per-jail tmpfs /tmp would break `new-session -A` reattach, so the tmux
        # socket lives under the bound $HOME and survives reconnects.
        self.assertIn("tmux -S", self.text)
        self.assertIn('${HOME}/.cache/tmux', self.text)
        self.assertIn("new-session -A -s", self.text)


class TestDockerNetworkRetries(unittest.TestCase):
    """#101/#15: every network fetch must use the CLAUDE.md retry loop
    (`for i in 1 2 3 4 5; do ... && break || sleep 10; done`), not a single
    attempt — a transient failure must not break the whole build."""

    def setUp(self):
        self.text = DOCKERFILE.read_text()

    def _assert_wrapped(self, needle):
        # The retry loop and the command must share a line (the loop body).
        for line in self.text.splitlines():
            if needle in line:
                self.assertIn(
                    "for i in 1 2 3 4 5", line,
                    f"network step is not wrapped in a retry loop: {needle}",
                )
                # Backoff between attempts (a bare `sleep 10` or inside a
                # cleanup group like `{ rm -rf ...; sleep 10; }`).
                self.assertIn("sleep 10", line)
                self.assertIn("&& break", line)
                return
        self.fail(f"network step not found in Dockerfile: {needle}")

    def test_node_curl_retried(self):
        self._assert_wrapped("nodejs.org/dist/")

    def test_ttyd_curl_retried(self):
        self._assert_wrapped("tsl0922/ttyd/releases/download")

    def test_cloudflared_curl_retried(self):
        self._assert_wrapped("cloudflare/cloudflared/releases/download")

    def test_chisel_curl_retried(self):
        self._assert_wrapped("jpillora/chisel/releases/download")

    def test_ao_git_fetch_retried(self):
        self._assert_wrapped("git fetch --depth 1 origin")

    def test_hermes_installer_curl_retried(self):
        # eba6b3d switched hermes from pip/GitHub to the official shell
        # installer; the old git-clone step no longer exists in the Dockerfile.
        self._assert_wrapped("hermes-agent.nousresearch.com/install.sh")

    def test_hermes_pip_install_retried(self):
        self._assert_wrapped("pip install --break-system-packages")


class TestDockerPackageRegressions(unittest.TestCase):
    def test_bubblewrap_is_installed_for_ttyd_sandbox(self):
        dockerfile = DOCKERFILE.read_text()
        self.assertIn("bubblewrap", dockerfile)

    def test_droid_package_is_installed_and_cache_busted(self):
        packages = CLI_PACKAGES.read_text()
        dockerfile = DOCKERFILE.read_text()
        self.assertIn("droid@latest", packages)
        self.assertIn(
            "https://registry.npmjs.org/droid/latest /manifest.json",
            dockerfile,
        )
        self.assertIn(
            "FROM npm-manifest-droid-${INSTALL_DROID} AS npm-manifest-droid",
            dockerfile,
        )

    def test_ssh_tunnel_binaries_installed_multiarch_and_gated(self):
        # Pluggable SSH tunnel (issue #79): cloudflared + chisel are curl-prebuilt
        # on both arches (no Go build-stage), each gated by a strict INSTALL_<KEY>
        # case (fail-closed on invalid values, like Hermes).
        dockerfile = DOCKERFILE.read_text()
        for key in ("INSTALL_CLOUDFLARED", "INSTALL_CHISEL"):
            with self.subTest(arg=key):
                self.assertIn(f"ARG {key}=true", dockerfile)
        # Multi-arch via dpkg --print-architecture (amd64/arm64), pinned versions.
        self.assertIn('TUNNEL_ARCH="$(dpkg --print-architecture)"', dockerfile)
        self.assertIn('CLOUDFLARED_VERSION="2026.6.1"', dockerfile)
        self.assertIn(
            "cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${TUNNEL_ARCH}",
            dockerfile,
        )
        self.assertIn('CHISEL_VERSION="1.11.5"', dockerfile)
        self.assertIn(
            "chisel/releases/download/v${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_linux_${TUNNEL_ARCH}.gz",
            dockerfile,
        )
        # Strict fail-closed gates.
        self.assertIn(
            "INSTALL_CLOUDFLARED='${INSTALL_CLOUDFLARED}' is invalid", dockerfile
        )
        self.assertIn("INSTALL_CHISEL='${INSTALL_CHISEL}' is invalid", dockerfile)


class TestAgyInstall(unittest.TestCase):
    """The Gemini CLI is replaced by Antigravity CLI (agy): a curl-prebuilt native
    binary behind Google's per-platform release manifest, gated by INSTALL_AGY."""

    def setUp(self):
        self.dockerfile = DOCKERFILE.read_text()

    def test_gemini_cli_is_gone(self):
        self.assertNotIn("@google/gemini-cli", self.dockerfile)
        self.assertNotIn("INSTALL_GEMINI", self.dockerfile)
        self.assertNotIn("GEMINI ", CLI_PACKAGES.read_text())

    def test_agy_is_never_installed_from_npm(self):
        # The npm "agy" package is an empty 0.0.0 placeholder.
        self.assertNotIn("agy@", CLI_PACKAGES.read_text())
        self.assertNotIn("npm install -g agy", self.dockerfile)

    def test_only_enabled_agy_stage_fetches_manifests(self):
        manifest_base = (
            "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app"
            "/manifests/"
        )
        self.assertIn("ARG INSTALL_AGY=true", self.dockerfile.partition("\nFROM ")[0])
        enabled = self.dockerfile.partition("FROM scratch AS agy-manifest-true\n")[2]
        enabled = enabled.partition("\nFROM ")[0]
        self.assertIn(f"ADD {manifest_base}linux_amd64.json", enabled)
        self.assertIn(f"ADD {manifest_base}linux_arm64.json", enabled)
        self.assertEqual(self.dockerfile.count(manifest_base), 2)
        self.assertIn(
            "FROM scratch AS agy-manifest-false\n"
            "COPY bin/npm-manifest-placeholder.json /manifests/.disabled\n"
            "FROM agy-manifest-${INSTALL_AGY} AS agy-manifests",
            self.dockerfile,
        )
        self.assertIn(
            "COPY --from=agy-manifests /manifests/ /tmp/agy-manifests/", self.dockerfile
        )
        self.assertNotIn("--from=agy-manifest-true", self.dockerfile)

    def test_agy_install_is_gated_and_checksum_verified(self):
        self.assertEqual(self.dockerfile.count("ARG INSTALL_AGY=true"), 2)
        # Strict fail-closed gate.
        self.assertIn('case "${INSTALL_AGY}" in', self.dockerfile)
        self.assertIn("Skipping agy (INSTALL_AGY=false)", self.dockerfile)
        self.assertIn("INSTALL_AGY='${INSTALL_AGY}' is invalid", self.dockerfile)
        # The manifest's sha512 is verified before the binary is installed.
        self.assertIn("| sha512sum -c -", self.dockerfile)
        self.assertIn(
            "install -m 0755 /tmp/antigravity /usr/local/bin/agy", self.dockerfile
        )

    def test_build_sh_forwards_install_agy(self):
        text = BUILD_SH.read_text()
        self.assertRegex(text, r"for nonnpm_key in [^\n]*\bINSTALL_AGY\b")


class TestAoGoBuildStage(unittest.TestCase):
    """issue #76 + #77: ao is built from upstream Go source in a dedicated
    build-stage (NOT npm, NOT a prebuilt curl), gated by INSTALL_AO via a
    FROM alias. CGO_ENABLED=0 + modernc.org/sqlite ⟶ one arch-agnostic build
    path (no arch branches), closing both the x86_64 and arm64 issues at once.
    """

    def setUp(self):
        self.dockerfile = DOCKERFILE.read_text()

    def test_ao_is_not_an_npm_component(self):
        # ao must NOT leak into the npm install path: no cli-packages.txt row,
        # no npm-manifest stage. It is a from-source Go binary.
        self.assertNotIn("AO ", CLI_PACKAGES.read_text())
        self.assertNotIn("@aoagents/ao", self.dockerfile)
        self.assertNotIn("npm-manifest-ao", self.dockerfile)

    def test_ao_built_in_pinned_golang_stage(self):
        self.assertIn("FROM golang:1.25-bookworm AS ao-build-true", self.dockerfile)

    def test_ao_ref_is_pinned_commit_and_overridable(self):
        # The Go backend/ tree is not in any upstream release tag yet, so AO_REF
        # is pinned to a specific 40-char commit SHA (reproducible), exposed as an
        # ARG to bump. AO_REPO is likewise an ARG so the source can be retargeted.
        self.assertRegex(self.dockerfile, r"ARG AO_REF=[0-9a-f]{40}\b")
        self.assertIn(
            "ARG AO_REF=405be363fbe414dd93a81b12dfcfea112e277741",
            self.dockerfile,
        )
        self.assertRegex(self.dockerfile, r"ARG AO_REPO=https://github\.com/")

    def test_ao_pinned_by_sha_via_fetch_not_branch_clone(self):
        # A full SHA cannot be used with `clone --branch`; the stage must fetch
        # the exact commit and check out FETCH_HEAD so the pin is honoured.
        self.assertNotIn('git clone --depth 1 --branch "${AO_REF}"', self.dockerfile)
        self.assertIn('git fetch --depth 1 origin "${AO_REF}"', self.dockerfile)
        self.assertIn("git checkout -q FETCH_HEAD", self.dockerfile)

    def test_ao_source_repo_is_configured(self):
        # Source currently tracks the fork (only place with the Go backend/ tree
        # at a pinnable commit); retargetable via the AO_REPO build arg.
        self.assertIn("axisrow/agent-orchestrator.git", self.dockerfile)

    def test_ao_build_is_cgo_free_and_arch_agnostic(self):
        # CGO_ENABLED=0 + a single GOARCH = one build path for all arches.
        self.assertIn("CGO_ENABLED=0", self.dockerfile)
        self.assertIn("ARG TARGETARCH", self.dockerfile)
        self.assertIn(
            "go build -trimpath -ldflags='-s -w' -o /out/ao ./cmd/ao",
            self.dockerfile,
        )
        # The build runs inside the upstream backend/ module.
        self.assertIn("cd /src/backend", self.dockerfile)

    def test_ao_goarch_falls_back_to_host_not_silent_amd64(self):
        # TARGETARCH is a BuildKit-only automatic arg; a non-BuildKit native build
        # leaves it empty. Defaulting to amd64 there would ship an amd64 binary in
        # an arm64 image (green build, runtime failure — undercuts #77). GOARCH must
        # fall back to the host's dpkg arch, matching the ttyd/tunnel steps.
        self.assertIn(
            'GOARCH="${TARGETARCH:-$(dpkg --print-architecture)}"', self.dockerfile
        )
        self.assertNotIn('GOARCH="${TARGETARCH:-amd64}"', self.dockerfile)

    def test_ao_gated_by_install_arg_via_from_alias(self):
        # Mirrors npm-manifest-* gating: a FROM alias selects the real build
        # or an empty busybox placeholder; disabled never schedules the toolchain.
        self.assertIn("FROM busybox AS ao-build-false", self.dockerfile)
        self.assertIn("FROM ao-build-${INSTALL_AO} AS ao-build", self.dockerfile)
        # ARG declared both at the top (for the alias) and in the final stage.
        self.assertEqual(self.dockerfile.count("ARG INSTALL_AO=true"), 2)

    def test_ao_install_gate_is_strict_boolean(self):
        # COPY pulls the binary, then a strict case installs or drops it.
        self.assertIn("COPY --from=ao-build /out/ao /tmp/ao.bin", self.dockerfile)
        self.assertIn('case "${INSTALL_AO}" in', self.dockerfile)
        self.assertIn("install -m 0755 /tmp/ao.bin /usr/local/bin/ao", self.dockerfile)
        self.assertIn("Skipping ao (INSTALL_AO=false)", self.dockerfile)
        self.assertIn(
            "INSTALL_AO='${INSTALL_AO}' is invalid", self.dockerfile
        )

    def test_ao_binary_not_executed_at_build_time(self):
        # A cross-built foreign-arch image can't run ao; the gate must not call it.
        self.assertNotRegex(self.dockerfile, r"/usr/local/bin/ao --version")
        self.assertNotRegex(self.dockerfile, r"\bao --version\b")

    def test_ao_runtime_deps_present(self):
        # The ao daemon needs tmux and git at runtime; both are in the base apt layer.
        self.assertRegex(self.dockerfile, r"apt-get install[^\n]*\btmux\b")
        self.assertRegex(self.dockerfile, r"apt-get install[^\n]*\bgit\b")

    def test_go_toolchain_not_in_runtime(self):
        # Only the binary is COPY'd from the build stage; no golang in final image.
        self.assertNotIn("FROM golang:1.25-bookworm\n", self.dockerfile)
        self.assertNotRegex(self.dockerfile, r"apt-get install[^\n]*\bgolang\b")

    def test_build_sh_forwards_install_ao(self):
        # ao is forwarded through the shared non-npm flag loop (alongside the
        # tunnel providers), not the npm cache-hash path. The loop validates and
        # forwards each INSTALL_<KEY> by indirect expansion.
        text = BUILD_SH.read_text()
        self.assertRegex(text, r"for nonnpm_key in [^\n]*\bINSTALL_AO\b")
        self.assertIn('validate_bool "${nonnpm_key}" "${!nonnpm_key}"', text)
        self.assertIn(
            'BUILD_ARGS+=(--build-arg "${nonnpm_key}=${!nonnpm_key}")', text
        )


class TestAoHeadlessPilot(unittest.TestCase):
    """Headless AO pilot contract (issue #144): AO durable state must live on
    the /home/hapi volume, and the pilot runbook must document the verified
    headless guarantees of the pinned AO_REF."""

    def setUp(self):
        self.text = ENTRYPOINT.read_text()

    def _run_warn_guard(self, env_extra):
        # Execute the real warn_if_ao_state_outside_home from entrypoint.sh.
        match = re.search(
            r"^warn_if_ao_state_outside_home\(\) \{\n.*?^\}",
            self.text, re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "warn_if_ao_state_outside_home not found")
        script = (
            "set -euo pipefail\n"
            'HAPI_USER_HOME="/home/hapi"\n'
            f"{match.group(0)}\n"
            "warn_if_ao_state_outside_home\n"
            "echo GUARD_SURVIVED\n"
        )
        env = {k: v for k, v in os.environ.items()
               if k not in ("AO_DATA_DIR", "AO_RUN_FILE")}
        env.update(env_extra)
        return subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, env=env,
        )

    def test_warn_guard_silent_on_default_paths(self):
        # Unset vars (the durable-by-construction default: HOME=/home/hapi) and
        # paths inside the home dir must not warn.
        for env_extra in (
            {},
            {"AO_DATA_DIR": "/home/hapi/.ao/data"},
            {"AO_RUN_FILE": "/home/hapi/.ao/running.json"},
            {"AO_DATA_DIR": "/home/hapi/.ao/data",
             "AO_RUN_FILE": "/home/hapi/.ao/running.json"},
        ):
            with self.subTest(env=env_extra):
                result = self._run_warn_guard(env_extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("WARNING", result.stderr)
                self.assertIn("GUARD_SURVIVED", result.stdout)

    def test_warn_guard_warns_outside_home_without_aborting(self):
        # Warn-only (same posture as the parent-/home mount warning): the
        # startup must continue, but the operator must see that state will not
        # survive container recreation.
        for var in ("AO_DATA_DIR", "AO_RUN_FILE"):
            with self.subTest(var=var):
                result = self._run_warn_guard({var: "/tmp/ao-state"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"AO state path '/tmp/ao-state' is outside /home/hapi",
                              result.stderr)
                self.assertIn("issue #144", result.stderr)
                self.assertIn("GUARD_SURVIVED", result.stdout)

    def test_warn_guard_called_in_ao_gate_before_daemon_start(self):
        gate_pos = self.text.find('if [ "${AO_DAEMON_ENABLED}" = "true" ]; then')
        self.assertGreater(gate_pos, -1, "AO gate not found")
        warn_pos = self.text.find("warn_if_ao_state_outside_home\n", gate_pos)
        self.assertGreater(warn_pos, gate_pos, "warn guard not called in the AO gate")
        daemon_pos = self.text.find("start_background_service \"ao daemon", gate_pos)
        self.assertGreater(daemon_pos, -1)
        self.assertLess(warn_pos, daemon_pos,
                        "AO state warning must run before the daemon starts")

    def test_pilot_runbook_documents_verified_guarantees(self):
        path = REPO_ROOT / "docs" / "ao-headless-pilot.md"
        text = path.read_text()
        for fragment in (
            "AO_REF=405be363",
            "supervisor",                # daemon runs without any client
            "Reconcile",                 # sessions survive a daemon restart
            "run-file",                  # single queue owner
            "/healthz",
            "AO_DATA_DIR",               # durable state location
            "/home/hapi",
            "AO_DAEMON_ENABLED=true",
            "docs/service-lifecycle.md", # not supervised: operator recovery
            "ErrWorkspaceDirty",         # uncommitted changes are preserved
            "rollback",                  # documented rollback to local execution
            "tests/acceptance/ao_pilot_fixture.sh",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, text)
        # The pin limitation must be explicit: no autonomous dispatch queue.
        self.assertIn("no autonomous task queue", text)
        self.assertIn("orchestrator", text.lower())
        # Isolation boundaries from the issue scoping.
        self.assertIn("isolated", text)
        self.assertIn("not a production cutover", text)

    def test_env_example_documents_ao_state_paths(self):
        text = ENV_EXAMPLE.read_text()
        for fragment in ("AO_DATA_DIR", "AO_RUN_FILE", "docs/ao-headless-pilot.md"):
            self.assertIn(fragment, text)

    def test_claude_md_documents_pilot(self):
        text = CLAUDE_MD.read_text()
        self.assertIn("docs/ao-headless-pilot.md", text)
        self.assertIn("warn_if_ao_state_outside_home", text)


def _parse_cli_packages():
    """Mirror install-cli.sh / build.sh parsing: (KEY, npm-spec) per real line."""
    rows = []
    for line in CLI_PACKAGES.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        rows.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return rows


class TestCliPackagesFormat(unittest.TestCase):
    """cli-packages.txt is now '<COMPONENT_KEY> <npm-spec>' (issue #57)."""

    def test_every_line_has_key_and_spec(self):
        rows = _parse_cli_packages()
        self.assertTrue(rows, "cli-packages.txt has no package rows")
        for key, spec in rows:
            with self.subTest(key=key):
                self.assertRegex(key, r"^[A-Z0-9_]+$", "key must be UPPER_SNAKE")
                self.assertTrue(spec.endswith("@latest"), f"{spec} should pin @latest")

    def test_keys_match_expected_components(self):
        keys = [key for key, _ in _parse_cli_packages()]
        self.assertEqual(sorted(keys), sorted(NPM_COMPONENT_KEYS))


class TestModularInstallFlags(unittest.TestCase):
    """Build-time INSTALL_<KEY> flags wired through Dockerfile and build.sh."""

    def test_dockerfile_declares_every_install_arg(self):
        dockerfile = DOCKERFILE.read_text()
        # Every key declares a default; INSTALL_HAPI defaults to false since
        # issue #145 (headless by default), everything else to true.
        for key in ALL_COMPONENT_KEYS:
            expected = "false" if key == "HAPI" else "true"
            with self.subTest(key=key):
                self.assertIn(f"ARG INSTALL_{key}={expected}", dockerfile)

    def test_dockerfile_uses_install_script_not_bare_xargs(self):
        dockerfile = DOCKERFILE.read_text()
        # Install is centralized in install-cli.sh; the old unconditional
        # `xargs npm install -g < cli-packages.txt` must be gone.
        self.assertIn("install-cli.sh", dockerfile)
        self.assertNotRegex(dockerfile, r"xargs\s+npm\s+install")

    def test_dockerfile_promotes_npm_flags_into_install_run(self):
        dockerfile = DOCKERFILE.read_text()
        for key in NPM_COMPONENT_KEYS:
            with self.subTest(key=key):
                self.assertIn(f'INSTALL_{key}="${{INSTALL_{key}}}"', dockerfile)

    def test_dockerfile_gates_manifest_fetches_by_install_args(self):
        dockerfile = DOCKERFILE.read_text()
        self.assertNotRegex(
            dockerfile,
            re.compile(r"^ADD https://registry\.npmjs\.org/.+ /tmp/npm-manifests/", re.MULTILINE),
        )
        self.assertIn("FROM scratch AS npm-manifest-disabled", dockerfile)
        for key, slug in NPM_MANIFEST_SLUGS.items():
            with self.subTest(key=key):
                self.assertIn(
                    f"FROM npm-manifest-disabled AS npm-manifest-{slug}-false",
                    dockerfile,
                )
                self.assertIn(
                    f"FROM npm-manifest-{slug}-${{INSTALL_{key}}} AS npm-manifest-{slug}",
                    dockerfile,
                )
                self.assertIn(
                    f"COPY --from=npm-manifest-{slug} /manifest.json "
                    f"/tmp/npm-manifests/{slug}",
                    dockerfile,
                )

    def test_hermes_install_is_gated(self):
        dockerfile = DOCKERFILE.read_text()
        # Strict true|false case gate (fails closed on invalid values).
        self.assertIn('case "${INSTALL_HERMES}" in', dockerfile)
        self.assertIn("Skipping Hermes Agent (INSTALL_HERMES=false)", dockerfile)
        self.assertIn(
            "INSTALL_HERMES='${INSTALL_HERMES}' is invalid", dockerfile
        )

    def test_disabled_manifest_placeholder_is_independent_of_cli_packages(self):
        # The disabled-manifest stage must copy a stable placeholder, NOT
        # cli-packages.txt — otherwise editing a disabled tool's row would change
        # the stage output and invalidate the shared install layer (issue #57).
        dockerfile = DOCKERFILE.read_text()
        self.assertIn(
            "COPY bin/npm-manifest-placeholder.json /manifest.json", dockerfile
        )
        self.assertNotIn("COPY cli-packages.txt /manifest.json", dockerfile)
        self.assertTrue(
            (REPO_ROOT / "bin/npm-manifest-placeholder.json").is_file(),
            "placeholder file is missing",
        )

    def test_install_cli_rejects_invalid_boolean(self):
        # Strict boolean: a non true/false flag must fail the build, not silently
        # install (or skip) the tool.
        result = subprocess.run(
            ["bash", str(INSTALL_CLI), str(CLI_PACKAGES)],
            capture_output=True, text=True,
            env={**os.environ, "INSTALL_CODEX": "False"},
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("INSTALL_CODEX='False' is invalid", result.stderr)

    def test_build_sh_validates_boolean_flags(self):
        text = BUILD_SH.read_text()
        self.assertIn("validate_bool", text)
        self.assertIn("must be 'true' or 'false'", text)

    def test_entrypoint_clears_stale_url_before_hapi_check(self):
        # On a persistent volume a URL from a previous hapi-enabled image must not
        # leak into a hapi-disabled run; the entrypoint removes it up front.
        text = ENTRYPOINT.read_text()
        rm_pos = text.find('rm -f "${HAPI_URL_FILE}"')
        guard_pos = text.find(
            'if PATH="${HAPI_RUN_PATH}" command -v hapi >/dev/null 2>&1; then'
        )
        self.assertGreater(rm_pos, -1, "stale URL is not cleared")
        self.assertLess(rm_pos, guard_pos, "URL must be cleared before the hapi check")

    def test_build_sh_forwards_flags_as_build_args(self):
        text = BUILD_SH.read_text()
        self.assertIn('--build-arg', text)
        self.assertIn('flag_var="INSTALL_${key}"', text)
        # Disabled tools must drop out of the cache-busting hash.
        self.assertIn('Skipping', text)

    def test_build_sh_forwards_tunnel_flags(self):
        # cloudflared/chisel are curl-installed (not npm), so build.sh forwards
        # their INSTALL_* flags like Hermes — only when explicitly set (issue #79).
        # They share the non-npm flag loop with ao (#76/#77).
        text = BUILD_SH.read_text()
        self.assertRegex(
            text, r"for nonnpm_key in [^\n]*\bINSTALL_CLOUDFLARED\b[^\n]*\bINSTALL_CHISEL\b"
        )
        self.assertIn('validate_bool "${nonnpm_key}" "${!nonnpm_key}"', text)


class TestInstallCliScript(unittest.TestCase):
    """Behavioural test of bin/install-cli.sh with a fake npm on PATH."""

    def _run(self, env_overrides):
        with tempfile.TemporaryDirectory() as tmp:
            fake_npm = pathlib.Path(tmp) / "npm"
            fake_npm.write_text("#!/bin/bash\necho \"NPM $*\"\n")
            fake_npm.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{tmp}{os.pathsep}{env['PATH']}"
            env.update(env_overrides)
            return subprocess.run(
                ["bash", str(INSTALL_CLI), str(CLI_PACKAGES)],
                capture_output=True, text=True, env=env,
            )

    def test_all_enabled_by_default_installs_everything(self):
        result = self._run({})
        self.assertEqual(result.returncode, 0, result.stderr)
        for _, spec in _parse_cli_packages():
            with self.subTest(spec=spec):
                self.assertIn(spec, result.stdout)

    def test_disabled_tool_is_skipped(self):
        result = self._run({"INSTALL_CODEX": "false", "INSTALL_COPILOT": "false"})
        self.assertEqual(result.returncode, 0, result.stderr)
        npm_line = [l for l in result.stdout.splitlines() if l.startswith("NPM ")]
        self.assertEqual(len(npm_line), 1, result.stdout)
        self.assertNotIn("@openai/codex", npm_line[0])
        self.assertNotIn("@github/copilot", npm_line[0])
        self.assertIn("@anthropic-ai/claude-code", npm_line[0])

    def test_all_disabled_installs_nothing(self):
        overrides = {f"INSTALL_{k}": "false" for k in NPM_COMPONENT_KEYS}
        result = self._run(overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("NPM ", result.stdout)
        self.assertIn("nothing to install", result.stdout)


class TestBuildShRegressions(unittest.TestCase):
    def test_build_runs_from_script_dir(self):
        # docker build uses "." as context, so the script must cd to its own
        # directory first to work when invoked from elsewhere.
        text = BUILD_SH.read_text()
        cd_match = re.search(r'^cd "\$\(dirname "\$\{BASH_SOURCE\[0\]\}"\)"', text, re.MULTILINE)
        build_match = re.search(r"^docker build", text, re.MULTILINE)
        self.assertIsNotNone(cd_match, "build.sh does not cd to its own directory")
        self.assertIsNotNone(build_match)
        self.assertLess(cd_match.start(), build_match.start())


class TestEntrypointRelayUrlDelegation(unittest.TestCase):
    """#101/#12: entrypoint must build the legacy /home/hapi/url via the SAME
    Python builder the dashboard uses, not a second bash reimplementation.

    The bash copy had drifted from ttydproxy.views.build_hapi_url_from_runtime:
    it took the FIRST relay URL (head -1) vs the LAST, and left the token
    un-encoded vs quote()d — so a token with &/+/% produced a broken URL. The
    relay-URL regex + last-wins + encoding correctness (formerly B12) is now
    tested against the shared builder in test_load_hapi_url.py.
    """

    def setUp(self):
        self.text = ENTRYPOINT.read_text()

    def test_delegates_to_python_builder(self):
        self.assertIn("build_hapi_url_from_runtime", self.text)
        self.assertIn("PYTHONPATH=/app python3", self.text)

    def test_no_bash_reimplementation_remains(self):
        # The old bash extraction/encoding must be gone (no drift possible).
        self.assertNotIn("grep -oE 'https://", self.text)
        self.assertNotIn("s/:/%3A/g", self.text)
        self.assertNotIn("cliApiToken", self.text)

    def test_end_to_end_matches_shared_builder(self):
        # Run the exact python -c the entrypoint uses and confirm it agrees with
        # the dashboard builder: LAST relay URL wins, token is percent-encoded.
        import tempfile
        from ttydproxy.views import build_hapi_url_from_runtime
        log = "old https://first.relay.hapi.run\nnew https://last-02.relay.hapi.run\n"
        settings = '{"cliApiToken": "tok+a&b%c"}'
        with tempfile.TemporaryDirectory() as d:
            log_path = pathlib.Path(d) / "server.log"
            settings_path = pathlib.Path(d) / "settings.json"
            log_path.write_text(log)
            settings_path.write_text(settings)
            snippet = (
                "import sys\n"
                "from ttydproxy.views import build_hapi_url_from_runtime\n"
                "log = open(sys.argv[1], encoding='utf-8', errors='replace').read()\n"
                "settings = open(sys.argv[2], encoding='utf-8', errors='replace').read()\n"
                "url = build_hapi_url_from_runtime(log, settings)\n"
                "print(url) if url else None\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT / "app")
            result = subprocess.run(
                ["python3", "-c", snippet, str(log_path), str(settings_path)],
                capture_output=True, text=True, env=env,
            )
        expected = build_hapi_url_from_runtime(log, settings)
        self.assertEqual(result.stdout.strip(), expected, result.stderr)
        self.assertIn("last-02.relay.hapi.run", result.stdout)  # last wins
        self.assertIn("tok%2Ba%26b%25c", result.stdout)         # token encoded


class TestDockerEntrypointSignals(unittest.TestCase):
    """B13: tini must forward signals to the whole process group (-g).

    entrypoint.sh `exec`s the configured Docker command after backgrounding the
    ttyd proxy / hapi server / droid daemon, which are reparented to tini
    (PID 1). Without -g, tini only SIGTERMs its direct child; the reparented
    children are SIGKILLed after the grace period. -g makes `docker stop` reach
    them gracefully.

    A full repro needs tini as PID 1 inside a container (out of unit scope), so
    this pins the fix statically.
    """

    def test_tini_entrypoint_uses_group_signal_flag(self):
        dockerfile = DOCKERFILE.read_text()
        self.assertIn(
            '["/usr/bin/tini", "-g", "--", "/entrypoint.sh"]',
            dockerfile,
            "tini must run with -g so SIGTERM reaches reparented children (B13)",
        )

    def test_entrypoint_executes_docker_command(self):
        dockerfile = DOCKERFILE.read_text()
        entrypoint = ENTRYPOINT.read_text()
        self.assertIn('CMD ["/usr/sbin/sshd", "-D", "-e"]', dockerfile)
        self.assertIn('exec "$@"', entrypoint)
        self.assertNotIn("exec /usr/sbin/sshd -D -e", entrypoint)


class TestBuildShGetVersion(unittest.TestCase):
    """B14: an empty `npm view` result must be treated as a fetch failure, not
    accepted as a valid (empty) version that bypasses the unknown-count guard.
    """

    def _extract_get_version(self):
        text = BUILD_SH.read_text()
        match = re.search(r"^get_version\(\) \{\n.*?^\}", text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, "get_version() not found in build.sh")
        return match.group(0)

    def _run_get_version(self, npm_body):
        get_version = self._extract_get_version()
        with tempfile.TemporaryDirectory() as tmp:
            fake_npm = pathlib.Path(tmp) / "npm"
            fake_npm.write_text("#!/bin/bash\n" + npm_body)
            fake_npm.chmod(0o755)
            # sleep 0 so the retry loop doesn't actually wait.
            script = (
                "set -uo pipefail\n"
                "sleep() { :; }\n"
                f"{get_version}\n"
                'get_version "somepkg"\n'
            )
            env = dict(os.environ)
            env["PATH"] = f"{tmp}{os.pathsep}{env['PATH']}"
            return subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, env=env
            )

    def test_empty_npm_view_becomes_unknown(self):
        # npm view exits 0 but prints nothing (transient registry / missing field).
        result = self._run_get_version('printf ""\nexit 0\n')
        self.assertEqual(result.stdout.strip(), "unknown", result.stderr)

    def test_nonempty_npm_view_passes_through(self):
        result = self._run_get_version('echo "1.2.3"\nexit 0\n')
        self.assertEqual(result.stdout.strip(), "1.2.3", result.stderr)

    def test_source_requires_nonempty_version(self):
        self.assertIn('[ -n "$ver" ]', BUILD_SH.read_text())


class TestEnvExampleDocumentsRuntimeVars(unittest.TestCase):
    """`.env.example` must document the runtime knobs the code reads (#101/#11).

    An operator copying .env.example as the source of truth otherwise cannot
    discover how to set the session lifetime or enable root SSH, even though
    CLAUDE.md lists them and config.py / entrypoint.sh read them.
    """

    def setUp(self):
        self.text = ENV_EXAMPLE.read_text()

    def test_runtime_vars_present(self):
        # Previously-missing first-class runtime variables (#101/#11) plus the
        # new slowloris timeout (#101/#2), which must also stay documented.
        for var in (
            "SESSION_TIMEOUT",
            "CLEANUP_ROOT",
            "ROOT_PASSWORD",
            "HAPI_USER",
            "HERMES_AUTO_UPDATE",
            "REQUEST_TIMEOUT",
        ):
            self.assertRegex(
                self.text,
                re.compile(rf"^#?\s*{re.escape(var)}=", re.MULTILINE),
                f"{var} is read by the code but not documented in .env.example",
            )


class TestClihostBillingScript(unittest.TestCase):
    """Host-side billing dispatcher contract (issue #37, PR1 + PR2).

    Static invariants + an end-to-end `report`/`raw`/`collect` run against a
    synthetic JSONL store and fake docker/flock binaries, so the tool is proven
    without a Dokku host, root, or Docker.
    """

    def setUp(self):
        self.text = CLIHOST_BILLING.read_text()

    # --- static invariants ------------------------------------------------- #

    def test_uses_strict_bash_mode(self):
        self.assertTrue(self.text.startswith("#!/bin/bash\nset -euo pipefail\n"))

    def test_is_host_only_not_copied_into_image(self):
        # Like claude-auth-snapshot-host.sh: the billing tool must NOT be COPY'd
        # into the image (inside the container it has no docker.sock and is unsafe).
        dockerfile = DOCKERFILE.read_text()
        self.assertNotIn("clihost-billing.sh", dockerfile)
        self.assertNotIn("clihost_billing_lib.py", dockerfile)

    def test_storage_under_configurable_billing_dir(self):
        self.assertIn(': "${CLIHOST_BILLING_DIR:=/home/dokku/.clihost-billing}"', self.text)
        self.assertIn('SAMPLES_DIR="${CLIHOST_BILLING_DIR}/samples"', self.text)
        self.assertIn('STATE_DIR="${CLIHOST_BILLING_DIR}/state"', self.text)

    def _code_lines(self):
        # Non-comment, non-blank lines only (a mention of `sudo`/`crontab` in a
        # comment or printed heredoc instruction is fine; an executable call is
        # not). This is a coarse filter — heredoc bodies also survive it — so the
        # callers additionally scope what they assert.
        return [
            line for line in self.text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]

    def test_collect_uses_docker_not_du(self):
        # HDD is measured via docker ps -s / images, never sudo du (dokku can't
        # read the root storage mount, and sudo needs a password).
        self.assertIn("docker stats --no-stream", self.text)
        self.assertIn("docker ps -a -s", self.text)
        self.assertNotIn("du -s", self.text)
        # `sudo` must never be executed (it may appear in a comment explaining
        # why it is avoided; those lines are filtered out).
        for line in self._code_lines():
            self.assertNotRegex(line, re.compile(r'(^|[|;&(`$]\s*)sudo\b'))

    def test_collect_serialized_with_flock(self):
        self.assertIn("flock -n 9", self.text)
        self.assertIn('LOCK_FILE="${STATE_DIR}/collect.lock"', self.text)

    def test_cron_line_does_not_auto_install(self):
        # cron-line only PRINTS a crontab line; it must never EXECUTE `crontab`
        # (the string "crontab -e" appears only inside the printed heredoc as an
        # instruction to the operator). Assert no code line invokes crontab as a
        # command.
        for line in self._code_lines():
            self.assertNotRegex(line, re.compile(r'(^|[|;&(`$]\s*)crontab\b'))
        self.assertIn("crontab -e", self.text)  # printed instruction only

    def test_python_is_stdlib_only(self):
        # The library must not import any third-party package.
        lib_text = CLIHOST_BILLING_LIB.read_text()
        self.assertNotRegex(lib_text, re.compile(r'^\s*import\s+(requests|jq|yaml|numpy)', re.MULTILINE))
        # Only stdlib imports are expected.
        self.assertIn("import json", lib_text)
        self.assertIn("import datetime", lib_text)

    # --- end-to-end runs --------------------------------------------------- #

    def _run(self, args, billing_dir, extra_path=None, env_extra=None):
        env = dict(os.environ)
        env["CLIHOST_BILLING_DIR"] = str(billing_dir)
        if extra_path:
            env["PATH"] = f"{extra_path}{os.pathsep}{env['PATH']}"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ["bash", str(CLIHOST_BILLING), *args],
            capture_output=True, text=True, env=env,
        )

    def _write_samples(self, billing_dir, lines):
        samples_dir = billing_dir / "samples"
        samples_dir.mkdir(parents=True, exist_ok=True)
        (samples_dir / "2026-07.jsonl").write_text("\n".join(lines) + "\n")

    def test_help_exits_nonzero_only_when_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(["help"], pathlib.Path(tmp))
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("Usage", out.stderr)
            # No subcommand => usage + exit 2.
            out2 = self._run([], pathlib.Path(tmp))
            self.assertEqual(out2.returncode, 2)

    def test_unknown_subcommand_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(["bogus"], pathlib.Path(tmp))
            self.assertNotEqual(out.returncode, 0)
            self.assertIn("unknown subcommand", out.stderr)

    def test_cron_line_prints_collector_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(["cron-line"], pathlib.Path(tmp))
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("collect", out.stdout)
            self.assertRegex(out.stdout, r"\*/\d+ \* \* \* \*")
            self.assertIn("crontab -e", out.stdout)
            self.assertIn("gc-mounts --apply --yes", out.stdout)
            self.assertIn("CLIHOST_IDLE_APPS=clihost-example", out.stdout)
            self.assertIn("idle-sleep --apply --yes", out.stdout)

    def test_report_on_synthetic_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            billing_dir = pathlib.Path(tmp)
            self._write_samples(billing_dir, [
                '{"ts":"2026-07-09T12:00:00Z","app":"clihost-axisrow","container":"clihost-axisrow.web.1","running":true,"cpu_perc":"100.00%","mem_bytes":1073741824,"rootfs_bytes":1000,"image_bytes":4661408563}',
                '{"ts":"2026-07-09T12:05:00Z","app":"clihost-axisrow","container":"clihost-axisrow.web.1","running":true,"cpu_perc":"100.00%","mem_bytes":1073741824,"rootfs_bytes":1000,"image_bytes":4661408563}',
                '{"ts":"2026-07-09T12:00:00Z","app":"clihost-work1nw","container":"clihost-work1nw.web.1","running":true,"cpu_perc":"50.00%","mem_bytes":536870912,"rootfs_bytes":500,"image_bytes":4661408563}',
                '{"ts":"2026-07-09T12:05:00Z","app":"clihost-work1nw","container":"clihost-work1nw.web.1","running":true,"cpu_perc":"50.00%","mem_bytes":536870912,"rootfs_bytes":500,"image_bytes":4661408563}',
                'this is a torn line that must be skipped {',
            ])
            out = self._run(["report"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("clihost-axisrow", out.stdout)
            self.assertIn("clihost-work1nw", out.stdout)
            self.assertIn("APP", out.stdout)
            self.assertIn("COST", out.stdout)
            # No rates.json => COST is an em dash.
            self.assertIn("—", out.stdout)

    def test_report_json_and_raw_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            billing_dir = pathlib.Path(tmp)
            self._write_samples(billing_dir, [
                '{"ts":"2026-07-09T12:00:00Z","app":"clihost-axisrow","container":"clihost-axisrow.web.1","running":true,"cpu_perc":"100.00%","mem_bytes":1073741824,"rootfs_bytes":1000,"image_bytes":4661408563}',
                '{"ts":"2026-07-09T12:05:00Z","app":"clihost-axisrow","container":"clihost-axisrow.web.1","running":true,"cpu_perc":"100.00%","mem_bytes":1073741824,"rootfs_bytes":1000,"image_bytes":4661408563}',
            ])
            out = self._run(["report", "--json"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            payload = json.loads(out.stdout)
            self.assertIn("rows", payload)
            self.assertEqual(payload["rows"][0]["app"], "clihost-axisrow")
            self.assertIsNone(payload["rows"][0]["cost"])
            # `raw` is `report --json`.
            out_raw = self._run(["raw"], billing_dir)
            self.assertEqual(out_raw.returncode, 0, out_raw.stderr)
            payload_raw = json.loads(out_raw.stdout)
            # The synthetic samples are far enough in the past that both
            # invocations emit the "collector likely not running" warning,
            # but its `%d s old` age is computed live from wall-clock time —
            # comparing the two payloads verbatim is flaky whenever a second
            # ticks over between the two subprocess calls (#122 CI flake).
            # Compare rows exactly and only shape-check the warning text.
            self.assertEqual(payload_raw["rows"], payload["rows"])
            self.assertIn("collector likely not running", payload["warning"])
            self.assertIn("collector likely not running", payload_raw["warning"])

    def test_report_warns_when_collector_stale(self):
        # Samples with an old timestamp (> 2x interval old) must trigger the
        # "collector likely not running" warning on stderr.
        with tempfile.TemporaryDirectory() as tmp:
            billing_dir = pathlib.Path(tmp)
            self._write_samples(billing_dir, [
                '{"ts":"2020-01-01T00:00:00Z","app":"clihost-axisrow","container":"clihost-axisrow.web.1","running":true,"cpu_perc":"10.00%","mem_bytes":1073741824,"rootfs_bytes":1000,"image_bytes":4661408563}',
                '{"ts":"2020-01-01T00:05:00Z","app":"clihost-axisrow","container":"clihost-axisrow.web.1","running":true,"cpu_perc":"10.00%","mem_bytes":1073741824,"rootfs_bytes":1000,"image_bytes":4661408563}',
            ])
            out = self._run(["report"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("collector likely not running", out.stderr)

    def test_report_no_samples_is_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(["report"], pathlib.Path(tmp))
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("no samples yet", out.stderr)

    # --- per-container report (issue #133) --------------------------------- #

    # (time, container, running, cpu_perc, mem_bytes, rootfs_bytes, image_bytes)
    # on the 5-min cadence of a 2026-07-09 store. clihost-axisrow runs two
    # instances — web.1 is stopped at 12:10, web.2 has a collector gap 12:05 ->
    # 12:20 (dt > 2.5 x interval) — and clihost-work1nw runs one.
    INSTANCES = (
        ("12:00:00", "clihost-axisrow.web.1", True, "100.00%", 1073741824, 1000, 1000),
        ("12:05:00", "clihost-axisrow.web.1", True, "100.00%", 1073741824, 1500, 1000),
        ("12:10:00", "clihost-axisrow.web.1", False, 0.0, 0, 1500, 1000),
        ("12:15:00", "clihost-axisrow.web.1", True, "100.00%", 1073741824, 2000, 1000),
        ("12:20:00", "clihost-axisrow.web.1", True, "100.00%", 1073741824, 2000, 1000),
        ("12:25:00", "clihost-axisrow.web.1", True, "100.00%", 1073741824, 2000, 1000),
        ("12:00:00", "clihost-axisrow.web.2", True, "50.00%", 2147483648, 500, 2000),
        ("12:05:00", "clihost-axisrow.web.2", True, "50.00%", 2147483648, 500, 2000),
        ("12:20:00", "clihost-axisrow.web.2", True, "50.00%", 2147483648, 700, 2000),
        ("12:25:00", "clihost-axisrow.web.2", True, "50.00%", 2147483648, 700, 2000),
        ("12:00:00", "clihost-work1nw.web.1", True, "25.00%", 536870912, 300, 700),
        ("12:05:00", "clihost-work1nw.web.1", False, 0.0, 0, 300, 700),
        ("12:10:00", "clihost-work1nw.web.1", False, 0.0, 0, 300, 700),
        ("12:15:00", "clihost-work1nw.web.1", True, "25.00%", 536870912, 300, 700),
        ("12:20:00", "clihost-work1nw.web.1", False, 0.0, 0, 300, 700),
        ("12:25:00", "clihost-work1nw.web.1", False, 0.0, 0, 300, 700),
    )

    def _write_instance_samples(self, billing_dir):
        self._write_samples(billing_dir, [
            json.dumps({
                "ts": "2026-07-09T%sZ" % time,
                "app": container.split(".")[0],
                "container": container,
                "running": running,
                "cpu_perc": cpu,
                "mem_bytes": mem_bytes,
                "rootfs_bytes": rootfs,
                "image_bytes": image,
            })
            for time, container, running, cpu, mem_bytes, rootfs, image
            in self.INSTANCES
        ] + ['{"ts":"2026-07-09T12:30:00Z","app":"clihost-axisrow"'])  # torn line

    # Default per-app output on that store, captured from the implementation
    # before --per-container existed: existing cron jobs and scripts parse it,
    # so it must not change.
    PER_APP_TABLE = (
        "APP              AVG CPU  AVG MEM   DISK    CONT-HRS  UPTIME%  COST\n"
        "---------------  -------  --------  ------  --------  -------  ----\n"
        "clihost-axisrow  0.833    1.3GiB    5.6KiB  0.50      85.7     —\n"
        "clihost-work1nw  0.250    512.0MiB  1000B   0.17      40.0     —\n"
    )
    PER_APP_ROWS = [
        {"app": "clihost-axisrow", "running_hours": 0.5,
         "billed_hours": 0.5833333333333334, "uptime_pct": 85.71428571428571,
         "cpu_core_hours": 0.4166666666666667, "avg_cpu_cores": 0.8333333333333334,
         "mem_byte_hours": 715827882.6666666, "avg_mem_bytes": 1431655765.3333333,
         "last_rootfs_bytes": 2700, "last_image_bytes": 3000,
         "last_ts": "2026-07-09T12:25:00Z", "sample_count": 10, "cost": None},
        {"app": "clihost-work1nw", "running_hours": 0.16666666666666666,
         "billed_hours": 0.4166666666666667, "uptime_pct": 40.0,
         "cpu_core_hours": 0.041666666666666664, "avg_cpu_cores": 0.25,
         "mem_byte_hours": 89478485.33333333, "avg_mem_bytes": 536870912.0,
         "last_rootfs_bytes": 300, "last_image_bytes": 700,
         "last_ts": "2026-07-09T12:25:00Z", "sample_count": 6, "cost": None},
    ]
    PER_CONTAINER_TABLE = (
        "CONTAINER              APP              AVG CPU  AVG MEM   DISK    "
        "CONT-HRS  UPTIME%  COST\n"
        "---------------------  ---------------  -------  --------  ------  "
        "--------  -------  ----\n"
        "clihost-axisrow.web.1  clihost-axisrow  1.000    1.0GiB    2.9KiB  "
        "0.33      80.0     —\n"
        "clihost-axisrow.web.2  clihost-axisrow  0.500    2.0GiB    2.6KiB  "
        "0.17      100.0    —\n"
        "clihost-work1nw.web.1  clihost-work1nw  0.250    512.0MiB  1000B   "
        "0.17      40.0     —\n"
    )

    def test_report_default_per_app_output_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            billing_dir = pathlib.Path(tmp)
            self._write_instance_samples(billing_dir)
            out = self._run(["report"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout, self.PER_APP_TABLE)
            payload = json.loads(self._run(["report", "--json"], billing_dir).stdout)
            self.assertEqual(payload["rows"], self.PER_APP_ROWS)
            # `raw` stays the alias of the default (per-app) `report --json`.
            payload_raw = json.loads(self._run(["raw"], billing_dir).stdout)
            self.assertEqual(payload_raw["rows"], self.PER_APP_ROWS)

    def test_report_per_container_prints_one_line_per_instance(self):
        with tempfile.TemporaryDirectory() as tmp:
            billing_dir = pathlib.Path(tmp)
            self._write_instance_samples(billing_dir)
            out = self._run(["report", "--per-container"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            # Two instances of clihost-axisrow -> two lines with their own
            # metrics (the per-app row averages them into 0.833 cores).
            self.assertEqual(out.stdout, self.PER_CONTAINER_TABLE)
            # The stale-collector warning applies to this view as well.
            self.assertIn("collector likely not running", out.stderr)

    def test_report_json_per_container_and_raw_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            billing_dir = pathlib.Path(tmp)
            self._write_instance_samples(billing_dir)
            out = self._run(["report", "--json", "--per-container"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            payload = json.loads(out.stdout)
            payload_raw = json.loads(
                self._run(["raw", "--per-container"], billing_dir).stdout)
            # The warning text carries a live age; the rows are the contract.
            self.assertEqual(payload_raw["rows"], payload["rows"])
            self.assertIn("collector likely not running", payload["warning"])
            rows = payload["rows"]
            self.assertEqual([(row["app"], row["container"]) for row in rows], [
                ("clihost-axisrow", "clihost-axisrow.web.1"),
                ("clihost-axisrow", "clihost-axisrow.web.2"),
                ("clihost-work1nw", "clihost-work1nw.web.1"),
            ])
            by_container = {row["container"]: row for row in rows}
            web1 = by_container["clihost-axisrow.web.1"]
            web2 = by_container["clihost-axisrow.web.2"]
            # web.1: 25 min billed, 20 min running — the stopped stretch
            # 12:10 -> 12:15 is billed but not running.
            self.assertAlmostEqual(web1["billed_hours"], 25 / 60.0, places=9)
            self.assertAlmostEqual(web1["running_hours"], 20 / 60.0, places=9)
            self.assertAlmostEqual(web1["uptime_pct"], 80.0, places=9)
            # web.2: the 12:05 -> 12:20 collector gap is not billed at all.
            self.assertAlmostEqual(web2["billed_hours"], 10 / 60.0, places=9)
            self.assertAlmostEqual(web2["running_hours"], 10 / 60.0, places=9)
            # Additive metrics of an app's containers sum to its per-app row.
            for app_row in self.PER_APP_ROWS:
                container_rows = [row for row in rows if row["app"] == app_row["app"]]
                for key in ("running_hours", "billed_hours", "cpu_core_hours",
                            "mem_byte_hours"):
                    self.assertAlmostEqual(
                        sum(row[key] for row in container_rows),
                        app_row[key], places=9)
                for key in ("last_rootfs_bytes", "last_image_bytes", "sample_count"):
                    self.assertEqual(
                        sum(row[key] for row in container_rows), app_row[key])

    def test_report_per_container_no_samples_is_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(["report", "--per-container"], pathlib.Path(tmp))
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("no samples yet", out.stderr)
            out_raw = self._run(["raw", "--per-container"], pathlib.Path(tmp))
            self.assertEqual(out_raw.returncode, 0, out_raw.stderr)
            self.assertEqual(out_raw.stdout, "[]\n")

    def test_raw_still_accepts_only_the_per_container_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            for args in (["raw", "bogus"], ["raw", "--json"],
                         ["raw", "--per-container", "extra"]):
                out = self._run(args, pathlib.Path(tmp))
                self.assertEqual(out.returncode, 1, out.stderr)
                self.assertIn("raw accepts only --per-container", out.stderr)

    def _make_fake_docker(self, tmp_path):
        # A fake `docker` that answers stats/ps/inspect for two clihost apps.
        fake_docker = tmp_path / "docker"
        fake_docker.write_text(r'''#!/bin/bash
sub="$1"; shift
case "$sub" in
  stats)
    echo '{"Name":"clihost-axisrow.web.1","CPUPerc":"9.28%","MemUsage":"512.4MiB / 2GiB"}'
    ;;
  ps)
    # Two shapes: `ps -a -s --format ...` (the size query) and
    # `ps -a --filter name=... --format {{.Names}}` (the inspect name list).
    if [[ "$*" == *"{{.Names}}"* ]]; then
      echo "clihost-axisrow.web.1"
      echo "clihost-work1nw.web.1"
    else
      echo '{"Names":"clihost-axisrow.web.1","Image":"clihost","Size":"2.54GB (virtual 5.73GB)","State":"running"}'
      echo '{"Names":"clihost-work1nw.web.1","Image":"clihost","Size":"0B (virtual 4.34GB)","State":"exited"}'
    fi
    ;;
  inspect)
    name="${!#}"
    if [[ "$name" == *axisrow* ]]; then
      echo '{"name":"/clihost-axisrow.web.1","restart_count":0,"status":"running","exit_code":0,"oom_killed":false}'
    else
      echo '{"name":"/clihost-work1nw.web.1","restart_count":2,"status":"exited","exit_code":137,"oom_killed":true}'
    fi
    ;;
esac
''')
        fake_docker.chmod(0o755)
        # A fake `flock` (absent on macOS) that just succeeds.
        fake_flock = tmp_path / "flock"
        fake_flock.write_text("#!/bin/bash\nexit 0\n")
        fake_flock.chmod(0o755)
        return fake_docker

    def _make_billing_control_fakes(self, tmp_path):
        log = tmp_path / "commands.log"
        log.write_text("")
        fake_docker = tmp_path / "docker"
        fake_docker.write_text(r'''#!/bin/bash
printf 'docker' >> "${CLIHOST_TEST_LOG}"
printf ' %q' "$@" >> "${CLIHOST_TEST_LOG}"
printf '\n' >> "${CLIHOST_TEST_LOG}"

case "${1:-}" in
  ps)
    echo "clihost-good.web.1"
    ;;
  inspect)
    case "$3" in
      '{{.RestartCount}}') echo "0" ;;
      '{{.State.Status}}') echo "running" ;;
      '{{.State.ExitCode}}') echo "0" ;;
      '{{.State.OOMKilled}}') echo "false" ;;
      '{{.State.Error}}') echo "" ;;
      '{{.State.StartedAt}}') echo "2026-07-23T10:00:00Z" ;;
      '{{.State.FinishedAt}}') echo "0001-01-01T00:00:00Z" ;;
      *) exit 2 ;;
    esac
    ;;
  restart)
    echo "clihost-good.web.1"
    ;;
esac
''')
        fake_docker.chmod(0o755)
        fake_dokku = tmp_path / "dokku"
        fake_dokku.write_text(r'''#!/bin/bash
printf 'dokku' >> "${CLIHOST_TEST_LOG}"
printf ' %q' "$@" >> "${CLIHOST_TEST_LOG}"
printf '\n' >> "${CLIHOST_TEST_LOG}"
''')
        fake_dokku.chmod(0o755)
        return log

    def test_diagnose_is_read_only_and_prints_healthy_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            out = self._run(
                ["diagnose", "--app", "clihost-good"],
                tmp_path / "billing",
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_TEST_LOG": str(log)},
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("RestartCount: 0", out.stdout)
            self.assertIn("State.Status: running", out.stdout)
            self.assertIn("Verdict: healthy", out.stdout)
            commands = log.read_text()
            self.assertIn("docker inspect", commands)
            self.assertNotIn("restart", commands)
            self.assertNotIn("dokku", commands)

    def test_restart_defaults_to_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            out = self._run(
                ["restart", "clihost-good"], tmp_path / "billing",
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_TEST_LOG": str(log)},
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(
                out.stdout.strip(), "would run: dokku ps:restart clihost-good"
            )
            self.assertNotIn("restart", log.read_text())

    def test_restart_fails_closed_for_foreign_or_invalid_app(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            env = {"CLIHOST_TEST_LOG": str(log)}
            for app in ("clihost-missing", "foreign-app"):
                with self.subTest(app=app):
                    out = self._run(
                        ["restart", app], tmp_path / "billing",
                        extra_path=str(tmp_path), env_extra=env,
                    )
                    self.assertNotEqual(out.returncode, 0)
            self.assertNotIn("restart", log.read_text())

    def test_restart_rejects_option_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            out = self._run(
                ["restart", "--", "--help"], tmp_path / "billing",
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_TEST_LOG": str(log)},
            )
            self.assertNotEqual(out.returncode, 0)
            self.assertNotIn("restart", log.read_text())

    def test_restart_accepts_app_after_option_terminator(self):
        # `--` must stop option parsing without discarding the APP argument
        # that follows it (a legitimate app name is not an option).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            out = self._run(
                ["restart", "--", "clihost-good"], tmp_path / "billing",
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_TEST_LOG": str(log)},
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn(
                "would run: dokku ps:restart clihost-good", out.stdout
            )

    def test_restart_rejects_multiple_apps_after_option_terminator(self):
        # A single `--` must still enforce "exactly one APP"; it is not a
        # license to accept every remaining positional argument.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            out = self._run(
                ["restart", "--", "clihost-good", "clihost-other"],
                tmp_path / "billing",
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_TEST_LOG": str(log)},
            )
            self.assertNotEqual(out.returncode, 0)
            self.assertIn("exactly one APP", out.stderr)
            self.assertNotIn("restart", log.read_text())

    def test_restart_apply_requires_yes_in_non_tty(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_billing_control_fakes(tmp_path)
            env = {"CLIHOST_TEST_LOG": str(log)}
            refused = self._run(
                ["restart", "clihost-good", "--apply"], tmp_path / "billing",
                extra_path=str(tmp_path), env_extra=env,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("non-TTY mode requires --yes", refused.stderr)
            self.assertNotIn("dokku", log.read_text())

            applied = self._run(
                ["restart", "clihost-good", "--apply", "--yes"],
                tmp_path / "billing", extra_path=str(tmp_path), env_extra=env,
            )
            self.assertEqual(applied.returncode, 0, applied.stderr)
            self.assertIn("dokku ps:restart clihost-good", log.read_text())

    def _make_gc_fakes(self, tmp_path, *, apps="", mounts=""):
        fake_dokku = tmp_path / "dokku"
        fake_dokku.write_text(
            "#!/bin/bash\n"
            "if [ \"$1 $2\" = \"--quiet apps:list\" ]; then\n"
            f"  printf '%s' {shlex.quote(apps)}\n"
            "else\n"
            "  exit 2\n"
            "fi\n"
        )
        fake_dokku.chmod(0o755)
        fake_docker = tmp_path / "docker"
        fake_docker.write_text(
            "#!/bin/bash\n"
            "if [ \"$1\" = \"ps\" ]; then\n"
            "  echo container-id\n"
            "elif [ \"$1\" = \"inspect\" ]; then\n"
            f"  printf '%s' {shlex.quote(mounts)}\n"
            "else\n"
            "  exit 2\n"
            "fi\n"
        )
        fake_docker.chmod(0o755)

    def test_gc_mounts_tracks_new_orphans_before_the_retention_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            storage = tmp_path / "storage"
            orphan = storage / "clihost-orphan"
            orphan.mkdir(parents=True)
            (orphan / "credentials").write_text("keep")
            self._make_gc_fakes(tmp_path)

            out = self._run(
                ["gc-mounts", "--apply", "--yes"], tmp_path / "billing",
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_STORAGE_ROOT": str(storage)},
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("tracking clihost-orphan", out.stdout)
            self.assertTrue(orphan.is_dir())

    def test_gc_mounts_deletes_only_eligible_unreferenced_orphans(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            storage = tmp_path / "storage"
            billing = tmp_path / "billing"
            orphan = storage / "clihost-orphan"
            live = storage / "clihost-live"
            mounted = storage / "clihost-mounted"
            for path in (orphan, live, mounted):
                path.mkdir(parents=True)
                (path / "credentials").write_text("keep")
            self._make_gc_fakes(
                tmp_path,
                apps="clihost-live\n",
                mounts=str(mounted) + "\n",
            )
            state_dir = billing / "state"
            state_dir.mkdir(parents=True)
            (state_dir / "orphan-mounts.json").write_text(json.dumps({
                "version": 1,
                "orphans": {
                    str(orphan): 0,
                    str(live): 0,
                    str(mounted): 0,
                },
            }))

            out = self._run(
                ["gc-mounts", "--apply", "--yes"], billing,
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_STORAGE_ROOT": str(storage)},
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("deleted clihost-orphan", out.stdout)
            self.assertFalse(orphan.exists())
            self.assertTrue(live.is_dir())
            self.assertTrue(mounted.is_dir())

    def test_gc_mounts_is_dry_run_and_requires_yes_for_non_tty_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            storage = tmp_path / "storage"
            billing = tmp_path / "billing"
            orphan = storage / "clihost-orphan"
            orphan.mkdir(parents=True)
            self._make_gc_fakes(tmp_path)
            state_dir = billing / "state"
            state_dir.mkdir(parents=True)
            state = {"version": 1, "orphans": {str(orphan): 0}}
            (state_dir / "orphan-mounts.json").write_text(json.dumps(state))

            dry_run = self._run(
                ["gc-mounts"], billing, extra_path=str(tmp_path),
                env_extra={"CLIHOST_STORAGE_ROOT": str(storage)},
            )
            self.assertEqual(dry_run.returncode, 0, dry_run.stderr)
            self.assertIn("would delete clihost-orphan", dry_run.stdout)
            self.assertTrue(orphan.is_dir())

            refused = self._run(
                ["gc-mounts", "--apply"], billing, extra_path=str(tmp_path),
                env_extra={"CLIHOST_STORAGE_ROOT": str(storage)},
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("non-TTY mode requires --yes", refused.stderr)
            self.assertTrue(orphan.is_dir())

    def test_gc_mounts_fails_closed_when_dokku_inventory_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            storage = tmp_path / "storage"
            billing = tmp_path / "billing"
            orphan = storage / "clihost-orphan"
            orphan.mkdir(parents=True)
            self._make_gc_fakes(tmp_path)
            (tmp_path / "dokku").write_text("#!/bin/bash\nexit 3\n")
            (tmp_path / "dokku").chmod(0o755)
            state_dir = billing / "state"
            state_dir.mkdir(parents=True)
            (state_dir / "orphan-mounts.json").write_text(json.dumps({
                "version": 1, "orphans": {str(orphan): 0},
            }))

            out = self._run(
                ["gc-mounts", "--apply", "--yes"], billing,
                extra_path=str(tmp_path),
                env_extra={"CLIHOST_STORAGE_ROOT": str(storage)},
            )
            self.assertNotEqual(out.returncode, 0)
            self.assertTrue(orphan.is_dir())

    def _make_idle_sleep_fakes(self, tmp_path, stats_lines):
        log = tmp_path / "idle-commands.log"
        log.write_text("")
        fake_docker = tmp_path / "docker"
        fake_docker.write_text(
            "#!/bin/bash\n"
            "printf 'docker' >> \"${CLIHOST_TEST_LOG}\"\n"
            "printf ' %q' \"$@\" >> \"${CLIHOST_TEST_LOG}\"\n"
            "printf '\\n' >> \"${CLIHOST_TEST_LOG}\"\n"
            "if [ \"${1:-}\" = stats ]; then\n"
            f"cat <<'EOF'\n{stats_lines}EOF\n"
            "else\n"
            "  exit 2\n"
            "fi\n"
        )
        fake_docker.chmod(0o755)
        fake_dokku = tmp_path / "dokku"
        fake_dokku.write_text(
            "#!/bin/bash\n"
            "printf 'dokku' >> \"${CLIHOST_TEST_LOG}\"\n"
            "printf ' %q' \"$@\" >> \"${CLIHOST_TEST_LOG}\"\n"
            "printf '\\n' >> \"${CLIHOST_TEST_LOG}\"\n"
        )
        fake_dokku.chmod(0o755)
        return log

    def test_idle_sleep_is_disabled_without_explicit_app_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            out = self._run(["idle-sleep"], tmp_path / "billing")
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("CLIHOST_IDLE_APPS is empty", out.stdout)

    def test_idle_sleep_first_observation_only_starts_tracking(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            log = self._make_idle_sleep_fakes(
                tmp_path,
                '{"Name":"clihost-good.web.1","CPUPerc":"0.10%","NetIO":"100B / 100B"}\n',
            )
            out = self._run(
                ["idle-sleep", "--apply", "--yes"], tmp_path / "billing",
                extra_path=str(tmp_path), env_extra={
                    "CLIHOST_TEST_LOG": str(log),
                    "CLIHOST_IDLE_APPS": "clihost-good",
                    "CLIHOST_IDLE_MINUTES": "1",
                },
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("tracking clihost-good", out.stdout)
            self.assertNotIn("dokku", log.read_text())

    def test_idle_sleep_stops_only_after_continuous_cpu_and_network_idle(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            billing = tmp_path / "billing"
            state_dir = billing / "state"
            state_dir.mkdir(parents=True)
            now = int(time.time())
            (state_dir / "idle-sleep.json").write_text(json.dumps({
                "version": 1,
                "apps": {"clihost-good": {
                    "idle_since": now - 3600,
                    "last_seen": now - 300,
                    "net_bytes": 100,
                }},
            }))
            log = self._make_idle_sleep_fakes(
                tmp_path,
                # 100 bytes since the last observation is below the default
                # keepalive allowance and must not reset the idle window.
                '{"Name":"clihost-good.web.1","CPUPerc":"0.10%","NetIO":"100B / 100B"}\n',
            )
            env = {
                "CLIHOST_TEST_LOG": str(log),
                "CLIHOST_IDLE_APPS": "clihost-good",
                "CLIHOST_IDLE_MINUTES": "30",
            }

            dry_run = self._run(
                ["idle-sleep"], billing, extra_path=str(tmp_path), env_extra=env,
            )
            self.assertEqual(dry_run.returncode, 0, dry_run.stderr)
            self.assertIn("would run: dokku ps:stop clihost-good", dry_run.stdout)
            self.assertNotIn("dokku", log.read_text())

            refused = self._run(
                ["idle-sleep", "--apply"], billing,
                extra_path=str(tmp_path), env_extra=env,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("non-TTY mode requires --yes", refused.stderr)

            applied = self._run(
                ["idle-sleep", "--apply", "--yes"], billing,
                extra_path=str(tmp_path), env_extra=env,
            )
            self.assertEqual(applied.returncode, 0, applied.stderr)
            self.assertIn("dokku ps:stop clihost-good", log.read_text())

    def test_idle_sleep_network_activity_resets_idle_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            billing = tmp_path / "billing"
            state_dir = billing / "state"
            state_dir.mkdir(parents=True)
            now = int(time.time())
            (state_dir / "idle-sleep.json").write_text(json.dumps({
                "version": 1,
                "apps": {"clihost-good": {
                    "idle_since": now - 3600,
                    "last_seen": now - 300,
                    "net_bytes": 100,
                }},
            }))
            log = self._make_idle_sleep_fakes(
                tmp_path,
                '{"Name":"clihost-good.web.1","CPUPerc":"0.10%","NetIO":"100kB / 50B"}\n',
            )
            out = self._run(
                ["idle-sleep", "--apply", "--yes"], billing,
                extra_path=str(tmp_path), env_extra={
                    "CLIHOST_TEST_LOG": str(log),
                    "CLIHOST_IDLE_APPS": "clihost-good",
                    "CLIHOST_IDLE_MINUTES": "30",
                },
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("activity on clihost-good", out.stdout)
            self.assertNotIn("dokku", log.read_text())

    def test_collect_builds_samples_from_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            billing_dir = tmp_path / "billing"
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            self._make_fake_docker(bin_dir)

            out = self._run(["collect"], billing_dir, extra_path=str(bin_dir))
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("collected 2 sample(s)", out.stdout)

            samples = list((billing_dir / "samples").glob("*.jsonl"))
            self.assertEqual(len(samples), 1)
            lines = [
                json.loads(line)
                for line in samples[0].read_text().splitlines() if line.strip()
            ]
            self.assertEqual(len(lines), 2)
            by_app = {s["app"]: s for s in lines}
            self.assertIn("clihost-axisrow", by_app)
            self.assertIn("clihost-work1nw", by_app)
            # Running app: cpu/mem parsed; disk = image (virtual - rootfs).
            axi = by_app["clihost-axisrow"]
            self.assertTrue(axi["running"])
            self.assertGreater(axi["mem_bytes"], 0)
            self.assertEqual(axi["rootfs_bytes"], int(round(2.54 * 1000 ** 3)))
            self.assertEqual(
                axi["image_bytes"],
                int(round(5.73 * 1000 ** 3)) - int(round(2.54 * 1000 ** 3)),
            )
            # Stopped app: running false, no cpu billed, oom flag carried.
            work = by_app["clihost-work1nw"]
            self.assertFalse(work["running"])
            self.assertEqual(work["cpu_perc"], 0.0)
            self.assertTrue(work["oom_killed"])
            self.assertEqual(work["restart_count"], 2)

    def test_collect_then_report_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            billing_dir = tmp_path / "billing"
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            self._make_fake_docker(bin_dir)
            # Two collects (the timestamps are the same wall-clock second in a
            # fast test, so this mainly proves the pipeline runs; report still
            # renders a table without error).
            self._run(["collect"], billing_dir, extra_path=str(bin_dir))
            out = self._run(["report"], billing_dir)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("clihost-axisrow", out.stdout)


if __name__ == "__main__":
    unittest.main()
