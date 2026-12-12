"""Offline contract tests for the standalone Dokku image and its launcher."""
import json
import os
from pathlib import Path
import subprocess
import tomllib

import pytest


APP = Path(__file__).resolve().parents[2] / "deploy" / "codex"
PROBE = "sandbox --permission-profile :read-only --include-managed-config -- /bin/ls -1"


def test_independent_build_and_policy():
    assert json.loads((APP / "app.json").read_text()) == {"formation": {"web": {"quantity": 0}}}
    assert (APP / ".dockerignore").read_text().splitlines() == [
        "*", "!app.json", "!entrypoint.sh", "!requirements.toml",
    ]
    dockerfile = (APP / "Dockerfile").read_text()
    assert "USER node" in dockerfile
    assert 'ENTRYPOINT ["/usr/local/bin/codex-reader"]' in dockerfile
    assert 'CMD ["check"]' in dockerfile
    assert "EXPOSE" not in dockerfile

    policy = tomllib.loads((APP / "requirements.toml").read_text())
    assert policy["allowed_approval_policies"] == ["never"]
    assert policy["allowed_sandbox_modes"] == ["read-only"]
    assert policy["allowed_permission_profiles"] == {":read-only": True}
    assert policy["default_permissions"] == ":read-only"
    assert policy["allowed_web_search_modes"] == []
    assert policy["mcp_servers"] == {}
    assert "/home/node/.codex/auth.json" in policy["permissions"]["filesystem"]["deny_read"]


@pytest.fixture
def reader(tmp_path):
    # Map the container's fixed paths and UID onto pytest's temporary tree.
    # Keep the production launcher free of path or policy override switches.
    project = tmp_path / "project"
    project.mkdir()
    home = tmp_path / "home"
    state = home / ".codex"
    state.mkdir(mode=0o700, parents=True)
    script = (APP / "entrypoint.sh").read_text()
    script = script.replace("/home/node", str(home)).replace("/project", str(project))
    script = script.replace("/etc/codex", str(APP)).replace("/usr/local/bin/codex", str(tmp_path / "codex"))
    script = script.replace("$EUID == 1000", f"$EUID == {os.geteuid()}")

    def stub(name, body):
        file = tmp_path / name
        file.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
        file.chmod(0o700)

    stub("findmnt", """
        case "${!#}" in
            TARGET,FSTYPE) printf '%s\\n' "$MOUNTS" ;;
            VFS-OPTIONS) printf '%s\\n' "$OPTIONS" ;;
            *) exit 1 ;;
        esac
    """)
    stub("mountpoint", '[[ $MOUNTED == yes ]]')
    stub("timeout", '[[ $1 == 30 ]]; shift; exec "$@"')
    stub("codex", """
        [[ $CODEX_HOME == "$HOME/.codex" && -z ${TELEGRAM_BOT_TOKEN+x} ]]
        [[ $PWD == "${HOME%/*}/project" ]]
        echo "$*" >> "$CODEX_HOME/calls"
        if [[ $1 == sandbox ]]; then
            [[ ! -e "$CODEX_HOME/unavailable" ]] || exit 1
            echo sample.txt
        fi
    """)

    def run(*args, options="ro,relatime", extra="", mounted="yes", state_fs="ext4"):
        return subprocess.run(
            ["bash", "-c", script, "codex-reader", *args], text=True, capture_output=True,
            env={
                "PATH": f"{tmp_path}:/usr/bin:/bin", "TELEGRAM_BOT_TOKEN": "synthetic",
                "MOUNTS": f"/ overlay\n/tmp tmpfs\n{project} ext4\n{state} {state_fs}{extra}",
                "OPTIONS": options, "MOUNTED": mounted,
            },
        )

    return run, project, state


def test_check_login_start_and_resume_share_only_dedicated_state(reader):
    run, project, state = reader
    session = "12345678-1234-1234-1234-123456789abc"
    result = run("check")
    assert result.returncode == 0 and result.stdout == "sample.txt\n"
    for args in [("login",), ("start",), ("resume",), ("resume", session)]:
        result = run(*args)
        assert result.returncode == 0 and result.stdout == "", result.stderr
    policy = f"--no-daemon --sandbox read-only --ask-for-approval never --cd {project}"
    assert (state / "calls").read_text().splitlines() == [
        PROBE, PROBE, "login --device-auth", PROBE, policy,
        PROBE, f"resume {policy} --last", PROBE, f"resume {policy} {session}",
    ]


def test_unavailable_sandbox_blocks_every_action(reader):
    run, _, state = reader
    (state / "unavailable").touch()
    for action in ("check", "login", "start", "resume"):
        assert run(action).returncode != 0
    assert (state / "calls").read_text().splitlines() == [PROBE] * 4


def test_unsafe_storage_fails_before_codex(reader):
    run, project, state = reader
    assert run("start", options="rw,relatime").returncode != 0
    assert run("start", mounted="no").returncode != 0
    assert run("start", state_fs="tmpfs").returncode != 0
    for mount in ["/home/hapi", "/data", f"{project}/nested", f"{state}/nested"]:
        assert run("start", extra=f"\n{mount} ext4").returncode != 0
    state.chmod(0o755)
    assert run("start").returncode != 0
    assert not (state / "calls").exists()


def test_no_arbitrary_commands_or_flags(reader):
    run, _, state = reader
    for args in [(), ("sh",), ("start", "--help"), ("resume", "--all"), ("check", "extra")]:
        result = run(*args)
        assert result.returncode != 0 and "usage:" in result.stderr
    assert not (state / "calls").exists()
