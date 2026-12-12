# Codex read-only sandbox check

**Decision for [#136](https://github.com/axisrow/clihost/issues/136) — leave the shared app unchanged.**
The disposable CLIHost test stopped before Codex could list files. This
diagnostic requires no exception.

On `b293bfa`, Docker 29.9.2 (Linux amd64), Codex 0.177.3 and bubblewrap 0.8.0,
both checks below exited 1 as `hapi`. Bubblewrap reported a namespace creation
denial. The terminal fixture's `/health` and sshd checks passed before and after.
The local build used the Cloud proxy CA during downloads and combined final
file copies to fit the disk. The runtime files and Docker policy were unchanged.
Read-only execution remains unverified. No Claude data was present.

Bubblewrap needs to create a namespace to start the Linux sandbox. Changing the
container's namespace restrictions would also change which kernel operations
Claude, terminal sessions, SSH and other services in that container can request.
They share the container policy, and processes running as `hapi` can share home
data. A denial alone cannot distinguish a Docker syscall filter from kernel or
other host restrictions. We have no verified change limited to Codex. Keep
`TTYD_SANDBOX`, Docker policy and Codex protections intact. [Docker seccomp reference](https://docs.docker.com/engine/security/seccomp/)

## Run on a disposable Linux Docker host

Use a clean checkout and a local, disposable Docker context. Build with Codex
as the only optional CLI. Do not supply an env file, login, home volume, host
checkout mount or published port. The build needs package downloads. The check
runs offline with a read-only container filesystem and two temporary mounts.

```bash
docker build -t clihost-136:fixture \
  --build-arg INSTALL_CODEX=true --build-arg INSTALL_CLAUDE_CODE=false \
  --build-arg INSTALL_AGY=false --build-arg INSTALL_COPILOT=false \
  --build-arg INSTALL_OPENCODE=false --build-arg INSTALL_DROID=false \
  --build-arg INSTALL_HAPI=false --build-arg INSTALL_HERMES=false \
  --build-arg INSTALL_AO=false --build-arg INSTALL_CLOUDFLARED=false \
  --build-arg INSTALL_CHISEL=false --build-arg INSTALL_CODEHELPER=false . &&
docker run --rm --pull=never --network none --user hapi --read-only \
  --tmpfs /tmp --tmpfs /clihost-codex-check -i --entrypoint /usr/bin/python3 \
  clihost-136:fixture -I - < tests/integration/codex_sandbox.py
```

The [probe](../tests/integration/codex_sandbox.py) creates an empty home and
a two-file checkout. The checkout must initially be writable by `hapi`. It
invokes `codex sandbox --permission-profile :read-only --include-managed-config`
once with a fixed Python command. This uses Codex's sandbox without model
access. [Codex CLI reference](https://learn.chatgpt.com/docs/developer-commands?surface=cli)
and [permission profiles](https://learn.chatgpt.com/docs/permissions)

## Interpret the result

- Require exit 0 **and** `[PASS]`. The sandbox must list exactly `README.md`
  and `example.txt`. The directory and both files must report a read-only mount
  and no write access. The probe then checks the file names and contents
  against the originals. It never attempts a write from inside the sandbox.
- On `[STOP]`, any nonzero exit, or missing confirmation, stop the evaluation.
  A namespace denial means compatibility is blocked. Missing tools, an
  unsupported CLI, timeout, warnings or ambiguous output also fail closed.
  Never retry the command outside Codex. Record the image ID, CLI and Docker
  versions, exit status and sanitized result only.
- A pass applies only to this fixture. It gives no assurance about a different
  host, authenticated Codex sessions, or isolation of shared Claude data.
  Before any rollout, require separate approval, a demonstrated Codex-only
  scope and independent evidence of unchanged CLIHost and Claude access and
  isolation. If any condition is missing, leave the shared app unchanged.

## Terminal cross-check

After a successful build, this optional second disposable container uses
CLIHost's normal entrypoint and the same tmux wrapper as terminal 1. Keep it
offline. The shell copies only the probe to a temporary mount. Exit the
terminal to discard the container.

```bash
(
  set -euo pipefail
  cid=$(docker run --rm --pull=never --network none --tmpfs /clihost-codex-check \
    -d clihost-136:fixture)
  trap 'docker stop "$cid" >/dev/null' EXIT
  docker exec -i --user hapi "$cid" sh -ec \
    'umask 077; cat > /clihost-codex-check/probe.py' < tests/integration/codex_sandbox.py
  docker exec --user hapi "$cid" curl -fsS --retry 10 --retry-connrefused \
    http://127.0.0.1:8080/health
  docker exec --user hapi "$cid" timeout 15 sh -c 'until pgrep -x sshd; do sleep 1; done'
  docker exec --user hapi --workdir /home/hapi -it "$cid" /bin/tmux-wrapper.sh ttyd-1
  docker exec --user hapi "$cid" curl -fsS http://127.0.0.1:8080/health
  docker exec --user hapi "$cid" pgrep -x sshd
)
```

In that terminal run `codex --version`, `bwrap --version`, then
`python3 -I /clihost-codex-check/probe.py`, `echo $?` and `exit`. Apply the
pass criteria to the probe and the exit code printed **inside tmux**. The
outer shell reports service checks and cleanup only. Verify `status=ok`,
`ttyd=running` and an sshd PID before and after.

## Rollback and expiry

The diagnostic installs nothing in the app. The containers discard their
temporary mounts on exit. Remove the local fixture image after recording the
result. There is no production change to undo.

Before any separately approved exception, record the previous image digest,
runtime settings, owner, expiry and baseline access checks. On a failed check,
scope change, expiry or acceptance of [#135](https://github.com/axisrow/clihost/issues/135),
whichever comes first, the operator must remove the exception, restore the
recorded baseline and verify the effective settings, terminal access, SSH and
Claude isolation. Keep Codex blocked if the sandbox cannot start.
