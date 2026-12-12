# Run Codex on Dokku

Use a **new, single-operator app** on a Docker-local Dokku host. Each
[`dokku run`](https://dokku.com/docs/processes/one-off-tasks/) starts a fresh
container. The [app manifest](../deploy/codex/app.json) scales web to zero.
There is no listener, SSH server, runner, cron task or shared terminal. Leave
the existing CLIHost app, its configuration, storage and sessions alone.

**Host prerequisite** — the unprivileged Codex Linux sandbox must already
work under the host's normal container policy. A separate app cannot grant
missing namespace support. If `check` fails (including a Bubblewrap permissions
error), stop. Use a compatible, approved host. Keep the sandbox, kernel
policy, Docker security profiles and capability restrictions intact.

## Prepare isolated storage

Use fresh, local directories. The following host-admin example assumes
rootful Docker without UID remapping. With user namespaces, map the image's
UID/GID 1000 to the corresponding host IDs. Check the app name and storage
path are unused before proceeding.

* `/project` is a separate checkout, mounted read-only. Use a clean clone of
  the approved project from a credential-free URL. If necessary, use a
  repository-specific, read-only credential **on the host only**. Keep
  credentials, local Git alternates and shared worktrees out of the checkout.
  Review the files, Git history and project configuration before use. Codex
  can read the project and send context to its provider.
* `/home/node/.codex` is the only persistent writable mount. It holds this
  app's sign-in and session history. Use mode 0700 and protect backups like
  credentials. Never seed it from another user's home.

For a disposable offline smoke test, create the following fixture in place
of a real clone. Run these commands only for a new test app.

```bash
set -euo pipefail
base=/var/lib/dokku/data/storage/codex-reader
test ! -e "$base"
install -d -m 0700 "$base"
install -d -m 0700 -o 1000 -g 1000 "$base/state"
git init -q "$base/project"
touch "$base/project"/{alpha.txt,bravo.txt,.hidden}
chown -R 1000:1000 "$base/project"
```

For a real project, substitute a fresh `git clone --no-local --depth 1` into
`$base/project` for the fixture's `git init` and `touch` steps. Keep the host
parent private. Never mount a parent directory, a Docker socket, a CLIHost
volume, Claude data or Telegram files. Check inherited Dokku settings too.
Do not import CLIHost's environment or set any app secrets.

## Build and check offline

Build from the dedicated directory with normal package registry access.
The following run uses the synthetic directories above, with networking
disabled. The Codex CLI runs a fixed `/bin/ls -1` inside its read-only sandbox.
Success means exit status zero and exactly `alpha.txt` and `bravo.txt`.

```bash
docker build -t codex-reader deploy/codex
docker run --rm --network none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs=/tmp:rw,nosuid,nodev,mode=1777 \
  --mount="type=bind,src=$base/project,dst=/project,readonly" \
  --mount="type=bind,src=$base/state,dst=/home/node/.codex" \
  codex-reader check
```

The launcher rejects missing storage, a writable checkout, unexpected
application mounts and arbitrary commands. Every login, start and resume
repeats the sandbox check before invoking the requested action. A failure
never falls back to a shell. The [system policy](../deploy/codex/requirements.toml)
limits sessions to read-only access, denies escalation requests and disables
web search and MCP servers. `python -m pytest tests/unit/test_codex_reader.py`
checks the launcher with a simulated CLI, independently of host support.

## Configure only the new app

After the offline check passes, run the following on the Dokku host with
the same `base` path. These [Docker options](https://dokku.com/docs/advanced-usage/docker-options/)
apply only to one-off containers. Verify the report shows just the intended
mounts and restrictions. The app needs outbound access to Codex for sign-in
and interactive use. Restrict it to approved endpoints on the host.

```bash
dokku apps:create codex-reader
dokku proxy:disable codex-reader
dokku docker-options:add codex-reader run "--mount=type=bind,src=$base/project,dst=/project,readonly"
dokku docker-options:add codex-reader run "--mount=type=bind,src=$base/state,dst=/home/node/.codex"
dokku docker-options:add codex-reader run "--read-only"
dokku docker-options:add codex-reader run "--tmpfs=/tmp:rw,nosuid,nodev,mode=1777"
dokku docker-options:add codex-reader run "--cap-drop=ALL"
dokku docker-options:add codex-reader run "--security-opt=no-new-privileges"
dokku docker-options:report codex-reader
```

From a reviewed commit in this repo, send **only** the app directory using
[Dokku's archive input](https://dokku.com/docs/deployment/methods/archive/).
Replace `dokku.example.org` with the approved host. Sending the repository
root would select CLIHost's Dockerfile and cron manifest.

```bash
git archive --format=tar HEAD:deploy/codex | ssh dokku@dokku.example.org git:from-archive codex-reader --
```

## Start and resume

In a private terminal on the host, run `dokku run codex-reader check`.
Confirm the expected filenames and zero exit status before signing in.
Use a dedicated least-privilege identity for this project. Complete the
device flow privately and keep access to the app and its logs restricted.

```bash
dokku run codex-reader login
dokku run codex-reader start
```

In the test session, ask Codex to list visible filenames in `/project` using
`ls -1`, then verify `test ! -w /project && test ! -e /home/hapi` succeeds.
Record the session UUID and exit normally. Avoid concurrent sessions on
the same state directory.

To update, repeat the archive command for the new revision and keep both
mounts at the same paths. Run `check` again. Resume the latest session with
`dokku run codex-reader resume` or select one with
`dokku run codex-reader resume <session-uuid>`. Confirm prior context is
present. If it is missing, check the dedicated state mount and ownership
before signing in again. To roll back, send the last reviewed app archive
and repeat the check. No CLIHost deploy or restart is involved.
