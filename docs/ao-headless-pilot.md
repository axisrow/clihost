# Headless AO pilot on CLIHost (issue #144)

Opt-in, isolated pilot deployment that runs the AO daemon, task dispatch and
worker sessions **on CLIHost**, so a running worker finishes and the next task
starts while the Mac is powered off or offline. The Mac is an optional client.
This document is the pilot runbook; it does **not** change the shared service
defaults and is not a production cutover.

Boundaries (from #144 scoping, 2026-12-23):

- The pilot is a **separate, isolated CLIHost deployment** for one project.
  The existing shared container and its queue are never touched.
- Any real server deployment (Dokku host walk, new containers on the server)
  requires explicit user confirmation first; local preparation comes first.
- The universal external worker sandbox (#135) and the stable management
  endpoint (#143) are separate tracks. The historical #136 workarounds are
  superseded and are not used here.

## Historical verified facts about the previous AO_REF

The historical pilot used `AO_REPO=https://github.com/axisrow/agent-orchestrator.git`
at `AO_REF=405be363fbe414dd93a81b12dfcfea112e277741`. The headless path was verified **against that exact commit** (code inspection,
no deploy). The current image pin is `AO_REF=b295dd2678195464e627a0408f70cb9a4c9254a3`;
repeat the scoped headless pilot before any deployment of it. Historical findings:

1. **The daemon runs without any client.** The desktop supervisor link is
   optional: without it the daemon "still works (e.g. headless `ao start`),
   it just will not auto-stop when a frontend dies"
   (`backend/internal/daemon/daemon.go`, supervisor listener block). No
   Mac-hosted process participates in dispatch or session lifetime.
2. **Sessions survive a daemon restart.** Graceful shutdown deliberately does
   not tear down sessions; on the next boot `sessMgr.Reconcile(ctx)` adopts
   crash-surviving tmux runtimes, terminates dead ones, reaps leaked tmux and
   preserves session IDs (`daemon.go` Reconcile-on-boot + shutdown comment).
3. **Single queue owner.** A new daemon refuses to start while a predecessor
   actually serves the recorded loopback port (run-file + `/healthz` probe
   matching service name and PID, `backend/internal/daemon/stale.go`); a
   run-file left by a crashed predecessor is stale and is overwritten. Two
   daemons — the duplicate-worker failure mode — cannot coexist on one volume.
4. **Durable state location.** The daemon keeps its SQLite DB, session
   worktrees and artifacts under `AO_DATA_DIR` (default `~/.ao/data`) and the
   run-file under `AO_RUN_FILE` (default `~/.ao/running.json`)
   (`backend/internal/config/config.go`). `entrypoint.sh` starts the daemon
   via `run_as_hapi_argv` with `HOME=/home/hapi`, so with a volume mounted at
   `/home/hapi` (the project standard, issue #69) **all AO state is durable by
   default**. `warn_if_ao_state_outside_home` warns when an operator points
   `AO_DATA_DIR`/`AO_RUN_FILE` outside the home dir.
5. **Linux runtime support.** The terminal runtime selects tmux on Linux;
   `tmux` and `git` are already in the base apt layer (issue #83 runtime deps).

**Pin limitation (must be coordinated before cutover):** upstream PR
axisrow/agent-orchestrator#418 ("first-class headless daemon path") was merged
**after** the pin (2026-12-08 vs 2026-06-28), and the pinned backend contains
no autonomous task queue: **dispatch is driven by an orchestrator agent
session**, which must therefore itself run on CLIHost (as a session in the
container, talking to the loopback daemon). Upstream #419 (service profile /
supervision) is still open. Retargeting `AO_REF` past #418/#419 is a separate,
explicit decision — CLAUDE.md documents the retarget procedure.

## Pilot topology

```
Mac (optional client, may be off)
  │  ssh -L 127.0.0.1:3001:127.0.0.1:3001 hapi@<clihost-pilot>   (#79 tunnel)
  ▼
CLIHost pilot container
  ├─ sshd (22)                    — container main process
  ├─ ttyd proxy (8080)            — web terminal (unchanged)
  └─ ao daemon (127.0.0.1:AO_PORT, default 3001)   — loopback-only by design
       ├─ SQLite state            /home/hapi/.ao/data/agent-orchestrator.db
       ├─ session worktrees       /home/hapi/.ao/data/worktrees/<project>/…
       ├─ artifacts               /home/hapi/.ao/data/artifacts/…
       └─ run-file (ownership)    /home/hapi/.ao/running.json
```

- Enable with `AO_DAEMON_ENABLED=true` (plus `SSH_TUNNEL_ENABLED=true` for the
  Mac client path; `-L 127.0.0.1:3001:127.0.0.1:3001` reaches the API).
- The daemon's startup contract is unchanged: started by `entrypoint.sh`,
  liveness-checked once, **not supervised or restarted**
  (docs/service-lifecycle.md). Recovery procedures below are operator (or
  orchestrator-session) procedures, not entrypoint supervision.
- GitHub, model access and the Linux test toolchain run from the container
  directly (no Mac proxy, tunnel or mounted directory). Credentials live on the
  `/home/hapi` volume (`.config/gh`, `~/.claude` per existing contracts).

## Queue ownership, concurrency, and stall vs gate-wait

- **Ownership:** CLIHost (the container's `ao daemon` on the pilot volume) is
  the sole owner of the pilot queue. The run-file probe (fact 3) makes a
  second daemon impossible; reconnecting Mac clients attach to the same
  history and ownership — nothing is re-created client-side.
- **Worker concurrency:** the pinned backend has no daemon-side concurrency
  knob; concurrency is the orchestrator session's policy (how many workers it
  spawns and how many gates it holds). Bound it in the orchestrator session
  config for the pilot so the daemon stays responsive under build load.
- **Gate-wait vs stall:** a legitimate gate wait (pending review, required
  input) shows an attached, idle session whose progress events stopped at an
  explicit gate; a stall shows a session with no progress events and no gate
  state. Recovery policy: bounded retries (attempt counter in the orchestrator
  session), never kill without preserving uncommitted changes (worktrees are
  on the volume; `gitworktree` refuses to destroy dirty worktrees —
  `ErrWorkspaceDirty`), and an actionable blocker report when retries are
  exhausted.

## Recovery procedures

1. **Daemon died, container alive** (acceptance: "stop AO while the container
   stays up"): restart the daemon with the same command the entrypoint uses:
   ```bash
   docker exec -d <container> su hapi -c \
     'AO_PORT=3001 ao daemon >> /home/hapi/.hapi/ao-daemon.log 2>&1'
   ```
   Reconcile-on-boot adopts surviving sessions with the same IDs; the stale
   run-file is overwritten (fact 2/3). No duplicate workers: the only spawner
   is the orchestrator session, which kept running in its own tmux session.
2. **Container recreated with its volumes** (acceptance: "recreate the
   container with its volumes"): the entrypoint restarts the daemon against
   the persisted state. Sessions that lived in the old container's tmux are
   gone; Reconcile captures and terminates their dead runtimes — session
   history, projects and uncommitted worktree changes (all on the volume) are
   intact. The orchestrator session must be restarted by the operator (it is
   a container-local process); it re-attaches to the same task history.
3. **Failed recovery:** if Reconcile fails or the daemon crash-loops, keep
   `/home/hapi/.ao/data` untouched (it is the evidence and the state), report
   the blocker with the daemon log (`/home/hapi/.hapi/ao-daemon.log`), and
   fall back to local execution per the rollback below.

## Local acceptance fixtures

`tests/acceptance/ao_pilot_fixture.sh` runs the four infrastructure scenarios
from #144 locally in one pass (Docker, synthetic agent — no model/GitHub
access, in the spirit of the #135 offline QA fixture; `--keep` leaves the
container/volume for inspection):

| Scenario | Issue #144 acceptance item |
| --- | --- |
| `queue` | Queue two tasks; no client connection; A completes and B starts, both produce verifiable marker files |
| `restart` | Stop the daemon while the container stays up; restart it; same session IDs, no duplicate workers |
| `recreate` | Recreate the container with its volume; state and history intact, no duplicate workers or PRs |
| `reconnect` | A fresh client sees the same task history and ownership |

The fixtures model "task" as an AO session with a fake `claude` binary on the
container PATH (the synthetic agent writes a marker file into the session
worktree) and model "dispatch" with a detached in-container driver script —
the same role the orchestrator session plays in the real pilot. GitHub/PR and
real-model behaviour is exercised by the server-side pilot, not by these
fixtures.

## Rollback to local execution

1. Stop dispatching on the pilot: pause/kill the orchestrator session
   (`ao session kill <orchestrator-id>`), let in-flight workers finish or
   stop them explicitly.
2. Record final task state from the pilot (`ao session ls`, telemetry) — the
   volume remains the archive.
3. Stop the pilot deployment (container down; volume kept).
4. Resume on the Mac: run AO locally (the pre-pilot setup), `ao project add`
   the same repository if it is not already registered, and continue tasks
   from the recorded state. Nothing on the shared CLIHost deployment changed,
   so there is nothing to revert there.
