# A shared terminal contract for CLIHost

[Issue #155](https://github.com/axisrow/clihost/issues/155) · First checkpoint for scope review.
Only the runtime baseline below exists today. The tools and Cloud cases are proposals.

## Reuse and gaps

| Capability | Current source | Boundary for the shared service |
| --- | --- | --- |
| Create, list, delete | [Proxy](../app/ttydproxy/app.py) exposes authenticated POST/GET `/terminals` and DELETE `/terminals/{id}`, with CSRF on mutations. [Manager](../app/ttydproxy/manager.py) locks local allocation. | Enforce ownership before every lookup. Local IDs restart at 1. Bind an opaque handle to the workspace, runtime generation and local ID. Never return PID or port. |
| Browser attach | GET `/ttyd{id}`, leased proxy connections and [tmux attachment](../bin/tmux-wrapper.sh) | A page load does not prove execution liveness. The wrapper can create a missing session. Require a live matching execution for reconnect and fail closed if it disappears. |
| Status and I/O | [Runtime projection](../bin/clihost_runtime.py) filters by grant. ttyd proxies interactive traffic. | Use authorized observations for status. A running process does not prove task progress. Ordered output, scoped input and execution lifecycle still need a backend adapter. |
| Identity and resources | [Public Cloud guide](README.md#clihost-cloud) documents GitHub waitlist entry and status. | Cloud owns approval, provisioning, quotas and billing. Internal API shapes remain unverified. Standalone uses operator identity, permissions and limits. |

No CLIHost MCP server was found in the proxy, scripts or package manifest.
Evaluate one separate service using the [official Python SDK](https://github.com/modelcontextprotocol/python-sdk)
to keep the proxy standard-library only. [Codex](https://developers.openai.com/codex/mcp/)
and [OpenCode](https://opencode.ai/docs/mcp-servers/) document stdio and Streamable HTTP.
Test local stdio and authenticated HTTPS with the same tool definitions after approval.
Client configuration and provider sign-in remain untested.

## Proposed tool signatures

IDs and cursors are opaque strings. Derive the principal and authorized workspace
from the connection. Reject unknown arguments, including identity, plan, shell
command and infrastructure credentials. Return structured tool errors with
`code` and boolean `retryable`. Use the same `not_found` for foreign and missing handles.

| Tool and inputs | Successful output |
| --- | --- |
| `worker_start(request_id: string, harness: codex or opencode)` | Session with terminal_id, execution_id, harness and state (starting, active, stopped or failed) |
| `worker_list()` | Array of authorized sessions |
| `worker_status(terminal_id: string)` | Session |
| `terminal_read(terminal_id: string, cursor: string, limit: integer)` | Bounded UTF-8 text and next_cursor. Empty cursor starts at earliest retained output. |
| `terminal_input(terminal_id: string, execution_id: string, request_id: string, text: string)` | Accepted request_id, once per execution. Reject stale execution IDs. |
| `terminal_attach(terminal_id: string)` | Same session and a fresh single-use HTTPS browser grant with expiry |
| `worker_stop(terminal_id: string, execution_id: string)` | Stopped session after confirmed cleanup. Repeated stop is idempotent. |

### First launch with a pre-existing terminal

`app.main` creates a terminal before serving requests. With one slot, a blind POST
already gets 429. Under the same backend reservation used by MCP, CLI, browser
and API, replay a matching start request before allocating anything. Reject a
changed payload under that key. Claim the boot terminal only with trusted proof
that it belongs to this workspace and is idle and unclaimed. Never adopt the
first listed shell by ID. Otherwise create within policy or reject. Count the
boot terminal against terminal capacity, independently of active executions.
Roll back failed starts and reconcile uncertain starts before retrying.
A local 429 can also mean unavailable ports. Never infer a Cloud plan from it.

Free permits one isolated app, terminal, harness and active execution.
Paid checks actual capacity, budget and resource grants. Standalone can allow
multiple workers without billing. Deny pending or suspended Cloud identities
before provisioning. Require native workspace authentication and quota before
launch. Return `auth_required` or `quota_exhausted` without switching providers.

## Offline QA

Run from the repository root with Python's standard library.

```sh
PYTHONPATH=app python -m unittest tests.unit.test_ttyd_manager tests.integration.test_ttyd_handler tests.integration.test_ttyd_http_boundary tests.unit.test_clihost_runtime
python -m json.tool tests/acceptance/fixtures/mcp-contract.json
```

[Fixture](../tests/acceptance/fixtures/mcp-contract.json) sections have separate meanings.

1. **runtime** reproduces local HTTP behavior. For each fresh manager set both
   limits to max_terminals. Use the [loopback test](../tests/integration/test_ttyd_http_boundary.py)
   signed session and CSRF headers, synthetic user lookup and real manager.
   Stub process start, readiness, stop and tmux cleanup. Seed one live terminal
   as startup does. GET /ttyd1 twice (200, one spawn total), race two POSTs to
   /terminals, compare sorted statuses and GET /terminals IDs with the row.
   DELETE each ID (200), then GET /ttyd1 (302, no new spawn).
2. **proposed** describes unimplemented acceptance tests. Reset approved synthetic
   accounts and one idle owned boot terminal per row. Compare tool schemas across
   editions. Race the two distinct starts via MCP and browser, then repeat via
   CLI and API. Compare active count and losing error code independent of order.
   Slots are synthetic one-worker resource units. Replay the winner and attach
   twice without changing counts. Check the same marker via input, browser and
   cursor reads. Deny Bob every operation on Alice's handle.
3. Redeem each grant once over HTTPS into a secure terminal-only session bound
   to the authorized browser identity when available. Reject replay, expiry,
   revocation and wrong tenant or terminal. Keep grants and I/O out of logs.
   Inject readiness failure and verify reservation release. Stop twice and
   check no orphan process or charge.
4. Hold Cloud onboarding, native sign-in and checkpoint replacement for isolated
   QA. Use fake harnesses and a synthetic queue owned by the orchestrator.
   Switch Codex to OpenCode and back after quiescence. Preserve files, changes
   and queue position, recover a failed switch without overlap and verify
   quota-blocked continuation only under separately approved policy.
