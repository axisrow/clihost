# Worker quota continuity — first checkpoint

[Issue #156](https://github.com/axisrow/clihost/issues/156) remains open.
**Decision: keep automatic execution disabled.** The image lacks a switch-capable
AO pin. The usage bridge accepts a provider but cannot attest which login supplied
a reading. Both gates must be resolved before automatic handoff. This audit
changes no image, service, settings, credentials or runtime policy.

## Reuse and version boundaries

* CLIHost [5b56a26](https://github.com/axisrow/clihost/blob/5b56a26ee71a8a829efdde8658d4373fe5614532/Dockerfile#L159-L201)
  uses Debian bookworm-slim. The npm manifest and installer cover Codex, Claude
  Code and OpenCode. Neither CodexBar component is bundled. For a future opt-in
  build follow the AO enabled/placeholder stages and the non-npm flag validation
  in `build.sh`. Pin an immutable glibc CLI release and per-architecture digest
  (amd64 → x86_64, arm64 → aarch64), Swift builder digest, bridge commit and
  Package.resolved. Verify Swift libraries and loader in the final image on
  both architectures. Include pins in cache invalidation. Rebuild and roll
  back the pair together, outside the Hermes startup updater in `entrypoint.sh`.
  No verified release checksums or image compatibility claim yet.
* The image's [AO pin](https://github.com/axisrow/agent-orchestrator/blob/405be363fbe414dd93a81b12dfcfea112e277741/backend/internal/cli/session.go#L140-L155)
  exposes restore. Searching that revision's backend for `switch-agent`,
  `resume-agent` and `StartAccountTransition` gives no matches.
* Later AO [de9f06d](https://github.com/axisrow/agent-orchestrator/blob/de9f06dddd1354e17985dd2a760c0ae101d00b54/backend/internal/cli/session_switch.go#L81-L110)
  has `ao session switch-agent ID TARGET --idempotency-key KEY --json` and
  `agent-switch` inspection. Its [guard](https://github.com/axisrow/agent-orchestrator/blob/de9f06dddd1354e17985dd2a760c0ae101d00b54/backend/internal/session_manager/agent_switching.go#L245-L270)
  requires a worker, workspace and mode-specific handles, allows only
  codex ↔ claude-code and rejects the same harness. The command carries no
  destination profile. Require a proven target binding before using it.
* For a legitimate, separately approved same-harness login change, evaluate
  [PUT /agents/accounts/sessions/{sessionId}](https://github.com/axisrow/agent-orchestrator/blob/de9f06dddd1354e17985dd2a760c0ae101d00b54/backend/internal/httpd/controllers/agent_accounts.go#L46-L60)
  within AO. [StartAccountTransition](https://github.com/axisrow/agent-orchestrator/blob/de9f06dddd1354e17985dd2a760c0ae101d00b54/backend/internal/session_manager/agent_account.go#L11-L76)
  validates a distinct account, requires native conversation access, drains
  and stops the source, then rebinds after resume. Reject ambiguous identity,
  missing access, shared exhausted limits and any attempt to rotate around
  limits. Never expose the account-management routes to workers.
* [AO #23](https://github.com/axisrow/agent-orchestrator/issues/23) is closed.
  Later AO's respawn handles an exited agent. [#510](https://github.com/axisrow/agent-orchestrator/issues/510)
  concerns model selection, [#497](https://github.com/axisrow/agent-orchestrator/issues/497)
  documents a missed 429 and [#556](https://github.com/axisrow/agent-orchestrator/issues/556)
  owns cross-host routing. Keep the queue, policy, reservations and switch
  reconciliation in AO/SuperAO. Require a tested compatible AO revision before
  adopting those primitives. No queue or alternate dispatcher in CLIHost.

## Linux evidence and proposed usage boundary

[CodexBar source table](https://github.com/steipete/CodexBar/blob/4fe80b9893462a85ea3a472f76afdcba2d913a27/docs/providers.md)
and [CLI guide](https://github.com/steipete/CodexBar/blob/4fe80b9893462a85ea3a472f76afdcba2d913a27/docs/cli.md)
describe candidates. The 120 IDs in docs/provider-ids.md include other
platforms. Linux lacks automatic browser import. No live source was probed.

| Provider | Documented path | First gate |
|---|---|---|
| codex | CLI RPC/PTY or explicit OAuth | Pin one local authorized source and require matching source tag |
| claude | Linux auto tries web, OAuth, CLI PTY | Disable ambiguous fallback. Bridge drops the documented `claude` source label |
| zai | Region-specific API token | Verify region, identity and tool compatibility independently of Claude login |
| opencode / opencodego | Manual cookies / API, CLI or local SQLite history | Local cost lacks quota authority. Mixed source labels can disappear. AO switch unavailable |
| copilot / factory | Token API / key, cookies or stored login | Exclude until harness and identity supported |
| antigravity | agy usage, status line or offline count | Offline counts cannot authorize admission |

[CodexBar-MCP 7f24f0c](https://github.com/axisrow/CodexBar-MCP/tree/7f24f0ce62d1714309e26f9a258e6d75f9154110/Sources/CodexBarMCP)
uses Swift 6.2.3+, SDK 1.0.0, local stdio. CLI.swift inherits environment,
resolves absolute PATH directories on every call and waits up to 25 seconds.
Usage.swift strips identity and filters source labels. main.swift only accepts
an optional provider. The bridge cannot pass explicit account or source flags.

1. [Common MCP #155](https://github.com/axisrow/clihost/issues/155) should
   resolve an opaque grant from the authenticated caller, tenant, workspace,
   worker, provider, profile and auth generation. Require explicit delegated
   grants for AO too. Deny mismatches before cache lookup or process launch.
   Use an isolated principal and private HOME/XDG/config per grant with exactly
   one verified login, immutable binary PATH, allowlisted environment and no
   ambient fallback accounts. A shared writable home cannot establish identity.
2. Run an absolute bridge binary, initialize MCP, send initialized, then
   tools/call for `get_usage` with exactly one bound provider. Reject empty,
   bulk and caller-selected scope. Consume only structuredContent. Coalesce
   concurrent reads per grant, budget per tenant, invalidate on revocation,
   enforce a minimum poll interval, bounded output and process-tree timeout.
   Respect longer Retry-After. Log only reason codes and opaque operation IDs.
3. Require one matching row, allowlisted source, no errors, valid fresh
   updatedAt and all policy-required windows. Reject future samples, unknown
   usage, malformed percentages, missing or past resets and partial errors.
   Derive remaining as 100 minus known usedPercent in [0,100]. Preserve native
   pace per lane. Missing pace disables prediction. Never assume unlimited
   capacity or infer a quota event from screen text or an arbitrary 429.

## Proposed handoff and synthetic acceptance vectors

At 12:00:00Z, grant A binds queue Q, task T, workspace W, generation 7 to
Codex. Example bridge result for a separate approved Claude destination B:

```json
{"providers":[{"provider":"claude","source":"oauth","usage":{"updatedAt":"2026-12-26T11:59:50Z","primary":{"usageKnown":true,"usedPercent":35,"windowMinutes":300,"resetsAt":"2026-12-26T14:00:00Z"}},"pace":{"primary":{"willLastToReset":true}}}]}
```

With a synthetic 60-second freshness budget and only primary required,
B has 65% remaining. The grant establishes identity outside this JSON.
Manual mode waits for selection. Paced mode defers new work according to the
configured windows and native pace, retaining selection. Automatic mode
requires authoritative exhaustion, an ordered owner allowlist, valid auth,
compatible installed tools, independent quota and explicit cost approval.
[Cloud #35](https://github.com/axisrow/clihost_cloud/issues/35) must admit
the replacement under the same reservation (Free ≤1 active, paid within
resource, safety and budget limits). Standalone enforces owner capacity.

| Synthetic input or fault | Required observation in a future integration test |
|---|---|
| Confirmed A quota 429, Retry-After 120s, eligible B | Fence Q/T/7 once, drain writes, atomically persist W snapshot, artifact hashes, completed step 1, next step 2 and operation ID. Confirm A stopped, revalidate B, start B on W, verify hashes and acknowledge step 2 once under generation 8. No A retry before cooldown and reset |
| Concurrent duplicate or restart after start | Reconcile the same durable operation and generation before retry. Unknown liveness blocks both launches. At most one writer |
| B fails or returns 429 before acknowledgement | Fence and verify B stopped, retain checkpoint and reason. Restore A only if eligible and safe. Otherwise suspend without cascading retries |
| A reset 12:01, B reset 14:00, A cooldown to 12:02 | Wake at 12:02 for a fresh check, using the earliest eligible maximum across each candidate's blocking deadlines. Unknown reset stays held |
| Explicit legitimate profile change within Claude Code | Validate separate grant and native access, drain, transition and verify new binding. Reject unchanged identity, revoked auth or limit evasion before stop |
| Other tenant, forbidden destination, expired auth or missing harness | Deny before reading another scope or launching. Assert no secrets in output, diagnostics or checkpoint |
| Sample at 11:58, missing source, usageKnown false, provider error or unknown quota | Return unknown, hold and request resolution. No automatic launch or polling loop |

Reuse the fake harness pattern from [the AO pilot](../tests/acceptance/ao_pilot_fixture.sh)
and the bridge's synthetic SDK stdio tests. These vectors specify expected
behavior. Image installation, scoped live attribution, queue recovery,
admission and end-to-end switches still require independent verification.

## Measured offline bridge check

On Linux x86_64, unpack the bridge commit above into an empty directory.
Use Swift 6.2.3 Jammy (image digest
`sha256:33c73fc133767cdaafde26f0f9967c96ab25ff77618b7df1eabf46140bf2b6e6`).
With locked dependencies, `swift build --build-tests -j 4 --force-resolved-versions`
reported 231.27 s. With networking disabled, `swift test --skip-build` passed
4/4 in 0.169 s, including the real SDK stdio test with a fake CLI.

A second offline run against `.build/debug/codexbar-mcp` took 17.655 s
including container startup. Put a synthetic executable named `codexbar` first
in an isolated absolute PATH. Have it check the argv prefix
`usage --format json --no-credits --provider` and print one JSON row per call.
Initialize stdio with MCP 2025-06-18 and inspect structuredContent and text.

* For claude use the sample above with source `claude`, updatedAt
  `2026-12-26T11:58:00Z` and a synthetic usage.accountEmail. The source and email
  disappeared, the old timestamp and native pace survived. The consumer must
  reject this result for both source and freshness.
* For codex return an OAuth primary window with usageKnown false and usedPercent
  50. Only usageKnown false survived in that window.
* Requesting provider `all` returned invalid_provider.

This exercised the bridge in a Swift container with synthetic input. No real
CodexBar login, provider, inference, CLIHost deployment or Mac was involved.

## Offline quota and admission preview

From the checkout, use Python 3.11+ with the synthetic Claude sample above.

```sh
python3 bin/quota_dry_run.py < tests/acceptance/fixtures/quota-paced.json
```

Expect `eligible`, 65% remaining, reset at 14:00 UTC and native
`willLastToReset: true`. This standalone tool reads one JSON document from
stdin and emits one JSON result. It has no live adapters, image install step,
queue, polling, reservations, credential access or execution path. Anyone can
supply the simulated approvals. **Never use this output as authorization.**

The [fixture](../tests/acceptance/fixtures/quota-paced.json) wraps the bridge's
structuredContent in synthetic context for one candidate already chosen by AO.

* `grant.scope` and `sampleScope` stand for the same externally verified binding
  of tenant, workspace, worker, provider, profile and auth generation. Equality
  alone cannot establish that binding. The preview accepts codex (oauth or
  codex-cli) and claude (oauth or cli) with the exact configured label.
* `authorized` simulates prior checks of identity, policy, harness availability
  and cost approval. `backendAllowed` represents the edition's own capacity and
  safety decision. Only literal true passes each check. Set either false to
  reproduce a denial without returning usage. For `automatic`, also require
  `sourceExhaustionConfirmed: true` from the simulated source event. A pace
  estimate or bare 429 cannot set this flag.
* `now` fixes the clock. `maxAgeSeconds` is inclusive. Configure every required
  window by lane and duration in minutes (primary, secondary or tertiary).
  Supply timezone-aware timestamps with at most microsecond precision. The
  preview requires explicit usageKnown true, valid percentages, matching
  durations and future resets. Unconfigured windows are outside the calculation.
  Use only fixtures whose complete policy fits these lanes.
* Optional `retryAfterUntil` is the candidate's absolute cooldown deadline.
  With 100% used on any required lane or a pending cooldown, expect `wait`
  until the latest blocking deadline. `recheckAt` requires a new reading.
  AO owns the earliest recheck across candidates. This preview cannot switch
  providers or infer exhaustion of the whole queue.
* Otherwise `manual` leaves selection to the operator. For `paced`, change
  willLastToReset to false to get `defer`. Missing or non-boolean forecasts
  yield `unknown` in paced mode. No prediction is synthesized. A passing
  automatic or paced check yields `eligible` for this candidate only.
  Read the decision field. Exit 1 means unknown, exit 0 includes explicit
  denials, waits and deferrals.

Run `python -m pytest -q tests/unit/test_quota_dry_run.py` for the synthetic
cases, including cross-scope denial, malformed readings, multiple windows,
cooldown precedence, missing forecasts and redaction.
