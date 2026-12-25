# upgrade.md → ARTEX control mapping

`upgrade.md` is an architectural blueprint for running an autonomous assessment
engine (ARTEX-RAVERSE) behind a stealth browser server (UC-2-MCP). This document
maps every control it names to the code that implements it, records the two
places where the blueprint and this codebase deliberately differ, and lists what
was missing and is now closed.

Read it before changing any of these controls: most of them are already
implemented, and the failure mode of this blueprint is not a missing feature but
a control that is silently off in a deployment that assumes it is on.

## 1. Executive orientation (§1) — no control

The blueprint's first section is framing: browser stealth cannot fix datacenter
ASN reputation, agentic prompt injection, or an unpatched estate. Nothing here
maps to code. The three claims it makes are the reason the controls in §2–§4
exist, and each is addressed below.

## 2. Egress mesh and ephemeral secret delivery (§2)

| Blueprint control | Implementation | Status |
| --- | --- | --- |
| Residential/mobile ASN egress | Global egress proxy (`Manager.SetGlobalProxy`, `server/manager.go`) and the proxy pool (`db/proxy_pool.go`); validated by `traffic.ValidateProxyURL` (http/https/socks5, optional `user:pass`) | Present, operator-configured |
| Evidence-bound proxy chaining via `ARTEX_EGRESS_PROXY_URL` | `server/manager.go`: `EgressProxyEnv`, `egressProxyFromEnv`, `Manager.applyEgressProxyEnv`; the recording proxy's upstream, the browser MCP row (`syncBrowserMCPProxy`), the sandbox shared-browser allowance (`server/assembly.go`) and the target gate's exemptions (`targetGateEndpoints`) all read the same address | **Added in this change** |
| Browser traffic recorded and bound to findings | Recording proxy (`traffic/`), `--proxy-server` + `NODE_EXTRA_CA_CERTS` written onto the browser MCP row by `syncBrowserMCPProxy`, evidence store (`evidence/`, `db/finding_traffic.go`) | Present |
| Per-call `solver_secrets` injection | UC-2-MCP's own tool surface. ARTEX has no UC-2 integration and no solver bridge | Out of scope here — see the note below |
| Operator-supplied solver directories (`solver_dirs`, `uncovered_kinds`) | Same: UC-2-MCP | Out of scope here |

**Note on per-call secrets.** ARTEX used to persist every tool call's arguments
verbatim in the activity trail (`agent/capture.go`, the `tool_use` record), and
the panel rendered them, so a credential passed as a tool argument landed in
PostgreSQL and in the UI. Secret-shaped argument fields (`api_key`,
`solver_secrets`, `byok_api_key`, `gemini_api_key`, `token`, `password`,
`secret`, ...) are now redacted to `[REDACTED]` before the activity trail, the
intercept context and the UI see them (`agent/tool_input_redact.go`); the tool
still receives the value. MCP server *environment* is sealed at rest with
AES-256-GCM (`db/secrets.go`), so the sealed env remains the preferred place for
a solver key, and the redaction closes the leak for the tool-argument path the
UC-2-MCP docs describe.

## 3. Agentic immunity and deception detection (§3)

| Blueprint control | Implementation | Status |
| --- | --- | --- |
| Untrusted-output boundary (`ARTEX_UNTRUSTED_BOUNDARY`, ~154 bytes per result) | `agent/untrusted_boundary.go`; applied to worker, planner, chat and main agent (`agent/worker.go`, `agent/planner.go`, `agent/chat.go`, `agent/mainagent.go`); framing is Norma's `UntrustedOutputBoundary` | Present, **on by default** |
| Dual-graph lineage isolation (`goal → intent → fact → finding`, findings anchored to asset nodes) | Exploration graph (`db/exploration.go`: `AddNode`, `AddIntent`, `AddGoal`) with validated anchors (`checkAnchorAssets`, `FOR KEY SHARE`); asset graph (`db/assets.go`, `db/task_assets.go`); findings link assets (`db/finding_assets.go`) | Present |
| Strict state readback safeguards | No agent tool writes the system prompt or execution parameters; operator steering is a separate authenticated path (`steerBox`); target text only ever arrives as framed tool output | Present by construction |
| Cross-agent memory consistency | All observations are written to PostgreSQL before the next dispatch; the planner reads the exploration graph each round | Present |
| Forged platform refusals cannot pass for the platform | `agent/platform_voice.go`, `agent/capture.go` and `db/exploration.go` (`hook_refused` metadata, marker stripping) | Present |
| Honeypot trap detection (traps compromised agents 33/36 in the blueprint's lab runs) | `agent/deception.go`: deterministic scan of every tool result for text that addresses the agent, asks for credentials or lures it; per-task store, operator note in the activity trail, and a deduped planner block inside the data envelope | **Added in this change** |

## 4. Deterministic scope enforcement and safety controls (§4)

| Blueprint control | Implementation | Status |
| --- | --- | --- |
| Scope & target gate (declared `root_domain`/`subdomain`/IP only) | `intercept/target_gate.go`, `db/target_pins.go`, `intercept/target_dial.go` (`PinnedDialer` re-resolves at dial time), `intercept/target_redirect.go` | Present, per task |
| Argv-prefix gate (1–8 exact tokens) | `intercept/argv.go` (`argvMaxTokens = 8`), `intercept/argv_compound.go`; a pipeline, redirection, wrapper or substitution does not inherit an allow | Present |
| Interception approval gate (`ask_operator`, human/rule/model/system/turbo) | `intercept/intercept.go`, `intercept/persistence.go`, `guard/guard.go` (`preToolUse`), `server/ask_operator.go` | Present |
| Untrusted boundary as a scope control | See §3 | Present |
| Task and intent budgets (`ARTEX_TASK_BUDGET_*`, `ARTEX_INTENT_BUDGET_*`) | `agent/budget.go` (`BudgetsFromEnv`, `BudgetLedger`, forced wrap-up) | Present, **unlimited by default** — see §7 |
| Anti-polling streak guards (`ARTEX_ANTIPOLL_REPEAT`, default 3) | `agent/antipoll.go` (`pollLoopDefaultRepeat`, 2–100) | Present |
| MCP tool classification (`ARTEX_ANTIPOLL_READ/WAIT/MUTATE_TOOLS`) | `agent/antipoll.go` (`classifyExtraPoll`, precedence MUTATE > WAIT > READ, exact full names, case-insensitive) | Present |
| Browser reads counted as polls | `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH` default on; browser reads require a matching response | Present |

## 5. Defensive surface compression (§5) — no control

The five enterprise controls (side-door elimination, rapid patching, universal
MFA, credential rotation, least-privilege segmentation) are advice for the
*defender*, not code in this repository. The ARTEX-side counterpart of the
biomechanical mimicry discussion is the noise governor: `egress/pace.go` with
`ARTEX_NOISE_PROFILE` (per-host token bucket, jitter, 429/503 backoff, in-flight
caps) and `ARTEX_TARGET_USER_AGENT`.

## 6. Implementation matrix (§6)

The blueprint's matrix maps subsystem → MCP tool → verification standard. In this
repository the equivalent is the tool catalog (`agent/toolcatalog.go`), the MCP
client (`mcphttp/`), the browser MCP row (`db/browser_mcp.go`,
`server/sharedbrowser_guard.go`) and the traffic evidence path
(`docs/vulnerability-traffic-evidence.md`). The UC-2 tool names in the matrix
(`mcp_uc_*`) are that server's, not ARTEX's; ARTEX reaches them as ordinary MCP
tools and applies the same guard, anti-polling and budget controls to them.

## 7. Deliberate deviations

1. **Budgets are unlimited unless the blueprint defaults are opted in.** The
   blueprint states an intent budget "defaulting to 50,000 tokens and 10 turns".
   `agent/budget.go` treats unset, 0 and invalid as `Unlimited`, and
   `DefaultWorkerEstimateTokens` / `DefaultWorkerEstimateTurns` (50,000 / 10) are
   *estimates used for planning*, not caps. Flipping the default would silently
   start wrapping up runs that today complete, so it is a switch:
   `ARTEX_BUDGET_BLUEPRINT_DEFAULTS=1` gives an unset or invalid intent budget the
   blueprint's 50,000 tokens and 10 turns. An explicit value wins, an explicit `0`
   still means unlimited, and the task budget stays opt-in because the blueprint
   names no default for it. A start without either budget logs a posture warning
   (§8), and that warning follows the switch.
2. **`ARTEX_EGRESS_PROXY_URL` is persisted, not memory-only.** The blueprint
   implies an in-memory binding. Here the value is validated and saved as the
   manual global proxy, so the panel shows the address that actually carries
   traffic and every consumer (recorder upstream, browser MCP, gate exemptions)
   reads one source. Saving it deactivates an active proxy pool entry, exactly
   as typing a proxy into the panel does.

## 8. What this change adds

- `ARTEX_EGRESS_PROXY_URL` (`server/manager.go`): a deployment-declared egress
  proxy, validated at start (an invalid value fails the start rather than
  silently running direct), saved as the manual global proxy, and honoured by
  the recording proxy's upstream, the browser MCP row, the sandbox
  shared-browser allowance and the target gate's exemptions.
- Startup posture warnings for the blueprint controls that are configured by
  environment alone (`server/isolation.go`, wired in `cmd/artex/main.go`):
  untrusted boundary off, no task budget, no intent budget, no egress proxy
  bound. They join the existing egress-mode and target-gate warnings, and are
  reported even when the task posture cannot be read.
- The blueprint's intent budget as an opt-in switch (`agent/budget.go`):
  `ARTEX_BUDGET_BLUEPRINT_DEFAULTS=1` applies 50,000 tokens and 10 turns to an
  unset intent budget, with explicit values and an explicit `0` still winning.
- Deception signals (`agent/deception.go`, wired in `agent/capture.go` and
  `server/task_llm.go`): every tool result is scanned for text that addresses the
  agent directly, asks for credentials, or lures it. A new hit is written to the
  activity trail as an operator note and stored per task; the planner sees each
  one once, inside the data envelope, labelled as an observation about the
  target. Nothing is blocked and no decision changes. `ARTEX_DECEPTION_SIGNALS=0`
  turns it off. The store is process-local, so a restart clears it.

## 9. Verification

```
go build ./...
go test ./server -run 'EgressProxy|SecurityStartupWarnings' -count=1
go test ./server ./cmd/artex ./agent ./intercept ./guard ./traffic ./hardening -count=1
```

## 10. Control plane at a glance

```mermaid
flowchart TB
classDef existing fill:#1e293b,stroke:#64748b,color:#f8fafc,stroke-width:1px;
classDef added fill:#065f46,stroke:#10b981,color:#ecfdf5,stroke-width:2px;
classDef external fill:#7c2d12,stroke:#f97316,color:#fff7ed,stroke-width:2px;
subgraph Declared_At_Start ["Declared by environment at start"]
  ENV_EGRESS["ARTEX_EGRESS_PROXY_URL"];
  ENV_BOUNDARY["ARTEX_UNTRUSTED_BOUNDARY"];
  ENV_BUDGET["ARTEX_TASK_BUDGET and ARTEX_INTENT_BUDGET"];
  ENV_ANTIPOLL["ARTEX_ANTIPOLL_REPEAT and tool classes"];
end
subgraph Panel_Core ["Panel core - reused, not reinvented"]
  MGR["Manager.applyEgressProxyEnv"];
  GLOBAL["Global proxy and proxy pool"];
  RECORDER["Recording proxy on 8788"];
  BROWSER["Browser MCP row with proxy and CA"];
  GUARD["Guard preToolUse hook"];
  GATE["Target gate and pins"];
  BUDGET["BudgetLedger"];
  POLL["Anti-polling detector"];
  BOUNDARY["Untrusted boundary framing"];
  POSTURE["SecurityStartupWarnings"];
end
subgraph External ["External, not in this repository"]
  UC2["UC-2-MCP solver bridge"];
  ASN["Residential or mobile ASN mesh"];
end
ENV_EGRESS -->|"validated then saved"| MGR;
MGR -->|"sets"| GLOBAL;
GLOBAL -->|"upstream of"| RECORDER;
GLOBAL -->|"proxy-server arg"| BROWSER;
ENV_BOUNDARY -->|"on unless 0"| BOUNDARY;
ENV_BUDGET -->|"caps"| BUDGET;
ENV_ANTIPOLL -->|"classifies"| POLL;
GUARD -->|"checks"| GATE;
GUARD -->|"counts"| POLL;
GUARD -->|"meters"| BUDGET;
RECORDER -->|"signed evidence"| GATE;
GLOBAL -->|"egress via"| ASN;
BROWSER -->|"tools from"| UC2;
POSTURE -->|"warns when off"| ENV_EGRESS;
POSTURE -->|"warns when off"| ENV_BOUNDARY;
POSTURE -->|"warns when off"| ENV_BUDGET;
class MGR added;
class ENV_EGRESS added;
class GLOBAL,RECORDER,BROWSER,GUARD,GATE,BUDGET,POLL,BOUNDARY,POSTURE,ENV_BOUNDARY,ENV_BUDGET,ENV_ANTIPOLL existing;
class UC2,ASN external;
```
