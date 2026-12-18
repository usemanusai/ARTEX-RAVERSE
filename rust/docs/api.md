# HTTP API

`artex serve` binds `server.bind` (default `127.0.0.1:8787`). Every `/v1/*` and
`/mcp` route requires a bearer token; `/healthz`, `/readyz` and the `/ui` shell
are public. The UI performs authenticated calls itself.

```
Authorization: Bearer <token>
# or
x-api-token: <token>
```

The token comes from `server.api_token`, `server.api_token_env` (default
`ARTEX_API_TOKEN`), or a generated value printed once at startup. Comparison is
constant-time.

Errors use one envelope:

```json
{"error": {"code": "policy_denied", "message": "…"}}
```

`code` is stable (`invalid_argument`, `not_found`, `unauthorized`,
`policy_denied`, `budget_exhausted`, `turn_in_progress`, `provider_error`, …)
and the status is derived from the failure class: 400 invalid, 401 unauthorized,
403 denied, 404 missing, 409 turn conflict / cancellation, 429 budget, 500
internal.

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/healthz` | liveness, version, time |
| GET | `/readyz` | schema version, providers, tools, MCP count |
| GET | `/v1/meta` | purpose, workspace, policy posture, providers, MCP |
| GET | `/v1/purposes` | profile catalogue |
| GET | `/v1/tools?purpose=` | tool inventory with schemas and capabilities |
| GET | `/v1/providers` | provider names, models, key presence (never values) |
| GET | `/v1/metrics` | process counters |
| GET | `/v1/sessions?limit=` | session summaries |
| POST | `/v1/sessions` | `{"title": "...", "purpose": "research"}` |
| GET | `/v1/sessions/{id}` | session, usage, open task count |
| PATCH | `/v1/sessions/{id}` | `{"title": "...", "status": "archived"}` |
| GET | `/v1/sessions/{id}/messages` | stored transcript |
| POST | `/v1/sessions/{id}/messages` | `{"input": "..."}`, SSE response |
| GET | `/v1/sessions/{id}/tasks` | plan |
| GET | `/v1/sessions/{id}/claims?query=&kind=&status=&limit=` | ledger with evidence |
| GET | `/v1/sessions/{id}/artifacts` | artifact records |
| GET | `/v1/sessions/{id}/receipts` | typed tool invocations |
| GET | `/v1/sessions/{id}/report?format=markdown\|json` | report |
| POST | `/v1/sessions/{id}/cancel` | cancel the running turn |
| GET | `/v1/approvals?status=pending\|approved\|denied\|expired` | approvals |
| POST | `/v1/approvals/{id}` | `{"decision": "approved\|denied", "reason": "..."}` |
| GET | `/v1/audit?session_id=&limit=&verify=true` | records and chain verification |
| POST | `/mcp` | one JSON-RPC message for the MCP server surface |
| GET | `/ui` | embedded operator console |

## Running a turn

```bash
curl -s -X POST http://127.0.0.1:8787/v1/sessions \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"purpose":"research","title":"open questions"}'
```

```json
{"session": {"id": "…", "purpose": "research", "status": "active", …}}
```

Then stream the turn:

```bash
curl -sN -X POST http://127.0.0.1:8787/v1/sessions/<id>/messages \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"input":"Summarize the open questions in docs/"}'
```

The response is `text/event-stream`. Each frame is:

```
event: text_delta
data: {"type":"text_delta","text":"The open question is "}
```

A keepalive comment (`: keepalive`) arrives during quiet periods. Event types:

| Event | Payload |
|---|---|
| `turn_started` | `session_id`, `purpose`, `turn` |
| `text_delta` / `thinking_delta` | `text` |
| `tool_started` | `call_id`, `tool`, `input` |
| `tool_finished` | `call_id`, `tool`, `is_error`, `duration_ms`, `summary` |
| `approval_requested` | `id`, `tool`, `capability`, `resource`, `reason` |
| `usage` | `usage` (input/output/cache tokens) |
| `compaction` | `before_tokens`, `after_tokens`, `summarized_messages` |
| `turn_completed` | `text`, `steps`, `tool_calls`, `usage` |
| `error` | `code`, `message` |

The terminal event always arrives. A provider failure after `turn_started`
produces `error` with `code: "provider_error"`; the transcript and audit still
contain the attempt.

## Approvals

An `ask` decision emits `approval_requested` on the SSE stream and persists a
row. Decide it through the API (the waiting turn resolves immediately):

```bash
curl -s -X POST http://127.0.0.1:8787/v1/approvals/<id> \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"decision":"approved","reason":"reviewed the target"}'
```

A decision may also be written by `artex approvals decide`; the server broker
observes the durable status as well as the in-flight channel. A timeout is
recorded as an expired request, never as an implicit approval.

## Reports

```bash
curl -s http://127.0.0.1:8787/v1/sessions/<id>/report?format=json \
  -H "authorization: Bearer $TOKEN"
```

`format=markdown` (default) returns `text/markdown`: plan, claims with evidence,
artifacts, tool activity, transcript timeline and audit state. `format=json`
returns the same projection typed.

## MCP over HTTP

`POST /mcp` accepts one JSON-RPC message and returns one envelope. A client
should:

1. Send `initialize`; the response carries `mcp-session-id` and advertises
   tools, resources and prompts.
2. Send `notifications/initialized` (answered `202 Accepted` with no body).
3. Echo `mcp-session-id` on every later request, so `task.add` and `task.list`
   share one backing session.

```bash
curl -s -X POST http://127.0.0.1:8787/mcp \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

The same surface is available over stdio with `artex mcp-serve`.

## UI

`/ui` is one embedded page: save a token, create or select a session, stream a
turn, answer approvals, inspect the plan and audit chain, open a report. It has
no build step and no third-party assets. Navigation is blocked while a turn is
streaming so events cannot land in the wrong conversation.

## CORS

`server.cors_origins` enables credentialed cross-origin access for those
origins. Allowed methods are `GET, POST, PATCH, OPTIONS`; allowed headers are
`authorization`, `content-type`, `x-api-token`.

## Limits

`server.request_limit_bytes` bounds request bodies, SSE keepalive is
`server.sse_keepalive_secs`, a turn is bounded by both
`harness.max_wall_seconds` and `server.turn_timeout_secs`, and approval waits use
`server.approval_timeout_secs`.
