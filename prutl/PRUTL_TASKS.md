# PRUTL Task Log

Completion reports for PRUTL milestone tasks (see `../GITHUB_ISSUES.md`,
Member B — PRUTL, issues #12-#19).

---

## Issue #14 — FastAPI Gateway Skeleton (`/authorize`) — COMPLETE

### Status

- `pytest -q`: **29/29 passing** (20 prior + 9 new gateway tests)
- `ruff check .`: **clean**
- OpenAPI docs auto-generated and reachable at `/openapi.json` (verified by test)
- Docker not available locally, so the gateway was exercised through
  `fastapi.testclient.TestClient` with the Postgres layer mocked
  (`identity.db.connect` -> in-memory `FakePostgres`, same pattern as
  `tests/test_identity.py` / `tests/test_jwt.py`)

### Files

- `prutl/src/gateway/__init__.py` (new, empty)
- `prutl/src/gateway/app.py` (new): `app = FastAPI(...)`, routes
  `POST /authorize` and `GET /health`
- `prutl/tests/test_gateway.py` (new): 9 tests
- `prutl/requirements.txt`: pinned `fastapi==0.115.6` and
  `uvicorn[standard]==0.34.0` (matching PolicyIQ), plus `httpx==0.28.1` for
  `TestClient` (matching PolicyIQ pin). All installed into the prutl venv.

### Request / Response models (`gateway.app`)

- `AuthorizeRequest`: `action: str`, `resource: str` (min_length=1, `extra="forbid"`)
- `AuthorizeResponse`: `agent_id: UUID`, `resource: str`, `action: str`,
  `decision: Decision` ("allow" | "deny"), `timestamp: datetime` (UTC),
  `policy_id: str | None = None` (audit-ready payload for issue #16)
- `Decision` is a `str` Enum: `ALLOW = "allow"`, `DENY = "deny"`

### Endpoint behavior

- `POST /authorize` reads the JWT from `Authorization: Bearer <token>`, calls
  `auth.jwt.verify_token(token)` (HMAC signature + iss/aud/exp plus a live
  Postgres re-check that the agent is still active), then answers with a
  deterministic allow/deny.
- Phase-1 policy (to be replaced by OPA in #15): action `DENY_TEST` is denied,
  everything else allowed.
- HTTP mapping:
  - 401 — missing/malformed `Authorization` header (with `WWW-Authenticate:
    Bearer`), JWT fails verification (bad signature / expired / invalid
    claims), or token subject is not a registered agent
  - 403 — registered agent but not active (revoked/suspended)
  - 500 — `PRUTL_JWT_SIGNING_KEY` missing or too short (server misconfig)
  - 200 — allowance/denial decision returned in the body

### Tests (`tests/test_gateway.py`)

1. valid token -> 200 decision "allow", response body matches request and
   token subject, `policy_id is None`, timestamp parses
2. `action="DENY_TEST"` -> 200 decision "deny"
3. agent revoked after token issuance -> 403
4. missing Authorization header -> 401 + `WWW-Authenticate: Bearer`
5. malformed header ("Token xyz", empty, bare "Bearer") -> 401
6. token signed with a different key -> 401
7. expired token -> 401
8. token whose subject is not registered -> 401
9. `/health` 200 and `/openapi.json` 200 with `/authorize` path present

### Notes / next steps

- `/authorize` now evaluates against OPA (issue #15); #16 stamps each decision
  into the audit log. The response payload deliberately carries the fields the
  audit row needs.

---

## Issue #15 — OPA Integration in `/authorize` — COMPLETE

### Status

- `pytest -q`: **32/32 passing** (29 prior + 3 new OPA tests, 1 reworked)
- `ruff check .`: **clean**
- OPA is not running locally; the REST call is fully mocked in tests by
  patching `httpx.AsyncClient.post` (no `respx`/container required).

### Files

- `prutl/src/gateway/opa.py` (new): OPA client utility
- `prutl/src/gateway/app.py` (updated): `POST /authorize` is now `async` and
  awaits `opa.evaluate(...)`; the hardcoded `_decide`/`DENY_TEST` logic is gone
- `prutl/tests/test_gateway.py` (updated): added `opa` fixture + new cases

### Configuration

- `PRUTL_OPA_URL` env var, default `http://localhost:8181/v1/data/policyiq`
  (`gateway.opa.get_opa_url()`)
- Request timeout: 2.0 s (`OPA_DEFAULT_TIMEOUT_SECONDS`)

### OPA client (`gateway.opa`)

- `build_input(agent_id, role, action, resource)` -> the exact `input` shape:
  `{"applicable_action": ..., "resource": ..., "subject": {"agent_id": "<uuid>", "role": ...}}`
- `async evaluate(...) -> bool` — POSTs `{"input": ...}` via
  `httpx.AsyncClient`, `raise_for_status()`, then: `result.get("deny")`
  empty/missing => ALLOW (True); populated deny list => DENY (False).
- Unreachable / timeout / non-2xx / non-JSON body -> `OpaUnavailableError`.

### Authorize endpoint changes

- `authorize` is `async`; the blocking JWT + registry verification runs in a
  worker thread (`starlette.concurrency.run_in_threadpool`).
- `opa.OpaUnavailableError` maps to **500 Internal Server Error**
  ("Policy engine unavailable; the decision could not be evaluated").
- Response payload unchanged shape (audit-ready): `agent_id`, `resource`,
  `action`, `decision` allow|deny, `timestamp`, `policy_id=None`. App version
  bumped to `0.2.0`.

### Tests (9 total in `test_gateway.py`)

Existing auth-path tests kept and pass (valid/allow, revoked 403, missing/
malformed header 401, bad signature 401, expired 401, unregistered 401,
health + OpenAPI). New / updated for OPA:

1. valid token -> 200 allow; asserts OPA got exactly one call to
   `http://localhost:8181/v1/data/policyiq` with the required `input` shape
2. OPA returns populated `deny` list -> 200 decision "deny"
3. OPA returns empty/missing `result` -> 200 decision "allow"
4. OPA unreachable (`httpx.ConnectError`) -> 500
5. OPA returns HTTP 500 -> 500

### Notes / next steps

- Real end-to-end check against a live OPA (issue #3 compose) + the first
  hand-written test policy should be run when Docker/OPA is available.
- #16 will consume the `AuthorizeResponse` payload to stamp the audit row.

---

## Issue #16 — Audit Logging — COMPLETE

### Status

- `pytest -q`: **38/38 passing** (32 prior + 6 audit tests, gateway updated)
- `ruff check .`: **clean**
- Postgres insert mocked in tests (RecorderFake / recorder fixture); Docker
  unavailable locally, so no live-row test was run this cycle.

### Files

- `prutl/src/audit/__init__.py` (new, empty)
- `prutl/src/audit/schema.sql` (new): `audit_logs` table
- `prutl/src/audit/log.py` (new): `log_decision(payload)`
- `prutl/src/gateway/app.py` (updated): `BackgroundTasks` integration
- `prutl/src/identity/db.py` (updated): `init_schema()` now applies every
  `schema.sql` under `src/` (identity + audit), not just identity's
- `prutl/tests/test_audit.py` (new): 6 tests
- `prutl/tests/test_gateway.py` (updated): audit-queue test + fixture change

### Schema (`audit_logs`)

```sql
log_id     UUID PRIMARY KEY DEFAULT gen_random_uuid()
timestamp  TIMESTAMPTZ NOT NULL DEFAULT now()
agent_id   UUID NOT NULL
resource   TEXT NOT NULL
action     TEXT NOT NULL
decision   TEXT NOT NULL
policy_id  TEXT (nullable)
```

Location: `audit/schema.sql`; `db.init_schema()` discovers and applies all
`src/*/schema.sql` files (idempotent — history preserved for the manual
verification scripts, which keep working unchanged).

### Audit module (`audit.log`)

- `log_decision(payload: AuthorizeResponse) -> None`:
  - connects via `identity.db.connect()` (same env-driven DSN layer)
  - `INSERT INTO audit_logs (timestamp, agent_id, resource, action, decision,
    policy_id)` with `log_id` left to the `gen_random_uuid()` default
  - never returns a value (fire-and-forget); closes the connection in all
    paths; records the decision timestamp as given (falls back to `now(utc)`
    for a naive/missing timestamp)
  - `AuthorizeResponse` is imported only under `TYPE_CHECKING` to avoid an
    import cycle (gateway.app -> audit.log -> gateway.app); runtime accesses
    attributes only

### Gateway integration

- `authorize()` gained a FastAPI-injected `background_tasks: BackgroundTasks`.
- After building the `AuthorizeResponse`, the endpoint queues
  `background_tasks.add_task(log_decision, response)`; the DB write therefore
  never blocks the agent's HTTP response (and a Postgres hiccup in the task is
  surfaced by the ASGI server, never returned to the client).

### Tests

`test_audit.py` (mock `identity.db.connect` with a RecorderFake):
1. allow row -> INSERT targets `audit_logs`, params
   `(timestamp, agent_id, resource, action, "allow", policy_id=None)`,
   committed and closed
2. deny row with `policy_id="pol-42"` -> params captured correctly
3. DB failure -> exception propagates, connection still closed
4. naive timestamp -> falls back to a tz-aware `now()`
5. `log_decision` returns `None` (background-task shape)

`test_gateway.py`:
- `client` fixture now stubs `gateway.app.log_decision` with a recorder
  (`client.audit_payloads`) so no FakePostgres INSERT is needed.
- new test: allow decision -> exactly one audited payload with correct
  agent_id/resource/action/decision/tz-aware timestamp/policy_id None.
- OPA-500 test now also asserts nothing was queued for audit.

### Notes / next steps

- v1 is bare row capture as specified. The issue's full hardening —
  hash-chaining + signing (`prev_hash`/`this_hash`/`signature`) and
  `REVOKE UPDATE, DELETE` on the app role with a rejecting trigger — is
  deferred so existing code paths stay stable; auditable as a follow-up.
- #17 (NATS publisher) will consume the same `AuthorizeResponse` after the
  audit write.

---

## Issue #17 — NATS Event Publisher — COMPLETE

### Status

- `pytest -q`: **46/46 passing** (38 prior + 7 new gateway/events coverage)
- `ruff check .`: **clean**
- No broker needed in tests: `nats.connect` and the client are mocked
  (`FakeNatsClient`), and the gateway's lifespan is exercised through
  `TestClient(app)` used as a context manager.

### Files

- `prutl/src/gateway/events.py` (new): async NATS wrapper
- `prutl/src/gateway/app.py` (updated): `lifespan` + background publish
- `prutl/requirements.txt`: added `nats-py==2.15.0` (installed in venv)
- `prutl/tests/test_events.py` (new): 7 tests
- `prutl/tests/test_gateway.py` (updated): lifespan client fixture + publish
  telemetry

### Event publisher (`gateway.events`)

- Subject: `prutl.decisions` (constant `SUBJECT`).
- URL: `PRUTL_NATS_URL` env var, default `nats://localhost:4222`.
- `async connect(url=None)`: opens the shared client for the app's lifetime.
  An unreachable broker at startup does NOT take the gateway down — logs a
  warning and leaves the client disconnected (decisions still audit-logged).
- `async disconnect()`: drains then closes the client and resets state
  (used by the FastAPI shutdown path).
- `async publish_decision(payload: AuthorizeResponse)`: serializes the payload
  with pydantic `model_dump_json()` to UTF-8 bytes and
  `await client.publish(SUBJECT, data)`. Raises `NatsUnavailableError`
  (typed) on "not connected" or publish failure; the gateway never lets that
  reach the agent.
- Helpers: `get_nats_url()`, `decode_event(bytes) -> dict`.

### Gateway integration

- `app = FastAPI(..., lifespan=lifespan)` with an `asynccontextmanager`:
  `await events.connect()` before serving, `await events.disconnect()` in a
  `finally` at shutdown (drain/close).
- `/authorize` now queues TWO background tasks after building the response:
  `log_decision(response)` (audit, #16) and `events.publish_decision(response)`
  (#17). Both run after the HTTP response is on the wire, so a slow/absent
  broker can never block `/authorize` (issue #17 acceptance: kill NATS
  mid-request and the endpoint still answers). App version bumped to `0.3.0`.

### Tests

`test_events.py` (mock `nats.connect` -> FakeNatsClient; module client state
reset per test):
1. default URL `nats://localhost:4222`
2. `PRUTL_NATS_URL` override
3. connect/disconnect lifecycle: connect uses the URL and stores the client;
   disconnect drains + closes + resets module client to None
4. connect failure: warning logged, app keeps serving; publishing afterwards
   raises `NatsUnavailableError`
5. publish: exactly one message on subject `prutl.decisions`; decoded JSON
   equals `{agent_id, resource, action, decision: "allow", timestamp ISO,
   policy_id: None}` — i.e. the payload is correctly serialized
6. publish with no connection -> `NatsUnavailableError`
7. publish failure at the broker -> wrapped in `NatsUnavailableError`
   ("publish to prutl.decisions failed")

`test_gateway.py`:
- `client` fixture now runs `with TestClient(app)` so the lifespan really
  connects (to a fake NATS client exposed as `client.nats`) and tears down;
  the audit write stays a recorder (`client.audit_payloads`).
- new test: allow decision -> the fake NATS client received exactly one
  publish on `prutl.decisions` whose JSON carries the correct agent_id,
  decision, action, resource, policy_id=None and a timestamp; client still
  connected (not drained) while handling the request.

### Notes / next steps

- KALKI (issue #20) will subscribe a JetStream consumer to `prutl.decisions`
  and deserialize these events with the shared `Event` schema.
- Real-broker smoke test (`docker compose up nats`, run the manual flow,
  `nats sub prutl.decisions`) should be run when Docker is available.

---

## CRITICAL FIX — OPA integration is now fail-closed (replaces the #15 OPA path)

### Status

- `pytest -q`: **61/61 passing** (46 prior + 15 new `test_opa.py` cases;
  `test_gateway.py` + `test_events.py` updated)
- `ruff check .`: **clean**
- Verified against the REAL docker-compose OPA container (localhost:8181):
  before `push_policy()` the query returns `{}`; after, `{"result": true}`.

### Root cause fixed

The old code queried `/v1/data/policyiq` — a package that was never loaded —
and treated OPA's empty `{}` body as "policy evaluated, nothing to deny" =>
ALLOW. Empty-engine and legitimately-allowed were the same code path => fail-open.

### New behavior

- `prutl/src/gateway/policy.rego` (new): Rego v1 `package prutl`,
  `default allow := true`, high/critical-risk rules deny unless
  `input.context.approval_granted == true`.
- `prutl/src/gateway/opa_client.py` (new):
  - `push_policy()`: PUT policy.rego -> OPA `/v1/policies/prutl_authorize`,
    retried with exponential backoff from the FastAPI lifespan; clear success
    / failure logging; never raises (a policy that never lands keeps the
    gateway fail-closed).
  - `sync_rules()`: GET `{POLICYIQ_URL}/rules?status=active`, PUT the JSON
    array as-is to `/v1/data/prutl/rules`. Run on startup and every
    `PRUTL_RULES_SYNC_SECONDS` (default 30) via `sync_rules_loop()`. A failed
    fetch logs a warning and keeps the last successfully synced rules — it
    never wipes existing OPA data.
- `prutl/src/gateway/opa.py` (rewritten): `evaluate()` POSTs
  `{PRUTL_OPA_URL}/v1/data/prutl/allow` (same input shape). A decision is valid
  ONLY if the body has a `result` key whose value is literally a bool. Missing
  result / non-bool result / non-JSON body => `OpaMisconfiguredError`; network
  errors, timeouts, non-2xx => `OpaUnavailableError`. Both are distinct types
  with the same downstream outcome.
- `prutl/src/gateway/app.py`: lifespan now also pushes policy + initial rule
  sync + periodic loop; `/authorize` catches both OPA exceptions and returns
  **HTTP 200 `{"decision": "deny", "reason": "policy engine unavailable"}`**,
  audited and published like any other decision (never a retryable 500, never
  an allow). Version bumped to `0.4.0`; `AuthorizeResponse` gained a `reason`
  field.
- All references to `/v1/data/policyiq` removed from code; `PRUTL_OPA_URL` is
  now the OPA base URL (`http://localhost:8181`), not a data path.

### Regression tests that would have caught the original bug

`tests/test_opa.py`:
1. HTTP returns `{}` (no `result` key at all) => `OpaMisconfiguredError`
   (gateway-level: 200 DENY, never allow) — covered by
   `test_opa_empty_result_is_explicit_deny_never_allow` in `test_gateway.py`.
2. `{"result": true}` with empty rules data => allow (genuinely different code
   path from "nothing loaded").
3. `{"result": "not-a-bool"}` => `OpaMisconfiguredError` -> DENY (unit + gateway
   level). The old `{"result": {"deny": []}}` shape is also rejected.
4. `push_policy()`/`sync_rules()` against a mocked httpx client: correct
   method, URL, and payload shape; failed fetch never wipes the data doc.

### Live proof (real docker-compose OPA, no mocks)

Before `push_policy()` has ever run — package `prutl` is not loaded:

```
curl -s -X POST http://localhost:8181/v1/data/prutl/allow -d '{"input":{}}'
=> {}
curl -s http://localhost:8181/v1/policies
=> {"result":[]}
```

After `push_policy()` (PUT policy.rego to /v1/policies/prutl_authorize):

```
curl -s -X POST http://localhost:8181/v1/data/prutl/allow -d '{"input":{}}'
=> {"result":true}
curl -s http://localhost:8181/v1/policies
=> {"result":[{"id":"prutl_authorize", ...}]}
```

The presence of the literal `result` bool is exactly what `evaluate()` now
demands; a `{}` body can never be mistaken for a true decision.

---

## LAYERED FIX — missing-context bug (deny branch unreachable through the gateway)

### Status

- `pytest -q`: **65 passed, 1 skipped** (live test), `ruff check .` clean
- Live group (`-m live`, real docker-compose OPA): **4/4 PASS**

### Root cause (confirmed by live probe in the verification report)

`build_input()` never emitted a `context` object, and Rego's undefined
propagation means `input.context.approval_granted != true` with `context`
absent yields no result (the deny body never produces) => `default allow := true`
=> high/critical rules were silently allowed through the gateway.

### Layer 1 — the gateway can now send context

- `app.py`: `AuthorizeRequest.context: dict = Field(default_factory=dict)`
  (the arbitrary-context dict the #14 spec called for, now wired through);
  `/authorize` passes `request.context` to `opa.evaluate(...)`.
- `opa.py`: `build_input(...)` accepts `context: dict | None = None` and always
  emits `"context": context or {}` — the payload never omits the key. `evaluate()`
  gains and forwards `context`.

### Layer 2 — the policy defends itself (default reads only)

`policy.rego` now uses explicit-default reads — never direct dotted access on
something that might be absent:

```
input_approval := object.get(input, ["context", "approval_granted"], false)

deny if {
	some rule in data.prutl.rules
	rule.applicable_action == input.applicable_action
	is_high_or_critical(rule.risk_level)
	input_approval != true
}
```

"context missing", "context present but empty", and "approval_granted
explicitly false" are now all identically "not approved" => deny. Only an
explicit `true` allows.

### Tests

- Unit (no Docker): `build_input()["context"]` is present and defaults to `{}`
  when no context is passed; passing context lands verbatim in the mocked OPA
  POST body; gateway forwards request.context into the OPA input.
- Live (`@pytest.mark.live`, skipped unless `PRUTL_RUN_LIVE_TESTS=1`):
  ```
  $env:PRUTL_RUN_LIVE_TESTS = "1"; python -m pytest -m live tests/test_opa.py
  ```
  Uses the REAL evaluate()/build_input() path — not a hand-crafted OPA payload.
  Pushes one synthetic high/critical rule, asserts the four cases, and deletes
  the rule in `finally` (verified `GET /v1/data/prutl/rules` -> `{}` after).

### Real-container results (raw)

| context sent | OPA via real evaluate() | expected | result |
|---|---|---|---|
| (none — no context key) | `False` (deny) | deny | PASS |
| `{}` | `False` (deny) | deny | PASS |
| `{"approval_granted": False}` | `False` (deny) | deny | PASS |
| `{"approval_granted": True}` | `True` (allow) | allow | PASS |

---

## FR-9 FIX — role never sourced from a token claim

### Status

- `pytest -q`: **67 passed, 1 skipped** (live), `ruff check .` clean (2 new tests).

### Root cause

`issue_token()` put `role` in the JWT payload and `verify_token()` read it back
from the claim — a role promoted/demoted after issuance stayed stale for the
token's whole lifetime.

### Changes (`src/auth/jwt.py`)

- `issue_token()`: claims are now exactly `{sub, iss, aud, iat, exp}` — no role.
- `verify_token()`: `role` comes from `agent.role` on the live
  `_lookup_agent(agent_id)` (registry.lookup) per call, alongside the existing
  fresh `active` status check. Never from the token.
- Downstream: the only consumer of `VerifiedToken.role` is the gateway
  (`app.py` -> `opa.build_input(...)` subject.role), which now automatically
  carries the live value — no additional change needed there.

### Tests (`tests/test_jwt.py`)

- `test_issued_token_payload_has_no_role_claim`: decodes the payload
  (signature unverified) and asserts the exact claim set, no `role`.
- `test_verify_token_uses_fresh_role_after_direct_db_change`: issues a token
  as "researcher", `set_role("admin")` directly on the DB, then verifies the
  SAME still-valid token -> `role == "admin"` while the decode shows no role
  claim. Fails on the old code twice (stale claim read + claim present).