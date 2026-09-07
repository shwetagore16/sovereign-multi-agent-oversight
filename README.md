# 🛡️ Sovereign Multi-Agent Oversight System

A framework-agnostic oversight platform that governs autonomous AI multi-agent
ecosystems. It turns governance documents into **machine-checkable policy**,
enforces that policy at the **MCP/A2A boundary** with a **tamper-evident audit
trail**, and monitors agent behaviour for **anomalies** — all benchmarked
end-to-end in an adversarial sandbox.

---

## Architecture Badges Summary

| Layer | Component | Status | Core Guarantee |
| :--- | :--- | :--- | :--- |
| **Identity & Authorization** | `PRUTL` gateway | ✅ Operational | Fail-closed (`deny` by default), JWT + live status checks |
| **Audit & Forensics** | Hash-chained `audit_logs` | ✅ Operational | SHA-256 chain + Ed25519 signatures, append-only by design |
| **Event Streaming** | NATS `prutl.decisions` | ✅ Operational | Real-time, zero-maintenance broadcast |
| **Policy Lifecycle** | `PolicyIQ` | 🟡 Active dev | Document → machine-checkable Rego rules |
| **Compliance Detection** | `KALKI` | 🔵 Scaffold | Inter-agent compliance & anomaly scoring |
| **Execution Guardrails** | `Sandbox` | 🔵 Scaffold | Isolated agent runtime |

> **Design philosophy:** every layer is **fail-closed**. If any single
> dependency — the policy engine, the audit log, or the identity store — cannot
> produce a *confirmed* result, the platform answers **`DENY`**, never an
> optimistic `ALLOW`. An unverifiable decision is treated as a denial, not a
> retryable error.

---

## Table of Contents

- [High-Level Architecture & Request Lifecycle](#high-level-architecture--request-lifecycle)
- [Directory Structure & Module Breakdown](#directory-structure--module-breakdown)
- [Setup & Prerequisites](#setup--prerequisites)
- [Environment Configuration](#environment-configuration)
- [Running the Full Stack & Database Migrations](#running-the-full-stack--database-migrations)
- [Testing & Quality Assurance](#testing--quality-assurance)
- [Cryptographic Audit Chain Verification](#cryptographic-audit-chain-verification)
- [Contributors & Academic Project Context](#contributors--academic-project-context)

---

## High-Level Architecture & Request Lifecycle

```
                 ┌──────────────────────────────────────────────────────────────┐
                 │                        AGENT (autonomous)                     │
                 └───────────────┬──────────────────────────────┬───────────────┘
                                 │ Ed25519 challenge            │ /authorize
                                 │ (register / get JWT)         │ JWT bearer
                                 ▼                              ▼
                    ┌──────────────────────────┐   ┌───────────────────────────────┐
                    │   PRUTL IDENTITY (FR-8/9) │   │  PRUTL GATEWAY (FastAPI)      │
                    │   challenge issuance      │   │  1. verify_token (HS256)      │
                    │   proof-of-possession     │   │     exp / iss / aud / SIG      │
                    │   live status check       │   │  2. Postgres status === active │
                    └────────────┬─────────────┘   │  3. rate limiter (token bucket) │
                                 │ public key /    │  4. OPA evaluate (Rego bool)    │
                                 │ status          │  5. chain + Ed25519 sign      │
                                 ▼                 │  6. INSERT audit_logs row       │
                    ┌──────────────────────────┐   │  7. publish → prutl.decisions   │
                    │   PostgreSQL             │   └──────────────┬────────────────┘
                    │   agent_registry         │                  │
                    │   auth_challenges        │                  │ 200 allow/deny/throttled
                    │   audit_logs (chained)   │                  │ OR 401/403/503
                    │   agent_rate_limits      │                  ▼
                    └────────────┬─────────────┘        ┌──────────────────┐
                                 │                      │  OPA (Rego bool)  │
                                 └──────────────────────┼──────────────────┘
                                                        │    PolicyIQ
                                                        └──────────────────┘
```

### Request Lifecycle — step by step

An agent asks **PRUTL** *"may I perform `action` on `resource`?"* The gateway
answers in this strict order — **each step is a hard gate**:

1. **JWT Verification** — `verify_token()` (`auth/jwt.py`) validates the HS256
   signature, `exp`, `iss`, and `aud` claims with PyJWT. Missing or invalid
   token → `401`.
2. **Live Status Check** — a fresh Postgres lookup (`identity.registry.lookup`)
   confirms the agent is still `active`. A revoked *or suspended* agent → `403`,
   and — explicitly — that `403` is **audit-logged first** (a `deny` row with a
   reason noting the inactive status), so even a refused request leaves an
   immutable record.
3. **Rate Limiting** — an in-process token bucket (default
   `PRUTL_RATE_LIMIT_PER_MINUTE`), with optional per-agent admin overrides
   (`POST /admin/agents/{id}/throttle`). When exhausted → `200` with
   decision `throttled` (still audited, still streamed to NATS) **before** OPA
   is consulted.
4. **OPA Evaluation** — the `(action, resource, context, subject)` tuple is
   posted to `/v1/data/prutl/allow`. The response is **only accepted as a valid
   decision if it carries a literal boolean `result`**. Anything else — an
   empty store, a non-bool, OPA unreachable — is a **deny**, never an allow.
5. **Synchronous Hash-Chained Audit** — the decision is written to `audit_logs`
   *on the critical path*, chained via `SHA-256(prev_hash + canonical)`,
   serialized by an advisory lock, and signed with Ed25519. An audit-write
   failure **denies** the request (`reason: "audit log unavailable"`) — fail
   closed.
6. **NATS Broadcast** — a fire-and-forget background task publishes the
   decision to `prutl.decisions` so `KALKI`, dashboards, and sandbox agents can
   subscribe. Dead NATS never blocks `/authorize`.

> **Why the order matters.** Step 3 *precedes* step 4 to avoid burning policy
> engine capacity on requests that will be throttled anyway; step 5 is *on the
> critical path* so no decision is ever returned without being recorded.

---

## Directory Structure & Module Breakdown

```
sovereign-multi-agent-oversight/
├── prutl/                          # PRUTL — Identity, Gateway & Authorization
│   ├── Dockerfile
│   ├── requirements.txt            # pinned runtime + test deps
│   ├── pytest.ini                  # marker defs (e.g. `live`)
│   ├── .env                        # local secrets (git-ignored)
│   ├── manual_verify_gateway.py    # ad-hoc CLI smoke test
│   ├── manual_verify_identity.py
│   └── src/
│       ├── gateway/                # FastAPI authorization gateway
│       │   ├── app.py              #   /authorize + /admin/* + /health + OpenAPI
│       │   ├── opa.py              #   boolean OPA evaluation client
│       │   ├── opa_client.py       #   policy push + rule sync lifecycle
│       │   ├── events.py           #   NATS decision publisher
│       │   └── policy.rego         #   OPA/Rego decision policy (package prutl)
│       ├── auth/
│       │   └── jwt.py              # Ed25519 challenge → HS256 JWT, verify + status
│       ├── identity/
│       │   ├── db.py               # bootstrap (superuser) vs runtime (prutl_app)
│       │   ├── models.py           # AgentStatus, RegisterRequest, AgentRecord
│       │   ├── registry.py         # register / lookup / suspend / reinstate / revoke
│       │   └── schema.sql          # agent_registry, pending_challenges, ...
│       ├── audit/
│       │   ├── log.py              # log_decision(): chain + sign + insert
│       │   ├── verify.py           # verify_chain(): recompute + verify
│       │   └── schema.sql          # audit_logs DDL + append-only trigger
│       ├── ratelimit/              # in-process token bucket + admin overrides
│       └── admin/                  # (admin control plane lives in gateway/app.py)
│   └── scripts/
│       └── verify_audit_chain.py   # standalone chain-integrity verifier
│
├── policyiq/                       # PolicyIQ — Document → Policy pipeline
│   ├── Dockerfile
│   ├── src/main.py                 # FastAPI: /ingest /rules /compile /bundles
│   ├── src/ingest/                 #   PDF / HTML document loaders (FR-1)
│   ├── src/extract/                #   heuristic + LLM rule extraction (FR-2)
│   ├── src/review/                 #   human sign-off queue (FR-7)
│   ├── src/validate/               #   rule validation
│   ├── src/compile/                #   Rego bundle compiler + rollback (FR-4/6)
│   ├── policies/                   #   compiled policy storage
│   └── scripts/                    #   e2e demos, real-ingestion tests
│
├── kalki/                          # KALKI — Compliance & Anomaly Detection
│   ├── src/consumer/               #  NATS `prutl.decisions` consumer
│   ├── src/detectors/              #  behaviour-anomaly detectors
│   ├── src/scoring/                #  risk scoring
│   ├── src/response/               #  compliance response actions
│   └── tests/
│
├── sandbox/                        # Isolated agent execution runtime + guardrails
├── dashboard/                      # Monitoring & observability
│   ├── grafana/                    #  provisioned dashboards
│   └── streamlit_app/              #  Streamlit control plane
│
├── shared/
│   └── schemas/rule.py             # Shared Rule/RiskLevel/RuleStatus contracts
│
├── scripts/
│   ├── seed_demo_data.py           # demo data seeding
│   └── verify_audit_chain.py       # root-level chain verifier convenience wrapper
│
├── docs/                           # architecture & setup notes
├── docker-compose.yml              # infra: postgres, nats, opa, prometheus, grafana
└── .env.example                    # template — copy to .env, never commit .env
```

### Standout internals

- **`gateway/app.py`** — exposes `POST /authorize` plus the **#18 admin control
  plane**: `POST /admin/agents/{id}/suspend | reinstate | revoke | throttle`,
  authenticated via `X-Admin-Key` with constant-time comparison, and every
  admin action audit-logged synchronously (an audit failure **blocks the
  action** with a `503`, fail-closed).
- **`audit/log.py`** — `log_decision` serializes concurrent writers with
  `pg_advisory_xact_lock`, chains `this_hash = SHA-256(prev_hash + canonical)`,
  and signs with Ed25519. Chain order is the `seq` identity column, *not*
  wall-clock timestamps (which could fork under concurrency).
- **`opa.py`** — accepts an OPA decision **only** when `result` is a literal
  bool; `OpaUnavailableError` / `OpaMisconfiguredError` both map to an audited
  deny.
- **`shared/schemas/rule.py`** — the single source of truth for the `Rule`
  contract consumed by PolicyIQ, PRUTL (OPA loading), and KALKI. Do not change
  field names without coordinating all three.

---

## Setup & Prerequisites

| Requirement | Version / Notes |
| :--- | :--- |
| **Docker Desktop** | For `postgres:16`, `nats`, `opa`, `prometheus`, `grafana` |
| **Python** | 3.11 / 3.12 |
| **PostgreSQL** | 16 (via Docker, port `5432`) |
| **NATS** | 2.x (via Docker, ports `4222` / `8222`, JetStream enabled) |
| **Open Policy Agent (OPA)** | latest (via Docker, port `8181`) |
| **Ollama** *(optional, PolicyIQ LLM extraction)* | host service, e.g. `qwen3:8b` |

### Create a virtual environment

```powershell
# PRUTL
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r prutl\requirements.txt

# PolicyIQ (separate env recommended)
python -m venv .venv-policyiq
python -m pip install -r policyiq\requirements.txt
```

---

## Environment Configuration

Copy the template and fill in real secrets. **Never commit `.env`.**

```powershell
Copy-Item .env.example .env
Copy-Item .env.example prutl\.env      # PRUTL loads prutl/.env at startup
```

> PRUTL's gateway calls `load_dotenv(.../prutl/.env)` at import time — keep the
> real secrets in `prutl/.env` and add only additive (never destructive) entries
> to the shared `.env.example` template.

### `.env.example` — key variables

```ini
# --- Postgres ---
POSTGRES_USER=sovereign
POSTGRES_PASSWORD=changeme
POSTGRES_DB=oversight
POSTGRES_HOST=postgres
POSTGRES_PORT=5432

# --- Infrastructure ---
NATS_URL=nats://nats:4222
OPA_URL=http://opa:8181

# --- PRUTL JWT signing (HS256 requires >= 32 bytes) ---
PRUTL_JWT_SIGNING_KEY=replace-with-a-real-generated-key

# --- PRUTL runtime DB role (non-superuser; created idempotently at bootstrap) ---
PRUTL_APP_USER=prutl_app
PRUTL_APP_PASSWORD=replace-with-a-real-password

# --- Audit Ed25519 signing key (64 hex chars = 32 bytes) ---
#   python -c "import secrets; print(secrets.token_hex(32))"
PRUTL_AUDIT_SIGNING_KEY_HEX=replace-with-64-hex-chars

# --- Public key for third-party chain verification (optional; else derived) ---
PRUTL_AUDIT_PUBLIC_KEY_HEX=

# --- PRUTL admin control plane (X-Admin-Key) ---
#   python -c "import secrets; print(secrets.token_urlsafe(32))"
PRUTL_ADMIN_API_KEY=replace-with-a-real-random-key

# --- Rate limiting default (requests per minute; overridable per agent) ---
PRUTL_RATE_LIMIT_PER_MINUTE=60
```

> **Key management.** `PRUTL_JWT_SIGNING_KEY` signs agent tokens; the private
> half of `PRUTL_AUDIT_SIGNING_KEY_HEX` signs audit rows — **store it securely**.
> Exposing it would let an attacker mint valid-looking audit entries. Distribute
> `PRUTL_AUDIT_PUBLIC_KEY_HEX` separately for tamper-based verification.

---

## Running the Full Stack & Database Migrations

### 1. Start the infrastructure

```powershell
docker compose up -d
```

This brings up `postgres`, `nats` (JetStream), `opa`, `prometheus`, and
`grafana`. Verify health:

```powershell
docker compose ps
```

| Service | Endpoint |
| :--- | :--- |
| PostgreSQL | `localhost:5432` |
| NATS | `localhost:4222` (monitoring `8222`) |
| OPA | `localhost:8181` |
| Grafana | `localhost:3000` |
| Prometheus | `localhost:9090` |

### 2. Run database migrations (bootstrap)

PRUTL applies its schema as part of the application-logoic bootstrap. The
`identity`/`audit` schema files use `CREATE TABLE IF NOT EXISTS`, so re-running
them is safe and idempotent:

```powershell
# From a shell that has loaded prutl/.env (bootstrap superuser DDL):
python -c "from identity.db import init_schema; init_schema()"
```

For an **already-provisioned database** (e.g. one that predates the
`suspended` status or the `agent_rate_limits` table), apply the incremental
migration — find/drop the old `agent_registry` status CHECK, re-add it including
`'suspended'`, `CREATE TABLE IF NOT EXISTS agent_rate_limits`, and grant
`prutl_app` access. This is *required only* on pre-existing databases; the
`schema.sql` files already carry the latest shapes for fresh installs.

### 3. Start the application services

With the infrastructure up and `.env` populated:

```powershell
# PRUTL gateway (in prutl/src, with prutl/.env on disk)
python -m uvicorn gateway.app:app --port 8000 --reload

# PolicyIQ (in a separate terminal)
python -m uvicorn main:app --port 8001 --reload
```

> The FastAPI lifespan automatically pushes `policy.rego` to OPA, does an initial
> rule sync, starts the periodic sync loop, and connects NATS. All of these are
> non-fatal: if they fail, the gateway still serves and stays fail-closed.

---

## Testing & Quality Assurance

Run the full test suite from the repo root (PRUTL is the primary, field-tested
component):

```powershell
python -m pytest prutl\tests -q
```

**Expected result — 100% pass:**

```
109 passed, 8 skipped, 1 warning in 10.50s
```

The `skipped` entries are `live`-marked tests that need the Docker OPA container
and `PRUTL_RUN_LIVE_TESTS=1`; the remaining 109 unit/integration tests pass on
every run.

### Lint & type hygiene

Run lint from within the component directory (the canonical invocation):

```powershell
cd prutl
python -m ruff check src tests
# → All checks passed!
```

### Across all subsystems

```powershell
# PolicyIQ test suites
python -m pytest policyiq\tests -q

# PRUTL live audit / tamper-resistance tests (requires the full Docker stack)
$env:PRUTL_RUN_LIVE_TESTS = "1"
python -m pytest prutl\tests -m live -q
```

> **Live audit tests prove the hard guarantees** the unit tests cannot: that
> `prutl_app` (the runtime role) **cannot** `UPDATE`/`DELETE` `audit_logs`, that
> even the superuser is repelled by the append-only trigger, and that a real
> tamper is detected. This is defense in depth — a role-level GRANT *and* a
> trigger-level guard.

---

## Cryptographic Audit Chain Verification

Every authorization decision (allow, deny, throttled, and refused `403`s) is
persisted to `audit_logs` with:

- a **SHA-256 hash chain** binding each row to its predecessor
  (`this_hash = SHA-256(prev_hash + canonical)`), and
- an **Ed25519 signature** over each `this_hash`.

To confirm the full chain is unbroken and untampered from genesis:

```powershell
# From a shell with prutl/.env loaded (signing or public key available)
python prutl\scripts\verify_audit_chain.py

# A root-level convenience wrapper points at the same verifier:
#   scripts\verify_audit_chain.py
```

**Expected output — zero tamper forks:**

```
PRUTL audit chain verification
DB target: 127.0.0.1:5432/oversight
[PASS] chain valid (0 pre-chain, chain starting at genesis against a8e441bca8d9a178...)
```

**Exit codes:**

- `0` — chain valid (or empty).
- `1` — chain **broken**; the first offending `log_id` and the exact
  hash/signature mismatch are printed.
- `2` — configuration / connection error.

Any `[FAIL]` means a row was altered, re-ordered, or re-signed after the fact —
report it as the deliverable rather than "fixing" it silently.

---

## Contributors & Academic Project Context

This repository is the output of a **4-month academic and engineering research
project** on building *sovereign* oversight infrastructure for autonomous
multi-agent AI systems — where "sovereign" means the host institution and
operators retain unambiguous, auditably-enforced control over agent behaviour.

### Research themes

- **Fail-closed authorization** — trust is never assumed; a dependency that
  cannot confirm a decision yields a denial.
- **Proof of possession & non-repudiation** — agents prove identity via Ed25519
  challenge signing; every decision is signed and hash-chained.
- **Document-to-policy governance** — translating human governance documents
  (e.g. the EU AI Act, GDPR, NIST AI RMF) into machine-checkable Rego rules.
- **Human-in-the-loop sign-off** — no rule is enforceable until a human marks
  it `ACTIVE`.
- **Tamper-evident, observable runtime** — append-only audit + real-time NATS
  event stream for continuous compliance monitoring.

### Component ownership

| Component | Role |
| :--- | :--- |
| **PRUTL** | Identity, gateway, authorization, audit chain, rate limiting, admin plane |
| **PolicyIQ** | Governance-document ingestion & policy compilation |
| **KALKI** | Compliance verification, anomaly/risk scoring (in progress) |
| **Sandbox** | Adversarial execution & guardrail benchmarking (in progress) |
| **Dashboard** | Grafana + Streamlit operational visibility |

---

## License

Academic/research project. See the repository owners for licensing and usage
details; infrastructure images are subject to their upstream licenses.

---

*Sovereign Multi-Agent Oversight System — govern what you cannot fully predict.*
