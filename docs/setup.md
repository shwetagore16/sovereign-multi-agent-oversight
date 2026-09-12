# Sovereign Multi-Agent Oversight — Setup & Deployment Guide

This document provides step-by-step setup, deployment, benchmarking, and verification instructions for the **Sovereign Multi-Agent Oversight** system.

---

## 1. System Architecture Overview

The platform operates on a zero-trust, fail-closed architecture enforcing policy constraints across MCP tool invocations and Agent-to-Agent (A2A) communications:

1. **PolicyIQ (`:8002`)**: Ingests natural-language governance documents, extracts atomic rules, and compiles them into Open Policy Agent (OPA) Rego bundles.
2. **PRUTL Gateway (`:8000`)**: Zero-trust Policy Enforcement Point (PEP). Requires Ed25519 challenge-response proof-of-possession, issues short-lived scoped JWTs, evaluates every request against OPA, and logs decisions to an append-only, SHA-256 hash-chained, Ed25519-signed audit ledger.
3. **KALKI (`:8001`)**: Real-time behavioral anomaly engine subscribing to PRUTL audit events over NATS JetStream, computing composite risk scores (0–100), behavioral drift alerts, and multi-agent collusion indicators.
4. **Sandbox Swarm**: 6 heterogeneous agent archetypes (Research, Data, Planner, Tool, Compromised, Malicious) subjected to 12 automated attack scenarios.
5. **Operator Console (`:8501`)**: Streamlit-based operations dashboard with live swarm monitoring, KALKI risk radar, interactive cryptographic chain verifier, operator mitigations (suspend/throttle/revoke/reinstate), and NetworkX interaction topology.
6. **Telemetry & Observability (`:3000`, `:9090`)**: Prometheus metrics scraping and pre-provisioned Grafana dashboards.

---

## 2. Prerequisites

- **Python**: 3.11, 3.12, or 3.13
- **Docker & Docker Compose** (for multi-container deployment)
- **Git**

---

## 3. Standalone Local Setup (No Docker Required)

The entire codebase is engineered with graceful local fallbacks (in-memory transactional datastore, local cryptographic key generation, and mock evaluations) so you can run, test, and benchmark the complete system without running external containers.

### Step 1: Install Dependencies
```bash
# Core dependencies
pip install -r prutl/requirements.txt
pip install -r kalki/requirements.txt
pip install -r policyiq/requirements.txt
pip install -r sandbox/requirements.txt
pip install -r dashboard/streamlit_app/requirements.txt
```

### Step 2: Run All Test Suites
```bash
# PRUTL Gateway tests (109 passed)
pytest prutl/tests/

# KALKI Engine tests (22 passed)
pytest kalki/tests/

# PolicyIQ tests (8 passed)
pytest policyiq/tests/

# Sandbox Swarm & Scenarios tests (6 passed)
pytest sandbox/tests/
```

### Step 3: Run Full Benchmark Suite (Test Groups A through H)
Executes all 8 benchmark groups, measures precision/recall/F1/latency, and serializes results to `sandbox/benchmark/benchmark_results.json`:
```bash
python -m sandbox.benchmark.runner
```

### Step 4: Launch the Streamlit Operator Console
```bash
streamlit run dashboard/streamlit_app/app.py
```
Open your browser at `http://localhost:8501` to view:
- Live Agent Swarm Roster
- KALKI Threat Radar & Anomaly Telemetry
- Interactive Cryptographic Audit Chain Verifier
- Operator Actions (Suspend / Throttle / Revoke / Reinstate)
- NetworkX Interaction & Collusion Graph
- Benchmark Groups A–H Visual Analytics

### Step 5: Verify Cryptographic Audit Chain via CLI
```bash
# Verify using generated offline snapshot
python scripts/seed_demo_data.py
python scripts/verify_audit_chain.py --json-file scripts/demo_data_snapshot.json
```

---

## 4. Full Containerized Deployment (Docker Compose)

To launch all backing services (PostgreSQL, NATS JetStream, OPA, Prometheus, Grafana) along with the application microservices:

### Step 1: Configure Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Ensure required secrets are set:
```ini
PRUTL_JWT_SIGNING_KEY=secret-at-least-32-bytes-long-for-hmac
PRUTL_AUDIT_SIGNING_KEY_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
PRUTL_ADMIN_API_KEY=adminkey123
POSTGRES_USER=sovereign
POSTGRES_PASSWORD=changeme
POSTGRES_DB=oversight
```

### Step 2: Build and Start Services
```bash
docker compose up --build -d
```

### Step 3: Run Swarm Attack Scenarios in Sandbox Container
```bash
docker compose run --rm sandbox
```

### Step 4: Access Interfaces
| Interface | URL | Credentials |
| :--- | :--- | :--- |
| **Streamlit Operator Console** | `http://localhost:8501` | None |
| **PRUTL Gateway OpenAPI** | `http://localhost:8000/docs` | `X-Admin-Key: adminkey123` |
| **PolicyIQ API Docs** | `http://localhost:8002/docs` | None |
| **Grafana Dashboards** | `http://localhost:3000` | `admin` / `admin` |
| **Prometheus Metrics** | `http://localhost:9090` | None |
| **OPA Server** | `http://localhost:8181/v1/data`| None |

---

## 5. Security & Threat Model Compliance

- **Zero-Trust Token Expiry**: Agent JWTs are short-lived (5 minutes max) and cryptographically tied to the agent's public key fingerprint.
- **Strict Proof-of-Possession**: Agents must sign a server-generated challenge using Ed25519 during registration and token issuance.
- **Fail-Closed Default**: If OPA is unreachable, database lock fails, or audit storage is offline, PRUTL immediately returns `deny` with 503 or 403 status.
- **Tamper-Evident Ledger**: Every authorization decision is canonicalized, hashed with the prior block's hash (`SHA-256`), and digitally signed with Ed25519 before being committed to PostgreSQL under advisory transaction locks.
