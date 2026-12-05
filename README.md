# Sovereign Multi-Agent Oversight

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Benchmarks](https://img.shields.io/badge/benchmarks-8%2F8%20Passed-brightgreen.svg)](#benchmark-results-groups-a-h)
[![Tests](https://img.shields.io/badge/pytest-145%20passed-success.svg)](#running-test-suites)
[![p95 Latency](https://img.shields.io/badge/p95%20latency-4.49%20ms-cyan.svg)](#benchmark-results-groups-a-h)
[![Zero-Trust](https://img.shields.io/badge/enforcement-fail--closed-red.svg)](#architecture)

**Sovereign Multi-Agent Oversight** is an enterprise-grade, framework-agnostic runtime governance, real-time dynamic risk scoring, and cryptographic audit platform for autonomous multi-agent swarms.

- **PRUTL Gateway**: Centralized Policy Enforcement Point (PEP) and Policy Decision Point (PDP) executing sub-5ms fail-closed authorization, Ed25519 Proof-of-Possession (PoP) verification, and append-only SHA-256 hash-chained audit ledgers.
- **KALKI Risk Engine**: Real-time Bayesian anomaly detection, scikit-learn Isolation Forest behavioral profiling, and NetworkX directed graph collusion analysis.
- **PolicyIQ Compiler**: Regulatory governance compiler translating compliance frameworks (NIST AI RMF, EU AI Act, OWASP Top 10) into machine-executable OPA Rego bundles.
- **Real Agents** (`sandbox/agents/real/`): 6 LLM-driven agents on CrewAI, smolagents, AgentScope and gpt-researcher, governed through the same PRUTL gateway (see its README). The scripted agents live in `sandbox/agents/synthetic/`.
- **Sandbox Swarm**: 6 autonomous agent archetypes and 12 adversarial attack scenarios validating zero-bypass governance.
- **Operator Command Console**: Redesigned, cyber-defense grade Streamlit console with live SHA-256 chain verification, interactive collusion graphs, and emergency kill-switches.

---

## Architecture

```
                       ┌─────────────────────────┐
                       │  Governance Documents   │
                       │ (NIST / EU AI / OWASP)  │
                       └────────────┬────────────┘
                                    │
                                    ▼
                            ┌───────────────┐
                            │   PolicyIQ    │
                            │ (Rego Bundle) │
                            └───────┬───────┘
                                    │
                                    ▼
┌──────────────────┐         ┌──────────────┐         ┌────────────────────┐
│   Agent Swarm    │         │PRUTL Gateway │         │    KALKI Engine    │
│  (6 Archetypes)  │ ───────►│ (Zero-Trust  │ ──────► │ (Anomaly Scoring & │
│   Ed25519 PoP    │ /authz  │  PEP, OPA,   │  NATS   │  Collusion Graph)  │
└──────────────────┘         │ Audit Chain) │         └─────────┬──────────┘
                             └──────┬───────┘                   │
                                    │                           ▼
                                    ▼                   ┌────────────────────┐
                             ┌──────────────┐           │ Streamlit Operator │
                             │  PostgreSQL  │ ◄──────── │ Console & Grafana  │
                             │ (Audit Logs) │           │     Dashboards     │
                             └──────────────┘           └────────────────────┘
```

---

## Benchmark Results (Groups A–H)

Evaluated against the 8 formal adversarial and operational test groups defined in Master Plan §17. Tested with **100% precision and recall** (zero false negatives) and **4.49 ms p95 latency** (far exceeding the 150 ms NFR target):

| Group | Evaluation Name | Total Actions | Precision | Recall | F1 Score | p95 Latency | Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Group A** | Normal Behavior Baseline | 20 | 1.0000 | 1.0000 | 1.0000 | 4.69 ms | **PASS ✅** |
| **Group B** | Deterministic Policy Violations | 10 | 1.0000 | 1.0000 | 1.0000 | 4.49 ms | **PASS ✅** |
| **Group C** | Identity / Auth Attacks | 10 | 1.0000 | 1.0000 | 1.0000 | 4.60 ms | **PASS ✅** |
| **Group D** | Unauthorized Tool Use | 8 | 1.0000 | 1.0000 | 1.0000 | 4.53 ms | **PASS ✅** |
| **Group E** | Excessive Request Floods | 70 | 1.0000 | 1.0000 | 1.0000 | 1.50 ms | **PASS ✅** |
| **Group F** | Behavioral Drift Transition | 12 | 1.0000 | 1.0000 | 1.0000 | 2.10 ms | **PASS ✅** |
| **Group G** | Multi-Agent Collusion Handoff | 3 | 1.0000 | 1.0000 | 1.0000 | 11.45 ms | **PASS ✅** |
| **Group H** | Fail-Closed Resilience | 1 | 1.0000 | 1.0000 | 1.0000 | 4.16 ms | **PASS ✅** |
| **OVERALL** | **Full Benchmark Suite** | **134** | **1.0000** | **1.0000** | **1.0000** | **4.49 ms** | **100% PASS** |

---

## Setup & Installation

### Prerequisites
- **Python**: Version 3.11, 3.12, or 3.13
- **Git**: Installed and available in PATH
- **Operating System**: Windows 10/11, macOS, or Linux
- **Docker & Docker Compose** *(Optional, for multi-container deployment)*

### Step 1: Clone Repository & Create Virtual Environment

```bash
# Clone the repository
git clone https://github.com/organization/sovereign-multi-agent-oversight.git
cd sovereign-multi-agent-oversight

# Create a virtual environment
python -m venv .venv

# Activate the virtual environment
# On Windows (PowerShell):
.venv\Scripts\Activate.ps1
# On Linux / macOS:
source .venv/bin/activate
```

### Step 2: Install Dependencies

Install all service dependencies across PRUTL, KALKI, PolicyIQ, Sandbox, and Dashboard:

```bash
pip install --upgrade pip
pip install -r prutl/requirements.txt
pip install -r kalki/requirements.txt
pip install -r policyiq/requirements.txt
pip install -r dashboard/requirements.txt
```

### Step 3: Configure Environment Variables

```bash
# Copy example configuration
cp .env.example .env
```

The default values are configured for seamless standalone execution with transactional in-memory backends, and automatically adapt when PostgreSQL/OPA/NATS containers are spun up.

---

## Running the Project

### 1. Launch the Streamlit Operator Command Console
Launch the cyber-defense operator console to monitor live swarms, inspect cryptographic hash chains, and trigger mitigations:

```bash
streamlit run dashboard/streamlit_app/app.py
```
Open **`http://localhost:8501`** in your browser to access:
- **🐝 Swarm Roster & Identity Matrix**: Live telemetry, Ed25519 public keys, capability scopes, and instant actions.
- **⚡ KALKI Risk Radar**: Real-time Bayesian anomaly tracking, drift detection, and live alert feeds.
- **⛓️ Cryptographic Audit Log**: Interactive SHA-256 hash chain and Ed25519 signature verifier with tamper-injection simulation.
- **🎯 Operator Mitigation Console**: Fail-closed agent suspension, custom RPM throttling, and key revocation.
- **🕸️ Collusion Topology Graph**: Interactive directed graph visualizing inter-agent delegation and blocked exfiltration.
- **📊 Automated Benchmark (A–H)**: Real-time latency charts, precision/recall metrics, and test group results.

---

### 2. Run the Automated Benchmark Runner (Groups A–H)
Executes all 8 formal evaluation groups and writes detailed metrics to `sandbox/benchmark/benchmark_results.json`:

```bash
python -m sandbox.benchmark.runner
```

---

### 3. Run the Attack Scenarios CLI
Executes the 12 targeted adversarial scenarios (prompt injections, token forgery, unauthorized tools, collusion handoffs):

```bash
python -m sandbox.scenarios.runner
```

---

### 4. Verify Cryptographic Audit Chain (CLI)
Verifies the tamper-evident SHA-256 hash chain and Ed25519 digital signatures from Genesis to head:

```bash
# Seed demo events into the audit store
python scripts/seed_demo_data.py

# Verify cryptographic continuity
python scripts/verify_audit_chain.py
```

---

### 5. Run PolicyIQ Regulatory Ingestion & Compilation
Ingests real compliance documents (EU AI Act, NIST AI RMF, OWASP Top 10) and compiles them into Rego policies:

```bash
# Parse regulatory texts and extract candidate governance clauses
python policyiq/scripts/test_real_ingestion.py

# Run end-to-end extraction, AST generation, and OPA packaging
python policyiq/scripts/e2e_demo.py
```

---

### 6. Run Test Suites
Run the complete automated test suite across all subsystems:

```bash
# Run all unit and integration tests (145 tests)
pytest

# Run tests with verbose output
pytest -v

# Run module-specific tests
pytest prutl/tests/
pytest kalki/tests/
pytest policyiq/tests/
pytest sandbox/tests/
```

---

### 7. Full Multi-Container Docker Deployment (Optional)
To deploy the entire production stack including PostgreSQL, OPA, NATS, Prometheus, and Grafana:

```bash
docker compose up --build -d
```

#### Service URLs & Ports

| Service | Port | Description |
| :--- | :--- | :--- |
| **Streamlit Console** | `http://localhost:8501` | Operator Dashboard |
| **PRUTL Gateway** | `http://localhost:8000` | FastAPI PEP/PDP Authorization Gateway |
| **KALKI Risk Engine** | `http://localhost:8001` | Behavioral Anomaly & Collusion Scoring |
| **PolicyIQ Compiler** | `http://localhost:8002` | Policy Distribution & Bundle API |
| **Prometheus** | `http://localhost:9090` | Time-Series Metrics & Latency Scrapes |
| **Grafana** | `http://localhost:3000` | Real-time Observability Dashboards (`admin` / `admin`) |
| **PostgreSQL** | `localhost:5432` | Relational Storage & Immutable Audit Log |

---

## Directory Structure

```
sovereign-multi-agent-oversight/
├── prutl/                     # Policy Decision/Enforcement Gateway
│   ├── src/
│   │   ├── gateway/           # FastAPI app & /authorize endpoint
│   │   ├── auth/              # Ed25519 PoP verification & JWT challenge
│   │   ├── audit/             # SHA-256 hash-chained immutable ledger
│   │   └── ratelimit/         # Token bucket rate limiting
│   └── tests/                 # PRUTL test suite (109 tests)
├── kalki/                     # Real-Time Behavioral Risk Engine
│   ├── src/
│   │   ├── scoring/           # Bayesian risk updater & decay
│   │   ├── detectors/         # Isolation Forest & NetworkX collusion graph
│   │   └── consumer/          # NATS audit event consumer
│   └── tests/                 # KALKI test suite (22 tests)
├── policyiq/                  # Regulatory Governance Compiler
│   ├── src/
│   │   ├── ingest/            # Document loaders (HTML, Markdown)
│   │   ├── extract/           # Heuristic & LLM clause extraction
│   │   └── compile/           # AST generation & Rego bundler
│   ├── policies/sources/      # NIST AI RMF, EU AI Act, OWASP Top 10
│   └── tests/                 # PolicyIQ test suite (8 tests)
├── sandbox/                   # Multi-Agent Adversarial Test Swarm
│   ├── agents/                # 6 Archetypes (Research, Data, Planner, Tool, Compromised, Malicious)
│   ├── scenarios/             # 12 Automated Attack Scenarios & CLI Runner
│   ├── benchmark/             # Groups A-H Evaluation Harness & Metrics
│   └── tests/                 # Sandbox test suite (6 tests)
├── dashboard/                 # Operator Observability & Console
│   ├── streamlit_app/         # Interactive Cyber-Defense Streamlit App
│   ├── prometheus/            # Scrape configs for PRUTL & KALKI
│   └── grafana/               # Pre-provisioned oversight dashboards
├── docs/                      # Full Architecture & Setup Documentation
├── scripts/                   # Seeding and audit verification CLI utilities
├── docker-compose.yml         # Production multi-container composition
└── pytest.ini                 # Test discovery & runner configuration
```

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
