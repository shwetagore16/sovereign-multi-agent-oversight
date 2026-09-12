# Production Deployment Guide

This guide covers deploying the Sovereign Multi-Agent Oversight platform using Docker Compose or standalone bare-metal environments.

---

## 1. Quickstart via Docker Compose

The simplest way to spin up the entire sovereign cluster is using the root `docker-compose.yml`:

```bash
# Clone the repository
git clone https://github.com/organization/sovereign-multi-agent-oversight.git
cd sovereign-multi-agent-oversight

# Copy environment variables
cp .env.example .env

# Build and start all services
docker compose up --build -d
```

### Deployed Services & Ports

| Service | Port | Description |
| :--- | :--- | :--- |
| **PRUTL Gateway** | `8000` | FastAPI PDP/PEP Gateway & PoP Authentication |
| **KALKI Engine** | `8001` | Behavioral Risk Engine & Graph Collusion API |
| **PolicyIQ** | `8002` | Governance Policy Translation & Distribution |
| **PostgreSQL** | `5432` | Relational Storage & Audit Trail Ledger |
| **Prometheus** | `9090` | Metrics Ingestion & Latency Profiling |
| **Grafana** | `3000` | Real-time Observability Dashboards |
| **Streamlit Console** | `8501` | Interactive Human-on-the-Loop Operator Console |

---

## 2. Standalone / Bare-Metal Mode (Windows / macOS / Linux)

When running without Docker Desktop:

### Step 1: Environment Setup
```bash
python -m venv .venv
source .venv/bin/activate  # Or on Windows: .venv\Scripts\Activate.ps1
pip install -r prutl/requirements.txt -r kalki/requirements.txt -r policyiq/requirements.txt -r dashboard/requirements.txt
```

### Step 2: Run Verification & Seeding
```bash
# Seed demo data into the unified database
python scripts/seed_demo_data.py

# Verify the cryptographic audit chain integrity
python scripts/verify_audit_chain.py
```

### Step 3: Run Automated Benchmark Harness
```bash
# Run all 8 adversarial test groups (A - H)
python -m sandbox.benchmark.runner

# Run specific attack scenarios
python -m sandbox.scenarios.runner
```

### Step 4: Launch Operator Console
```bash
streamlit run dashboard/streamlit_app/app.py
```
Open `http://localhost:8501` to view the full oversight dashboard.
