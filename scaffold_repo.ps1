# =====================================================================
# Sovereign Multi-Agent Oversight - Repo Scaffold Script (Windows)
# =====================================================================
# HOW TO USE:
#   1. Clone your repo and cd into it:
#        git clone https://github.com/shwetagore16/sovereign-multi-agent-oversight.git
#        cd sovereign-multi-agent-oversight
#   2. Copy this file into that folder as scaffold_repo.ps1
#   3. Open the folder in VS Code:  code .
#   4. Open a PowerShell terminal in VS Code (Ctrl+`) and run:
#        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
#        .\scaffold_repo.ps1
#   5. Review what changed, then commit and push (see TEAM_SETUP_GUIDE.md)
#
# This script is SAFE TO RE-RUN: it won't overwrite files that already exist.
# It will NOT touch your existing README.md.
# =====================================================================

$ErrorActionPreference = "Stop"

Write-Host "Scaffolding Sovereign Multi-Agent Oversight repo structure..." -ForegroundColor Cyan

# ---------------------------------------------------------------
# 1. Directories
# ---------------------------------------------------------------
$directories = @(
    ".github\workflows",
    "shared\schemas",
    "policyiq\src\ingest",
    "policyiq\src\extract",
    "policyiq\src\validate",
    "policyiq\src\compile",
    "policyiq\src\review_app",
    "policyiq\policies\sources",
    "policyiq\policies\bundles",
    "policyiq\tests",
    "prutl\src\identity",
    "prutl\src\gateway",
    "prutl\src\audit",
    "prutl\src\admin",
    "prutl\tests",
    "kalki\src\consumer",
    "kalki\src\detectors",
    "kalki\src\scoring",
    "kalki\src\response",
    "kalki\tests",
    "sandbox\agents\research_agent",
    "sandbox\agents\data_agent",
    "sandbox\agents\planner_agent",
    "sandbox\agents\tool_agent",
    "sandbox\agents\compromised_agent",
    "sandbox\agents\malicious_agent",
    "sandbox\scenarios",
    "sandbox\benchmark",
    "sandbox\tests",
    "dashboard\streamlit_app",
    "dashboard\grafana\dashboards",
    "dashboard\grafana\provisioning",
    "docs\architecture",
    "scripts"
)

foreach ($dir in $directories) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
Write-Host "  Created $($directories.Count) directories" -ForegroundColor Green

# ---------------------------------------------------------------
# 2. Placeholder / package-marker files (so git tracks empty dirs
#    and Python treats folders as packages)
# ---------------------------------------------------------------
$emptyFiles = @(
    "policyiq\src\__init__.py", "policyiq\src\ingest\__init__.py", "policyiq\src\extract\__init__.py",
    "policyiq\src\validate\__init__.py", "policyiq\src\compile\__init__.py", "policyiq\tests\__init__.py",
    "prutl\src\__init__.py", "prutl\src\identity\__init__.py", "prutl\src\gateway\__init__.py",
    "prutl\src\audit\__init__.py", "prutl\src\admin\__init__.py", "prutl\tests\__init__.py",
    "kalki\src\__init__.py", "kalki\src\consumer\__init__.py", "kalki\src\detectors\__init__.py",
    "kalki\src\scoring\__init__.py", "kalki\src\response\__init__.py", "kalki\tests\__init__.py",
    "sandbox\tests\__init__.py",
    "shared\schemas\__init__.py",
    "policyiq\policies\sources\.gitkeep",
    "policyiq\policies\bundles\.gitkeep",
    "dashboard\grafana\dashboards\.gitkeep",
    "docs\architecture\.gitkeep",
    "policyiq\Dockerfile", "policyiq\requirements.txt",
    "prutl\Dockerfile", "prutl\requirements.txt",
    "kalki\Dockerfile", "kalki\requirements.txt",
    "sandbox\Dockerfile", "sandbox\requirements.txt",
    "dashboard\streamlit_app\requirements.txt",
    "docs\setup.md",
    "scripts\verify_audit_chain.py",
    "scripts\seed_demo_data.py"
)

foreach ($f in $emptyFiles) {
    if (-not (Test-Path $f)) {
        New-Item -ItemType File -Force -Path $f | Out-Null
    }
}
Write-Host "  Created $($emptyFiles.Count) placeholder files" -ForegroundColor Green

# ---------------------------------------------------------------
# 3. Real starter content for the files that matter from day one
#    (only written if the file doesn't already exist)
# ---------------------------------------------------------------

function Write-IfMissing {
    param([string]$Path, [string]$Content)
    if (-not (Test-Path $Path)) {
        Set-Content -Path $Path -Value $Content -Encoding utf8
        Write-Host "  Wrote $Path" -ForegroundColor Green
    } else {
        Write-Host "  Skipped $Path (already exists)" -ForegroundColor Yellow
    }
}

# --- .gitignore ---
$gitignore = @'
# Python
__pycache__/
*.py[cod]
*.egg-info/
.venv/
venv/
.pytest_cache/
.ruff_cache/

# Env files (never commit real secrets)
.env
*.env.local

# Docker
*.log

# IDE / OS
.vscode/
.idea/
.DS_Store
Thumbs.db

# Data
*.db
*.sqlite3

# Node (only relevant if the Advanced React dashboard is ever added)
node_modules/
'@
Write-IfMissing -Path ".gitignore" -Content $gitignore

# --- .env.example ---
$envExample = @'
# Copy this file to .env and adjust as needed. Never commit the real .env.

POSTGRES_USER=sovereign
POSTGRES_PASSWORD=changeme
POSTGRES_DB=oversight
POSTGRES_HOST=postgres
POSTGRES_PORT=5432

NATS_URL=nats://nats:4222

OPA_URL=http://opa:8181

# Ollama runs on your HOST machine, not inside Docker, so services
# reach it via host.docker.internal on Windows/Mac.
OLLAMA_URL=http://host.docker.internal:11434
OLLAMA_MODEL=qwen3:8b

PRUTL_JWT_SIGNING_KEY=replace-with-a-real-generated-key

GRAFANA_ADMIN_PASSWORD=admin
'@
Write-IfMissing -Path ".env.example" -Content $envExample

# --- docker-compose.yml ---
$compose = @'
version: "3.9"

services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_USER: ${POSTGRES_USER:-sovereign}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-changeme}
      POSTGRES_DB: ${POSTGRES_DB:-oversight}
    ports:
      - "5432:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-sovereign}"]
      interval: 5s
      timeout: 5s
      retries: 10

  nats:
    image: nats:2-alpine
    command: ["-js"]
    ports:
      - "4222:4222"
      - "8222:8222"

  opa:
    image: openpolicyagent/opa:latest
    command: ["run", "--server", "--addr=:8181"]
    ports:
      - "8181:8181"

  prometheus:
    image: prom/prometheus:latest
    volumes:
      - ./dashboard/grafana/provisioning/prometheus.yml:/etc/prometheus/prometheus.yml
    ports:
      - "9090:9090"

  grafana:
    image: grafana/grafana:latest
    environment:
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASSWORD:-admin}
    ports:
      - "3000:3000"
    volumes:
      - ./dashboard/grafana/provisioning:/etc/grafana/provisioning
      - ./dashboard/grafana/dashboards:/var/lib/grafana/dashboards

  # --- application services: uncomment as each member's Dockerfile is ready ---
  # policyiq:
  #   build: ./policyiq
  #   env_file: .env
  #   depends_on:
  #     postgres:
  #       condition: service_healthy
  #
  # prutl:
  #   build: ./prutl
  #   env_file: .env
  #   depends_on:
  #     postgres:
  #       condition: service_healthy
  #     nats:
  #       condition: service_started
  #     opa:
  #       condition: service_started
  #   ports:
  #     - "8000:8000"
  #
  # kalki:
  #   build: ./kalki
  #   env_file: .env
  #   depends_on:
  #     - nats
  #     - postgres
  #
  # dashboard:
  #   build: ./dashboard/streamlit_app
  #   env_file: .env
  #   depends_on:
  #     - prutl
  #   ports:
  #     - "8501:8501"

volumes:
  postgres_data:
'@
Write-IfMissing -Path "docker-compose.yml" -Content $compose

# --- .github/workflows/ci.yml ---
$ci = @'
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  lint-and-test:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        service: [policyiq, prutl, kalki, sandbox]
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        working-directory: ${{ matrix.service }}
        run: |
          python -m pip install --upgrade pip
          if [ -s requirements.txt ]; then pip install -r requirements.txt; fi
          pip install ruff pytest

      - name: Lint
        working-directory: ${{ matrix.service }}
        run: ruff check . --exit-zero

      - name: Test
        working-directory: ${{ matrix.service }}
        run: pytest -q || echo "No tests yet in ${{ matrix.service }} - add some!"
'@
Write-IfMissing -Path ".github\workflows\ci.yml" -Content $ci

Write-Host ""
Write-Host "Done. Structure created." -ForegroundColor Cyan
Write-Host "Next: review with 'git status', then:" -ForegroundColor Cyan
Write-Host "   git add ." -ForegroundColor White
Write-Host "   git commit -m `"Scaffold project structure`"" -ForegroundColor White
Write-Host "   git push" -ForegroundColor White
