# Team Setup Guide — Sovereign Multi-Agent Oversight

This is the "day one" doc: what to install, how to get the repo structure onto everyone's machine, and how the team will work together in GitHub. Pairs with `scaffold_repo.ps1` (creates the structure) and `GITHUB_ISSUES.md` (what to create as issues).

---

## 1. Prerequisites (install these first — every team member, on Windows)

| Tool | Why | Install (winget, run in an **admin** PowerShell) | Manual link |
|---|---|---|---|
| **Git** | Version control | `winget install --id Git.Git -e` | https://git-scm.com/download/win |
| **VS Code** | Editor | `winget install -e --id Microsoft.VisualStudioCode` | https://code.visualstudio.com/ |
| **Python 3.12+** | Every service is Python | `winget install -e --id Python.Python.3.12` | https://www.python.org/downloads/ (tick "Add python.exe to PATH") |
| **Docker Desktop** (WSL2 backend) | Runs Postgres/NATS/OPA/Grafana/our services | `winget install -e --id Docker.DockerDesktop` | https://www.docker.com/products/docker-desktop/ |
| **WSL2** (Docker Desktop needs it) | Linux backend for Docker on Windows | `wsl --install` (admin PowerShell, then restart) | https://learn.microsoft.com/windows/wsl/install |
| **Ollama** | Local LLM runtime (PolicyIQ + KALKI explanations) | — | https://ollama.com/download/windows |
| **GitHub CLI** *(optional, recommended)* | Fast issue/PR creation from the terminal | `winget install --id GitHub.cli` | https://cli.github.com/ |

After installing, **close and reopen VS Code/PowerShell** so PATH updates take effect. Verify everything:

```powershell
git --version
python --version
docker --version
docker compose version
```

Once Ollama is installed, pull the model PolicyIQ/KALKI will use:

```powershell
ollama pull qwen3:8b
```

**VS Code extensions worth adding:** Python (Microsoft), Docker (Microsoft), GitLens, YAML (Red Hat), and a Markdown preview with Mermaid support (e.g. "Markdown Preview Mermaid Support") so the architecture diagrams in the planning doc render.

---

## 2. Get the repo onto your machine and scaffold it

Each team member runs this **once**:

```powershell
# 1. Clone the repo
git clone https://github.com/shwetagore16/sovereign-multi-agent-oversight.git
cd sovereign-multi-agent-oversight

# 2. Open it in VS Code
code .
```

**Only one person needs to do the next part** (whoever creates the structure first — commit it, then everyone else just `git pull`):

```powershell
# In the VS Code terminal (Ctrl + `), from the repo root:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scaffold_repo.ps1
```

This creates every folder/placeholder file described below, plus real starter content for `.gitignore`, `.env.example`, `docker-compose.yml`, and the CI workflow. It's safe to re-run — it never overwrites a file that already exists, and it won't touch your existing `README.md`.

Then commit and push it:

```powershell
git add .
git commit -m "Scaffold project structure"
git push
```

Everyone else then just:

```powershell
git pull
```

---

## 3. File structure

```text
sovereign-multi-agent-oversight/
├── .github/workflows/ci.yml        # lint + test, runs on every push/PR
├── shared/schemas/                 # Pydantic models: event, audit record, policy rule
│                                    # (frozen in Week 2 — everything else depends on this)
├── policyiq/                       # Member A
│   ├── src/
│   │   ├── ingest/                 # PDF/HTML -> text (PyMuPDF)
│   │   ├── extract/                # LLM-assisted structured rule drafting (Ollama)
│   │   ├── validate/               # schema + hallucination sanity checks
│   │   ├── compile/                # structured rule -> OPA Rego bundle
│   │   └── review_app/             # human sign-off UI (Streamlit)
│   ├── policies/
│   │   ├── sources/                # raw source docs (OWASP/NIST/EU AI Act excerpt)
│   │   └── bundles/                # compiled, versioned .rego bundles
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── prutl/                          # Member B
│   ├── src/
│   │   ├── identity/                # Ed25519 keys, registration, revocation
│   │   ├── gateway/                 # FastAPI app: the /authorize endpoint
│   │   ├── audit/                   # hash-chained + signed audit log writer
│   │   └── admin/                   # suspend/throttle/revoke endpoints
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── kalki/                          # Member C
│   ├── src/
│   │   ├── consumer/                # NATS JetStream event consumer
│   │   ├── detectors/               # rule / threshold / statistical detectors
│   │   ├── scoring/                 # weighted risk scoring
│   │   └── response/                # calls PRUTL's admin API
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── sandbox/                        # Member D
│   ├── agents/
│   │   ├── research_agent/  data_agent/  planner_agent/  tool_agent/
│   │   └── compromised_agent/  malicious_agent/
│   ├── scenarios/                   # scripted attack/simulation scenarios
│   ├── benchmark/                   # Test Group A-H harness
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── dashboard/                      # Member D
│   ├── streamlit_app/               # operator console (agents, risk, actions)
│   └── grafana/
│       ├── dashboards/              # exported Grafana JSON dashboards
│       └── provisioning/            # datasource/dashboard provisioning configs
├── docs/
│   ├── architecture/                # diagrams, ADRs
│   └── setup.md
├── scripts/
│   ├── verify_audit_chain.py        # standalone tamper-evidence checker (also a demo feature)
│   └── seed_demo_data.py
├── docker-compose.yml               # one command brings up the whole stack
├── .env.example                     # copy to .env, never commit the real one
├── .gitignore
└── README.md
```

Each top-level service folder (`policyiq/`, `prutl/`, `kalki/`, `sandbox/`, `dashboard/`) maps directly to one team member's ownership area — see `GITHUB_ISSUES.md`.

---

## 4. How the team will work (so "everyone works properly")

- **One branch per issue.** Name it after the issue: `feature/policyiq-ingestion`, `feature/prutl-audit-log`, `fix/kalki-scoring-bug`.
- **Every PR links its issue.** Put `Closes #12` in the PR description — GitHub auto-closes the issue when the PR merges, and it gives everyone a clean history of what shipped why.
- **No direct pushes to `main`.** Turn on branch protection (Settings → Branches → add rule for `main` → require a pull request before merging). Even a 1-person review is enough for a student team — the point is nothing lands unreviewed.
- **Small PRs.** One issue = one PR, ideally reviewable in under 10 minutes. Large PRs are where review quality (and team learning) dies.
- **Daily 10-minute sync** (async in your group chat is fine) during Weeks 3–7 especially — that's when four people are building in parallel against a shared schema, and drift there is the single biggest risk in the whole plan.
- **CI must be green before merge.** The scaffolded `ci.yml` lints and tests each service folder independently — a red check means something's actually broken, not "eh, probably fine."

---

## 5. Next

1. Run through §1–2 above as a team.
2. Open `GITHUB_ISSUES.md` and create the issues (or use the optional `gh` CLI bulk-create block at the top of that file).
3. Assign Milestone 0 issues first — they block everything else.
4. Everyone claims their Member A/B/C/D issues and gets moving.
