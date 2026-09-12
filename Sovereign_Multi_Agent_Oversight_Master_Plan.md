# SOVEREIGN MULTI-AGENT OVERSIGHT
## Master Technical Planning Document
### PolicyIQ → PRUTL → KALKI → Testing/Sandbox

**Prepared as a 4-month (16-week) B.Tech academic/research project plan**
**Document date:** August 2026 · **Scope:** Open-source-only, student-team-realistic, benchmarked prototype

> This document was researched using live web search (licenses, project governance, and standards were verified in August 2026, not recalled from static training data) because open-source licensing and the agentic-AI tooling landscape change fast enough that a stale answer would actively mislead a 4-month build. Where a fact is time-sensitive (a license change, a framework merger, a regulatory deadline), the current status is stated explicitly with the date it was true as of.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Understanding the Project](#2-understanding-the-project)
3. [Functional Requirements](#3-functional-requirements)
4. [Non-Functional Requirements](#4-non-functional-requirements)
5. [Complete Technology Inventory](#5-complete-technology-inventory)
6. [Tool Research](#6-tool-research-deep-dive-on-selected-tools)
7. [Tool Comparison Matrix](#7-tool-comparison-matrix)
8. [Final Recommended Open-Source Stack](#8-final-recommended-open-source-stack)
9. [Complete Architecture](#9-complete-architecture)
10. [Detailed Data Flow](#10-detailed-data-flow)
11. [PolicyIQ Technology Design](#11-policyiq-technology-design)
12. [PRUTL Technology Design](#12-prutl-technology-design)
13. [KALKI Technology Design](#13-kalki-technology-design)
14. [Sandbox Technology Design](#14-sandbox-technology-design)
15. [Security / Threat Model](#15-security--threat-model)
16. [Testing Strategy](#16-testing-strategy)
17. [Benchmarking Strategy](#17-benchmarking-strategy)
18. [Dashboard Design](#18-dashboard-design)
19. [16-Week Timeline](#19-16-week-timeline)
20. [Team Responsibility Matrix](#20-team-responsibility-matrix)
21. [MVP Features](#21-mvp-features)
22. [Advanced Features](#22-advanced-features)
23. [Research Contribution](#23-research-contribution)
24. [Risk Register](#24-risk-register)
25. [Cost Analysis](#25-cost-analysis)
26. [Hardware Requirements](#26-hardware-requirements)
27. [Installation Order](#27-installation-order)
28. [Expected Final Demonstration](#28-expected-final-demonstration)
29. [Final Project Deliverables](#29-final-project-deliverables)
30. [Final Recommended Architecture Summary](#30-final-recommended-architecture-summary)
31. [FINAL RECOMMENDATION](#final-recommendation)

---

## 1. Executive Summary

Sovereign Multi-Agent Oversight is buildable in 16 weeks **if, and only if,** the team resists the temptation to implement every capability listed in the brief. The realistic version of this project is:

- A **document-to-policy pipeline** (PolicyIQ) that turns 2–3 real governance sources into machine-readable OPA policies, with an LLM assisting extraction but never being trusted blindly.
- A **gateway** (PRUTL) that every simulated agent must pass through to act — identity-checked, policy-checked, and hash-chain-audited — built as a thin custom FastAPI service wrapping Open Policy Agent, not a heavyweight IAM stack.
- A **monitor** (KALKI) that consumes PRUTL's event stream and does rule-based, threshold-based, and simple statistical anomaly detection with a transparent, weighted risk score — deliberately **not** an opaque ML classifier.
- A **sandbox** with legitimate and adversarial simulated agents that exercise the whole pipeline, plus a benchmark harness that produces real precision/recall/latency numbers.

The core engineering risk is **scope**, not technology: every individual piece here is well-trodden (policy-as-code, event-driven audit logging, rule-based anomaly detection). The novelty is in **wiring them into one coherent, measured, explainable pipeline** — see [§23](#23-research-contribution) for why that integration is a legitimate, defensible contribution and where the genuinely open research edges are (behavioral drift, multi-agent collusion) that should be treated as experimental, not promised.

Three findings from current research materially change the "obvious" answer a training-data-only assistant would give, and are highlighted throughout this document:

1. **HashiCorp Vault is no longer open source** (Business Source License since Aug 2023; HashiCorp was acquired by IBM in early 2025). If secrets management infrastructure is wanted, **OpenBao** (the Linux Foundation–governed MPL-2.0 fork) is the genuinely open alternative — though for this project's scale, `.env` + Docker secrets is enough for MVP.
2. **AutoGen and Semantic Kernel have been merged and superseded** by the **Microsoft Agent Framework** (public preview Oct 2025, GA April 2026). Recommending standalone AutoGen today would be recommending a project Microsoft has put in maintenance mode.
3. **The EU AI Act's high-risk-system deadline has moved.** It was Aug 2, 2026 (this month); a provisional "Digital Omnibus" agreement (May 2026) defers Annex III high-risk obligations to **Dec 2, 2027**, pending formal adoption. PolicyIQ's EU AI Act module should be built to be re-checked at implementation time, not hard-coded against the original date.

---

## 2. Understanding the Project

The brief asks for four cooperating subsystems:

| Layer | One-line job | Analogy |
|---|---|---|
| **PolicyIQ** | Turn prose governance documents into structured, versioned, machine-checkable rules | A compiler front-end: source policy → intermediate representation |
| **PRUTL** | Sit in front of every agent action; verify identity, evaluate policy, log immutably | An API gateway / service-mesh sidecar, specialized for agent oversight |
| **KALKI** | Watch the event stream PRUTL produces; score risk; intervene | A SIEM/SOAR, scoped to agent behavior instead of network traffic |
| **Sandbox** | Provide a safe arena with legitimate and adversarial agents to prove the other three work | A red-team range with instrumented targets |

The critical design decision that shapes everything downstream: **PRUTL must be architecturally independent of whichever agent framework builds the agents.** If enforcement were implemented as hooks inside a specific framework's internals, the project would be fragile to framework churn (which, as the Executive Summary shows, is happening constantly in this space) and would not generalize as a research artifact. Instead, PRUTL is a **network-boundary gateway**: agents — built with any framework — call out to it over HTTP for authorization before performing a tool call or sending a message to another agent. This is the same pattern as a service-mesh sidecar (Envoy/Istio) or an API gateway, applied to agent oversight instead of microservice traffic. It also happens to line up with where the industry is heading: **MCP** (agent→tool) and **A2A** (agent→agent) are both maturing into the standard wire protocols for exactly the two interactions PRUTL needs to intercept (see [§12](#12-prutl-technology-design)).

**What "done" looks like at week 16:** a reproducible `docker compose up` that stands up PolicyIQ, PRUTL, KALKI, the sandbox agents, and the dashboard; a `make benchmark` (or equivalent) that runs the Test-Group A–H scenarios from [§17](#17-benchmarking-strategy) and prints precision/recall/latency numbers; and a report that honestly states what worked, what didn't, and why.

---

## 3. Functional Requirements

### 3.1 PolicyIQ
- FR-1: Ingest policy documents in PDF and plain-text/HTML form.
- FR-2: Extract candidate rules (subject, action, resource, condition, obligation) via a combination of pattern/section-heading heuristics and LLM-assisted extraction.
- FR-3: Represent rules in a structured schema (JSON) that is both human-reviewable and machine-compilable.
- FR-4: Compile validated rules into OPA policy bundles (Rego).
- FR-5: Assign a category (e.g., data-access, tool-use, rate-limit) and a risk tier to each rule.
- FR-6: Version every policy bundle; support rollback.
- FR-7: Require human sign-off before a bundle is marked "active" and loaded by PRUTL.

### 3.2 PRUTL
- FR-8: Issue and verify unique cryptographic agent identities; support revocation.
- FR-9: Authenticate every inbound action request before evaluation.
- FR-10: Evaluate each action against the active OPA bundle and return allow/deny with the matched rule ID.
- FR-11: Write an append-only, hash-chained audit record for every decision (allow and deny).
- FR-12: Publish an event for every decision to the event bus for KALKI's consumption.
- FR-13: Expose an administrative API for suspend / throttle / revoke, callable by KALKI or a human operator.
- FR-14: Fail closed (deny) if identity verification, policy evaluation, or audit-write cannot complete.

### 3.3 KALKI
- FR-15: Consume PRUTL's event stream in near-real-time.
- FR-16: Maintain a rolling behavioral baseline per agent (request rate, resource diversity, action mix).
- FR-17: Apply rule-based detectors (explicit forbidden sequences), threshold detectors (rate limits), and statistical detectors (deviation from baseline).
- FR-18: Compute a weighted risk score (Low/Medium/High/Critical) with a machine-readable list of contributing signals.
- FR-19: Trigger response actions through PRUTL's admin API when a threshold is crossed.
- FR-20: Attach a structured, human-readable explanation to every risk-relevant decision.
- FR-21: Support human override (un-suspend, mark-as-false-positive) that feeds back into baseline tuning.

### 3.4 Sandbox
- FR-22: Stand up at least six agent archetypes (Research, Data, Planner/Decision, Tool, Compromised, Malicious) as isolated containers.
- FR-23: Script and replay at least ten of the attack/simulation scenarios listed in the brief, end-to-end through PRUTL (no bypass).
- FR-24: Provide a benchmark harness that executes Test Groups A–H ([§17](#17-benchmarking-strategy)) and outputs metrics.
- FR-25: Provide an operator dashboard showing live agents, risk scores, alerts, and audit search.

---

## 4. Non-Functional Requirements

| Category | Requirement | Target / Notes |
|---|---|---|
| **Security** | Fail-closed enforcement path; no unaudited action; least-privilege DB roles | See [§15](#15-security--threat-model) |
| **Performance** | PRUTL authorization decision latency | p95 < 150 ms on student-laptop-class hardware (excludes LLM calls, which never sit on this path) |
| **Performance** | KALKI detection latency (event published → risk updated) | p95 < 5 s |
| **Reliability** | PRUTL, OPA, and the audit DB are single points of failure by design (research prototype, single-host) — documented, not hidden | See failure-mode table in [§15](#15-security--threat-model) |
| **Explainability** | Every KALKI response action must cite the specific rule(s)/signal(s) that fired | No opaque "risk=0.83" without a reason list |
| **Reproducibility** | Full stack must come up from a clean checkout with one command | `docker compose up`, seeded demo data included |
| **Cost** | Zero mandatory paid software/licensing | See [§25](#25-cost-analysis) |
| **Portability** | Must run on a single mid-range student laptop for development | See [§26](#26-hardware-requirements) for the low-resource profile |
| **Auditability** | Audit log must be independently verifiable (recompute hash chain, check signatures) | Verification routine is itself a demo feature, not just an internal test |
| **Maintainability** | Every service documented, typed (Python type hints / Pydantic models), and covered by CI | See [§16](#16-testing-strategy) |

---

## 5. Complete Technology Inventory

Quick-reference map: category → what was evaluated → what was selected. Full reasoning for every "Selected" entry is in [§6](#6-tool-research-deep-dive-on-selected-tools); full head-to-head comparisons (including rejected options) are in [§7](#7-tool-comparison-matrix).

| # | Category | Evaluated | **Selected (MVP)** | License of selection |
|---|---|---|---|---|
| 1 | Language / runtime | Python, Node/TS, Go | **Python 3.12+** | PSF License |
| 2 | Multi-agent framework | LangGraph, CrewAI, Microsoft Agent Framework (AutoGen+SK successor), OpenAI Agents SDK | **LangGraph** (library only) | MIT |
| 3 | Agent-to-tool protocol | Ad hoc REST, MCP | **MCP** | MIT (spec + SDKs) |
| 4 | Agent-to-agent protocol | Ad hoc REST/gRPC, A2A | **A2A** | Apache 2.0 |
| 5 | Local LLM runtime | Ollama, vLLM, llama.cpp, LM Studio | **Ollama** | MIT |
| 6 | Local LLM model | Qwen3-8B, Llama 4, Gemma 3, DeepSeek-R1-distill | **Qwen3-8B** | Apache 2.0 |
| 7 | Policy engine | Open Policy Agent, Cedar, Casbin | **Open Policy Agent (OPA)** | Apache 2.0 |
| 8 | Agent identity | SPIFFE/SPIRE, Keycloak, custom JWT+keys | **Custom (Ed25519 + PyJWT + Postgres registry)**, SPIFFE/SPIRE = Advanced | — |
| 9 | Secrets | HashiCorp Vault, OpenBao, `.env`/Docker secrets | **`.env` + Docker secrets** (MVP), OpenBao = Advanced | MPL 2.0 (OpenBao) |
| 10 | Gateway runtime | Custom FastAPI, Kong, Envoy | **Custom FastAPI** | MIT |
| 11 | Event streaming | Kafka, Redpanda, NATS, RabbitMQ, Redis Streams | **NATS + JetStream** | Apache 2.0 |
| 12 | Primary database | PostgreSQL, MongoDB, SQLite | **PostgreSQL** | PostgreSQL License |
| 13 | Audit tamper-evidence | Hash chain, Merkle tree, blockchain/DLT | **Hash chain + Ed25519 signatures** (app-level); Merkle checkpoints = Advanced | — |
| 14 | PDF parsing | PyMuPDF, pdfplumber, PyPDF2 | **PyMuPDF** (pdfplumber = MIT fallback) | AGPL-3.0 / commercial |
| 15 | NLP / classification | spaCy, transformers, regex heuristics | **spaCy + rule heuristics**, transformers optional | MIT |
| 16 | Graph analysis | Neo4j, Memgraph, NetworkX | **NetworkX** (in-process); Neo4j Community = Advanced | BSD-3 |
| 17 | Observability (traces/metrics) | OpenTelemetry, Prometheus, Jaeger | **OpenTelemetry + Prometheus** | Apache 2.0 |
| 18 | Dashboards | Grafana, Streamlit, custom React | **Grafana + Streamlit** | AGPLv3 (Grafana) / Apache 2.0 (Streamlit) |
| 19 | Containers | Docker Compose, Podman, Kubernetes | **Docker + Docker Compose** | Apache 2.0 |
| 20 | Sandbox isolation (advanced) | gVisor, Firecracker, plain cgroups/namespaces | **Plain Docker isolation** (MVP); gVisor = Advanced | Apache 2.0 |
| 21 | Load/perf testing | Locust, k6 | **Locust** | MIT |
| 22 | Unit/integration testing | pytest | **pytest** | MIT |
| 23 | CI/CD | GitHub Actions, GitLab CI, Jenkins | **GitHub Actions** | Free tier (hosted; not itself an OSS artifact) |
| 24 | Host/network IDS | Wazuh, Falco, Suricata, Zeek | **None in MVP** — out of scope (see §6); Falco = Advanced | — |
| 25 | Documentation | MkDocs Material, Sphinx | **MkDocs Material** | MIT |

---

## 6. Tool Research (Deep-Dive on Selected Tools)

Each entry below covers the 17 points requested: name, site, repo, license, genuine-OSS status, purpose, layer, why selected, alternatives, install complexity, hardware, local capability, API-key need, paid-cloud independence, risks, sustainability, community activity.

### 6.1 PolicyIQ Layer

**PyMuPDF (PDF parsing)**
| Field | Detail |
|---|---|
| Site / Repo | pymupdf.io / github.com/pymupdf/PyMuPDF |
| License | **AGPL-3.0**, with a paid commercial-license alternative from Artifex for closed-source use |
| Genuinely OSS? | Yes for AGPL use — this project *is* open source, so AGPL's copyleft obligation (share source if you distribute/network-serve it) is a non-issue, not a restriction |
| Purpose | Extract text, layout, tables, and structure from PDF policy documents |
| Why selected | Best-in-class extraction fidelity (layout, tables, embedded structure) among Python PDF libraries; AGPL is compatible with an open academic project |
| Alternatives | `pdfplumber` (MIT, weaker table/layout fidelity, zero license friction if the team wants to avoid AGPL entirely) |
| Install complexity | Trivial (`pip install pymupdf`) |
| Hardware | Negligible |
| Local? | Yes, fully offline |
| API key? | No |
| Paid-cloud-free? | Yes |
| Risks | If any *other* part of the codebase is ever closed-sourced, AGPL obligations would apply project-wide to anything linking it — irrelevant here since the whole project is open, but flag it in the README so nobody forgets before, say, spinning out a commercial fork later |
| Sustainability | Maintained by Artifex (MuPDF's commercial steward) — stable, funded, decade+ track record |
| Community | High — one of the most-used PDF libraries in Python data pipelines |

**Qwen3-8B via Ollama (LLM-assisted extraction)**
| Field | Detail |
|---|---|
| Site / Repo | ollama.com · huggingface.co/Qwen (model) |
| License | Ollama: MIT. Qwen3: **Apache 2.0**, no user cap, no commercial restriction |
| Genuinely OSS? | Yes for both — this is a genuinely important point of comparison: Llama 4 uses Meta's custom license (restricts organizations over 700M MAU and carries acceptable-use terms) and Gemma uses Google's custom Gemma license — neither is OSI-approved, even though both are "free to download." Qwen3 and DeepSeek-R1-distill variants (MIT) are the cleanest licenses in the current (Aug 2026) small-open-model landscape |
| Purpose | Draft structured rule candidates from policy text; later, turn KALKI's structured risk signals into a human-readable explanation sentence |
| Layer | PolicyIQ (extraction) and KALKI (explanation only — never the detector itself) |
| Why selected | Best current balance of quality, permissive license, and CPU/single-GPU friendliness at 8B; strong structured-output/instruction-following |
| Alternatives | DeepSeek-R1-distill-8B (MIT, strong reasoning), Llama 3.x/4 (custom license — flagged), Gemma 3 (custom license — flagged) |
| Install complexity | Low — `ollama pull qwen3:8b` |
| Hardware | Runs on CPU (slow, minutes/doc — acceptable since PolicyIQ is offline/batch) or any 6GB+ GPU (seconds/doc) |
| API key? | No |
| Paid-cloud-free? | Yes — entirely local inference |
| Risks | LLM extraction can hallucinate a rule that doesn't exist in the source text. **Mitigation is architectural, not a model choice: no LLM-drafted rule reaches OPA without a human sign-off step (FR-7).** |
| Sustainability | Alibaba-backed, very active 2025–2026 release cadence |
| Community | Very high — described in multiple mid-2026 industry roundups as the default recommendation for permissively-licensed local models |

**spaCy (lightweight NLP)**
| Field | Detail |
|---|---|
| License | MIT | 
| Purpose | Sentence/section segmentation, named-entity/keyword tagging to help pre-filter which passages are rule-bearing before the (slower) LLM pass touches them |
| Why selected | Fast, deterministic, well-documented; keeps the LLM's job narrow (draft extraction on pre-filtered candidate passages) rather than "read the whole document and figure it out," which is both slower and less controllable |
| Install / hardware | Trivial, CPU-only | Local? Yes | API key? No |

### 6.2 PRUTL Layer

**Open Policy Agent (OPA)**
| Field | Detail |
|---|---|
| Site / Repo | openpolicyagent.org / github.com/open-policy-agent/opa |
| License | **Apache 2.0** |
| Genuinely OSS? | Yes — CNCF **graduated** project |
| Purpose | Evaluate structured authorization requests (agent role, action, resource, context) against Rego policy, return allow/deny + matched rule |
| Layer | PRUTL, policy compiled by PolicyIQ |
| Why selected | Decouples policy from application code; JSON in / JSON out fits the "PolicyIQ produces machine-readable rules" requirement exactly; can run embedded (in-process Go/WASM) or as a local sidecar with no network hop, keeping the p95<150ms enforcement-latency NFR realistic |
| Alternatives | **Cedar** (AWS, Apache 2.0, Rust, formally-verifiable semantics — technically elegant but younger tooling/community; a good *research/advanced* exploration, not a safe MVP default) · **Casbin** (Apache 2.0, simpler RBAC/ABAC model, lighter learning curve, less expressive than Rego for the richer NIST/OWASP-derived rules PolicyIQ will produce) |
| Install complexity | Low — single static binary, official Docker image |
| Hardware | Negligible |
| Local? | Yes, fully |
| API key? | No |
| Paid-cloud-free? | Yes |
| Risks | **Governance note (verified Aug 2026):** OPA's founding team (from Styra) was hired by **Apple** in August 2025; Styra itself is winding down its commercial products. OPA the project is unaffected in terms of license or CNCF governance, and the maintainer list is unchanged (just a new employer) — but it's a single-vendor-concentration pattern worth watching, the same pattern that produced OpenTofu/OpenBao when HashiCorp changed course. Not a reason to avoid OPA today; a reason to not assume it's risk-free forever. |
| Sustainability | CNCF-graduated, monthly release cadence maintained through the Apple transition |
| Community | Very high — de facto standard for policy-as-code in cloud-native systems |

**Custom Identity Module (Ed25519 + PyJWT + Postgres registry)**
| Field | Detail |
|---|---|
| License | `cryptography` (Apache-2.0/BSD dual), `PyJWT` (MIT) |
| Purpose | Unique per-agent keypair generated at registration; PRUTL issues short-lived signed JWTs after verifying a signed registration request; roles/permissions are looked up server-side from the registry, **never trusted from client-supplied claims** |
| Why selected over SPIFFE/SPIRE | SPIFFE/SPIRE is the objectively "more correct" production answer for workload identity — but it requires standing up a SPIRE server, node attestation, and an agent on every host, which is real operational overhead for a single-host student demo. A hand-built module using the *same underlying cryptographic ideas* (unique identity, no shared secrets, short-lived credentials) demonstrates the concept end-to-end in far less setup time, and every line of it is something the team wrote and can explain in a viva. |
| Alternatives | SPIFFE/SPIRE (Apache 2.0, CNCF graduated 2022 — recommended as an **Advanced** swap-in once the custom module works) · Keycloak (Apache 2.0, CNCF incubating since 2023 — better suited to the *dashboard's* human-operator login than to agent-to-agent workload identity) |
| Install complexity | Low (pure Python) | Hardware: negligible | Local?: yes | API key?: no | Paid-cloud-free?: yes |
| Risks | A hand-rolled identity module is easier to get subtly wrong than a battle-tested framework — mitigate with focused unit tests on signature verification, expiry, and revocation before anything else in PRUTL is built |

**FastAPI (gateway runtime)**
| Field | Detail |
|---|---|
| License | MIT |
| Purpose | The actual PRUTL service: receives action requests, orchestrates identity check → OPA call → audit write → event publish |
| Why selected | Async-native (matches the need to call OPA + write DB + publish an event without blocking), automatic OpenAPI schema (useful for the sandbox agents' client code and for documentation), minimal footprint versus a full API-gateway product (Kong, Envoy) that would add ops complexity with no benefit at this scale |
| Install / hardware | Trivial, negligible | Local?: yes | API key?: no |

**NATS + JetStream (event bus)**
| Field | Detail |
|---|---|
| Site / Repo | nats.io / github.com/nats-io/nats-server |
| License | **Apache 2.0**, CNCF |
| Purpose | Durable, replayable event stream from PRUTL (every decision) to KALKI (consumer) |
| Why selected over Kafka/Redpanda/RabbitMQ | Single small Go binary, sub-100MB RAM footprint, trivial Docker Compose entry — a real practical win for a laptop running six other services simultaneously. JetStream adds the durability/replay Kafka is prized for, without Kafka's JVM/ZooKeeper-class operational weight. |
| Alternatives | **Kafka** (Apache 2.0 — the "industry standard," genuinely open, but heavier to run) · **Redpanda** (flagged: Community Edition ships under the **Redpanda Business Source License**, source-available but explicitly *not* OSI-approved open source until each release converts to Apache 2.0 four years later — disqualified by the brief's open-source-only requirement) · **RabbitMQ** (MPL 2.0, genuinely open, mature, a reasonable second choice if the team prefers classic AMQP queues over log-based streaming) |
| Install complexity | Low | Hardware | ~50–100MB RAM | Local? | Yes | API key? | No |
| Sustainability | CNCF-hosted, broad production adoption (used inside Kubernetes-adjacent tooling) |

**PostgreSQL (primary datastore)**
| Field | Detail |
|---|---|
| License | **PostgreSQL License** (permissive, OSI-approved, BSD/MIT-style) |
| Purpose | Single system of record: agent registry, hash-chained audit log, policy bundle metadata, alerts/risk events |
| Why selected over MongoDB | MongoDB Community Server has shipped under the **SSPL** since 2018, which the Open Source Initiative has explicitly and repeatedly stated is **not an open source license** — it fails the brief's own "open source, not just free" test. PostgreSQL has no such ambiguity, plus `pgvector` gives an optional embedding-search path later without adding a second database. |
| Alternatives | SQLite (fine for local dev/unit tests, not for the concurrent-writer production-shape demo) |
| Install / hardware | Low / modest (a few hundred MB) | Local? Yes | API key? No |

### 6.3 KALKI Layer

**Custom detection logic (Python, no framework)**
| Field | Detail |
|---|---|
| Purpose | Rule-based checks (explicit forbidden action sequences), threshold checks (requests/minute), and rolling-window statistical checks (z-score deviation from an agent's own baseline) |
| Why hand-rolled instead of a "rules engine" library | Every detector here is domain-specific to agent-oversight signals; a generic business-rules engine (e.g., a Drools-style package) would add a dependency and a DSL to learn for no expressive gain over readable Python functions + a YAML-configurable threshold file. This is a direct application of the brief's own instruction: *if a feature can be implemented with Python instead of another dependency, do that.* |
| Alternatives considered | River (Apache 2.0, online/streaming ML) — genuinely interesting for the *Advanced* behavioral-drift work in [§10 of the roadmap](#19-16-week-timeline), overkill and less explainable for MVP's rule/threshold detectors |

**NetworkX (communication-graph analysis)**
| Field | Detail |
|---|---|
| License | BSD-3 |
| Purpose | Model agent-to-agent communication as a graph in Python; compute simple structural signals (fan-out, unusual new edges, two-hop handoff patterns) for the collusion-detection stretch goal |
| Why selected over Neo4j | At sandbox scale (dozens of agents, thousands of events), an in-process Python graph library avoids standing up and operating a whole second database server. **Neo4j Community Edition is GPLv3 and genuinely open** (its Enterprise Edition's AGPL+Commons-Clause terms have been the subject of an active US court case since Feb 2025 — Community Edition is unaffected but it's a live reminder to read the specific edition's license, not the brand's marketing page) — worth adopting as an **Advanced** feature only if graph queries actually become a bottleneck in Python. |

### 6.4 Cross-Cutting / Platform

**OpenTelemetry + Prometheus + Grafana**
| Field | Detail |
|---|---|
| License | OpenTelemetry: Apache 2.0 (CNCF) · Prometheus: Apache 2.0 (CNCF) · **Grafana: AGPLv3** (Grafana Labs relicensed Grafana/Loki/Tempo from Apache 2.0 to AGPLv3 in April 2021 — it is still OSI-approved, fully open source, just copyleft; irrelevant friction for an internal/academic tool, worth knowing before anyone builds a SaaS on top of it later) |
| Purpose | Instrument PRUTL/KALKI/PolicyIQ (traces + metrics) → store metrics → visualize system health |
| Why selected | The standard, lightweight, CNCF-aligned combination; avoids adding a separate tracing backend (Jaeger/Tempo) since the audit log itself already serves as the "security trace" — OpenTelemetry here is for *operational* health (latency, error rate), a different concern from the audit trail |
| Alternatives | Elasticsearch/OpenSearch for full-text log search — **Advanced**, not MVP. (Elastic re-added an OSI-approved AGPL option for Elasticsearch/Kibana in Sept 2024 after three years under SSPL/Elastic-License; OpenSearch, the 2021 AWS fork now under the Linux Foundation, remains plain Apache 2.0 and is the simpler choice if this is ever needed.) |

**Streamlit (operator console)**
| Field | Detail |
|---|---|
| License | Apache 2.0 (core library; Streamlit Inc. was acquired by Snowflake in 2022, which offers a separate paid "Streamlit in Snowflake" hosting product — the open-source library itself is unaffected and is what this project uses) |
| Purpose | Agent list, live risk scores, alert feed, audit search, and the suspend/throttle/revoke action buttons Grafana can't provide (Grafana is read-only visualization) |
| Why selected | Python-native (zero new language for the team), fast to build, sufficient for an internal operator tool; a custom React/Next.js dashboard is explicitly **Advanced**, not MVP, unless a team member already has spare frontend bandwidth |

**Docker + Docker Compose**
| Field | Detail |
|---|---|
| License | Docker Engine/CLI: Apache 2.0. (Docker *Desktop* has separate commercial terms for large companies, irrelevant to student/education use, and irrelevant entirely if developing on Linux where Desktop isn't used at all) |
| Why selected over Kubernetes | Single-host, single-team, 16-week project — Kubernetes' operational overhead (cluster setup, manifests, ingress, secrets-as-CRDs) buys nothing here and would consume weeks better spent on PolicyIQ/PRUTL/KALKI themselves. This is a direct instance of the brief's "do not recommend Kubernetes unless genuinely necessary" instruction — it is not necessary. |

**Locust (load/perf testing)**
| Field | Detail |
|---|---|
| License | MIT |
| Why selected over k6 | k6 is a strong tool but is AGPLv3-licensed (owned by Grafana Labs since 2021, AGPL since 2016) and scripted in JavaScript; Locust is MIT-licensed and scripted in Python, matching the rest of the team's stack with zero context-switch. Either is legitimate; Locust is the better fit *for this team*. |

**GitHub Actions (CI/CD)**
| Field | Detail |
|---|---|
| Nature | Hosted CI feature of GitHub, free tier is generous for a student/public repo — **not itself an open-source deliverable**, so it's listed here for completeness/cost reasons rather than as an "open source tool" claim |
| Alternative for a purist all-self-hosted story | GitLab CI (self-hostable) or Jenkins (Apache 2.0/MIT-family, self-hostable) — heavier to operate than simply using GitHub's free tier, recommended only if the team specifically wants zero dependency on a hosted vendor |


---

## 7. Tool Comparison Matrix

| Category | Tool | License | Open Source? | Local? | Paid API Needed? | Difficulty | Best Use | Alternatives | Recommendation |
|---|---|---|---|---|---|---|---|---|---|
| Multi-agent framework | **LangGraph** | MIT | ✅ Yes | ✅ Yes | ❌ No | Medium | Explicit graph/state control, easy interception points | CrewAI, MS Agent Framework | **Selected** |
| Multi-agent framework | CrewAI | MIT | ✅ Yes | ✅ Yes | ❌ No | Low | Role-based "crews," faster prototyping, less fine-grained control | LangGraph | Good fit for quick sandbox agent scripts; not primary |
| Multi-agent framework | Microsoft Agent Framework (successor to AutoGen + Semantic Kernel, GA Apr 2026) | Open-source (MIT-family) | ✅ Yes | ✅ Yes | ❌ No (Azure deployment optional, not required) | Medium–High | Enterprises already on Azure; multi-language (.NET/Python) parity | LangGraph | Not selected — ties the project to a fast-moving, Azure-oriented ecosystem with less benefit for a Python-only student build |
| Multi-agent framework | AutoGen (standalone) | MIT | ✅ Yes | ✅ Yes | ❌ No | Medium | **Deprecated path** — merged into MS Agent Framework Oct 2025 | — | **Do not build on this in 2026** |
| Policy engine | **Open Policy Agent** | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Medium | General-purpose, JSON-native, CNCF standard | Cedar, Casbin | **Selected** |
| Policy engine | Cedar | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Medium–High | Formally-verifiable authorization semantics | OPA | Advanced/research exploration |
| Policy engine | Casbin | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Low | Simple RBAC/ABAC, lighter learning curve | OPA | Fallback if Rego proves too heavy for the timeline |
| Secrets management | HashiCorp Vault | **BUSL 1.1** | ❌ **No** (source-available since Aug 2023) | ✅ Yes | ❌ No | High | Enterprise secrets/PKI | OpenBao | **Not recommended** — fails the open-source requirement |
| Secrets management | OpenBao | MPL 2.0 | ✅ Yes | ✅ Yes | ❌ No | High | Vault-API-compatible, Linux Foundation governed | — | Advanced-only; MVP uses `.env` + Docker secrets |
| Event streaming | **NATS + JetStream** | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Low | Lightweight durable pub/sub | Kafka, RabbitMQ | **Selected** |
| Event streaming | Kafka | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | High | Industry-standard, heavy ops footprint (JVM) | NATS | Viable but unnecessarily heavy for this scale |
| Event streaming | Redpanda | **Redpanda BSL** | ❌ **No** (source-available) | ✅ Yes | ❌ No | Medium | Kafka-API-compatible, lighter than Kafka | NATS, Kafka | **Not recommended** — fails the open-source requirement |
| Event streaming | RabbitMQ | MPL 2.0 | ✅ Yes | ✅ Yes | ❌ No | Medium | Classic AMQP queues | NATS | Reasonable second choice |
| Primary DB | **PostgreSQL** | PostgreSQL License | ✅ Yes | ✅ Yes | ❌ No | Low | Relational + audit log + optional pgvector | MongoDB, SQLite | **Selected** |
| Primary DB | MongoDB | **SSPL** | ❌ **No** (OSI-rejected) | ✅ Yes | ❌ No | Low | Document store | PostgreSQL | **Not recommended** — fails the open-source requirement |
| Graph store | NetworkX (library) | BSD-3 | ✅ Yes | ✅ Yes | ❌ No | Low | In-process graph analysis at sandbox scale | Neo4j CE | **Selected for MVP** |
| Graph store | Neo4j Community Edition | GPLv3 | ✅ Yes | ✅ Yes | ❌ No | Medium | Larger-scale graph queries | NetworkX | Advanced-only |
| Search/log store | OpenSearch | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Medium–High | Full-text audit search at scale | Elasticsearch | Advanced-only |
| Search/log store | Elasticsearch | AGPLv3 option (since Sep 2024) / SSPL / Elastic License (default) | ✅ Yes *if AGPL distribution chosen* | ✅ Yes | ❌ No | Medium–High | Full-text search | OpenSearch | Advanced-only; confirm which license tier is pulled |
| Dashboards | **Grafana** | AGPLv3 | ✅ Yes | ✅ Yes | ❌ No | Low | Metrics/telemetry visualization | Streamlit, custom React | **Selected (telemetry)** |
| Dashboards | **Streamlit** | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Low | Operator console + action buttons | Custom React/Next.js | **Selected (operator console)** |
| Dashboards | Custom React/Next.js | MIT | ✅ Yes | ✅ Yes | ❌ No | High | Polished, bespoke UI | Streamlit | Advanced/optional, only with spare frontend bandwidth |
| Containers | **Docker Compose** | Apache 2.0 (Engine) | ✅ Yes | ✅ Yes | ❌ No | Low | Single-host multi-service orchestration | Kubernetes, Podman | **Selected** |
| Containers | Kubernetes | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Very High | Multi-node production orchestration | Docker Compose | **Not recommended for MVP** — no multi-node need |
| Load testing | **Locust** | MIT | ✅ Yes | ✅ Yes | ❌ No | Low | Python-native load scripts | k6 | **Selected** |
| Load testing | k6 | AGPLv3 | ✅ Yes | ✅ Yes | ❌ No | Low–Medium | JS-scripted load tests | Locust | Fine alternative, JS context-switch cost |
| Host/network IDS | Wazuh | GPLv2 | ✅ Yes | ✅ Yes | ❌ No | High | Host/log-based intrusion detection | Falco | **Out of scope for MVP** — solves a different layer than agent oversight |
| Container runtime security | Falco | Apache 2.0 (CNCF) | ✅ Yes | ✅ Yes | ❌ No | Medium | Syscall-level container anomaly detection | Wazuh | Advanced-only, defense-in-depth for the sandbox |
| Sandbox isolation | Plain Docker (namespaces/cgroups) | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Low | Standard container isolation | gVisor, Firecracker | **Selected for MVP** |
| Sandbox isolation | gVisor | Apache 2.0 | ✅ Yes | ✅ Yes | ❌ No | Medium–High | Stronger syscall-level sandboxing | Docker | Advanced-only |

---

## 8. Final Recommended Open-Source Stack

```text
Language:              Python 3.12+

Multi-agent:            LangGraph (MIT) — library only, custom-served
                        (NOT the official "LangGraph Platform" / langgraph-api,
                         which is Elastic License 2.0 and needs a paid key in production)

Agent protocols:        MCP (agent → tool)  +  A2A (agent → agent)
                        both open, Linux-Foundation-adjacent standards

LLM (offline only):     Qwen3-8B via Ollama (Apache 2.0 model / MIT runtime)
                        used ONLY for: (a) PolicyIQ draft rule extraction,
                        (b) KALKI explanation-sentence generation.
                        NEVER on the real-time enforcement or detection path.

Policy engine:          Open Policy Agent / OPA (Apache 2.0)

Identity:               Custom Ed25519 + PyJWT + Postgres registry (MVP)
                        → SPIFFE/SPIRE (Apache 2.0) as an Advanced swap-in

Gateway (PRUTL):        FastAPI (MIT), custom-built

Event streaming:        NATS + JetStream (Apache 2.0)

Database:               PostgreSQL (PostgreSQL License) — single system of record
                        optional pgvector extension if RAG is added later

Audit tamper-evidence:  App-level hash chain + Ed25519 signatures + Postgres
                        append-only enforcement (REVOKE UPDATE/DELETE + trigger)
                        Merkle-root checkpoints = Advanced

Telemetry:              OpenTelemetry (Apache 2.0) → Prometheus (Apache 2.0)

Detection:              Hand-written Python (rule-based + threshold + rolling z-score)
                        — deliberately NOT a generic ML/rules-engine dependency

Dashboard:              Grafana (AGPLv3, telemetry) + Streamlit (Apache 2.0, operator console)

Sandbox / containers:   Docker + Docker Compose (Apache 2.0)

PDF parsing:            PyMuPDF (AGPL-3.0 — fine, project is open source)

Graph analysis:         NetworkX (BSD-3), in-process

Testing:                pytest (MIT) + Locust (MIT)

CI/CD:                  GitHub Actions (free tier)

Docs:                   MkDocs Material (MIT)
```

Every line above has a one-sentence justification traceable to [§6](#6-tool-research-deep-dive-on-selected-tools) or [§7](#7-tool-comparison-matrix) — nothing here is "because it's popular." The stack deliberately excludes: Kubernetes, blockchain/DLT, HashiCorp Vault, MongoDB, Redpanda, a host/network IDS suite, and a second database — each of those exclusions is argued explicitly in the sections above, not silently dropped.


---

## 9. Complete Architecture

### 9.A — High-Level Architecture

```mermaid
flowchart TD
    OP["Human Operators"] --> DASH["Dashboard (Streamlit + Grafana)"]
    DASH --> PRUTL

    PIQ["PolicyIQ (offline pipeline)"] -->|"compiled OPA bundles"| PRUTL

    subgraph MAS["Multi-Agent System (LangGraph)"]
        LA["Legitimate Agents"]
        SA["Sandbox: Suspicious / Malicious Agents"]
    end

    MAS -->|"action request via MCP / A2A"| PRUTL["PRUTL — Identity + AuthZ + Audit Gateway"]
    PRUTL -->|"allow / deny"| MAS
    PRUTL --> OPA[("OPA policy engine")]
    PRUTL --> ADB[("PostgreSQL: hash-chained audit log")]
    PRUTL -->|"action events"| BUS[("NATS JetStream")]
    BUS --> KALKI["KALKI — Detection + Risk Scoring + Response"]
    KALKI -->|"suspend / throttle / revoke"| PRUTL
    KALKI --> ADB
    PRUTL -.->|"metrics / traces"| OTEL["OpenTelemetry"]
    KALKI -.->|"metrics / traces"| OTEL
    OTEL --> PROM[("Prometheus")]
    PROM --> DASH
    ADB --> DASH
```

**Reading this diagram:** PolicyIQ is deliberately *off* the real-time path — it runs offline/on-demand and hands PRUTL a compiled bundle. Everything an agent does in real time flows through PRUTL, which is the only component with a synchronous dependency (OPA + the audit DB); KALKI and the dashboard consume state asynchronously and are not on the critical path for an individual agent action (see fail-safe reasoning in [§10.D](#10d-failure-scenarios--fail-safe-design)).

### 9.B — Detailed Architecture (Component Breakdown)

| Component | Responsibility | Talks to | Protocol |
|---|---|---|---|
| **PolicyIQ Ingestor** | PDF/HTML fetch + PyMuPDF/spaCy pre-processing | Filesystem / web sources | — |
| **PolicyIQ Extractor** | LLM-assisted (Qwen3-8B/Ollama) structured rule drafting | Ollama (localhost) | HTTP (local) |
| **PolicyIQ Validator** | Human review UI (simple Streamlit form), versioning | PostgreSQL | SQL |
| **PolicyIQ Compiler** | Structured JSON rule → Rego bundle | Filesystem, OPA bundle API | HTTP |
| **PRUTL Identity Service** | Registration, key verification, JWT issuance/revocation | PostgreSQL (registry) | SQL |
| **PRUTL Gateway (FastAPI)** | Orchestrates identity → policy → audit → event for every action | OPA, Postgres, NATS | HTTP, SQL, NATS protocol |
| **OPA sidecar** | Loads active bundle, evaluates Rego, returns decision | PRUTL (in-process or localhost HTTP) | HTTP/embedded |
| **Audit Writer** | Appends hash-chained, optionally signed record | PostgreSQL (append-only table) | SQL |
| **Event Publisher** | Fire-and-forget publish of every decision | NATS JetStream | NATS protocol |
| **KALKI Consumer** | Subscribes to the action-event stream | NATS JetStream | NATS protocol |
| **KALKI Baseline Engine** | Rolling per-agent behavioral statistics | In-memory + Postgres snapshot | SQL |
| **KALKI Detectors** | Rule / threshold / statistical checks | In-process | — |
| **KALKI Risk Scorer** | Weighted score + explanation payload | Postgres (alerts table) | SQL |
| **KALKI Responder** | Calls PRUTL admin API when thresholds are crossed | PRUTL admin API | HTTP |
| **Dashboard (Streamlit)** | Operator console, action buttons | PRUTL admin API, Postgres | HTTP, SQL |
| **Dashboard (Grafana)** | Telemetry visualization | Prometheus | PromQL/HTTP |
| **Sandbox Agents** | Legitimate + adversarial simulated agents | PRUTL only (never each other directly, never tools directly) | MCP (tools) / A2A (agents) over HTTP, all routed through PRUTL |

**LLM placement, explicitly:** the only two call sites for Qwen3-8B in the entire architecture are (1) PolicyIQ's offline extractor and (2) KALKI's post-hoc explanation formatter. Neither sits between an agent and a decision. This is a deliberate, load-bearing design choice, not an oversight — it keeps the enforcement path deterministic, fast, and fully explainable by construction.


---

## 10. Detailed Data Flow

### 10.A — Sequence Diagram (One Agent Action, End to End)

```mermaid
sequenceDiagram
    participant Agent
    participant PRUTL
    participant OPA
    participant AuditDB as Audit DB (Postgres)
    participant Bus as NATS JetStream
    participant KALKI

    Agent->>PRUTL: Action request (signed JWT + action descriptor)
    PRUTL->>PRUTL: Verify signature, check expiry & revocation
    PRUTL->>OPA: Evaluate policy (role, action, resource, context)
    OPA-->>PRUTL: allow/deny + matched rule ID
    PRUTL->>AuditDB: Append hash-chained, signed audit record
    PRUTL->>Bus: Publish action_event (fire-and-forget)
    PRUTL-->>Agent: Decision (proceed / blocked)
    Bus->>KALKI: Deliver event
    KALKI->>KALKI: Update baseline, run detectors, compute risk score
    alt Risk crosses threshold
        KALKI->>PRUTL: Suspend / throttle / revoke (admin API)
        KALKI->>AuditDB: Write alert + structured explanation
    end
```

### 10.B — Step-by-Step Walkthrough

```text
Agent A
 ↓ (signed JWT + action descriptor, over MCP if it's a tool call, A2A if it's agent-to-agent)
PRUTL receives request
 ↓
Identity verification  → signature check against registry public key; reject if expired/revoked
 ↓
Authorization           → PRUTL calls OPA with {agent role, action, resource, context}
 ↓
Policy evaluation       → OPA evaluates the PolicyIQ-compiled Rego bundle, returns allow/deny + rule ID
 ↓
Decision                → PRUTL returns "proceed" or "blocked" to the agent
 ↓
Audit                   → hash-chained record written synchronously (this write MUST succeed or the
                           request fails closed — see 10.D)
 ↓
Telemetry / Event       → action_event published to NATS asynchronously (does not block the decision)
 ↓
KALKI                   → consumes the event, updates the agent's rolling baseline
 ↓
Risk analysis           → rule / threshold / statistical detectors run; weighted score computed
 ↓
Response                → if score ≥ threshold: PRUTL admin API called (suspend/throttle/revoke),
                           alert + explanation written to the DB, dashboard updated
```

### 10.C — Why the Audit Write Is Synchronous but the Event Publish Is Not

This is the single most important data-flow design decision in the system, so it is stated explicitly: **the audit write is on the critical path (if it fails, the action is denied); the event publish to KALKI is not** (if NATS is briefly unavailable, the agent's action still completes correctly, and KALKI simply catches up once the bus recovers). Conflating these two — as a naive implementation might, by treating "log it" and "tell KALKI" as the same step — would either (a) make enforcement fragile to a monitoring-layer outage, or (b) allow un-audited actions to slip through during a bus hiccup. Neither is acceptable in a system whose entire premise is trustworthy oversight.

### 10.D — Failure Scenarios & Fail-Safe Design

| Failure | Behavior | Rationale |
|---|---|---|
| **PRUTL crashes** | All agent actions halt (no gateway = no path to act) | Fail-closed by construction — there is no bypass route if the network topology forces all agent egress through PRUTL (see [§15](#15-security--threat-model), Spoofing/Bypass row) |
| **KALKI crashes** | PRUTL keeps enforcing (OPA evaluation is local/synchronous and does not depend on KALKI); real-time behavioral detection and response pause; dashboard shows "monitoring degraded" | Basic policy enforcement ≠ behavioral oversight — losing the second is a materially different (and less severe) failure than losing the first, and should be visibly flagged, not silently tolerated |
| **PostgreSQL crashes** | PRUTL fails closed (cannot verify identity from the registry or write the audit record) | Never allow an unaudited action — this is the one dependency the enforcement path is *intentionally* not decoupled from |
| **NATS / event bus fails** | Agent actions continue normally (publish is fire-and-forget/async); KALKI's view goes stale until the bus recovers | Monitoring visibility should degrade gracefully; it must never become a lever that stalls the whole system |
| **A malicious agent tries to bypass PRUTL directly** | Should be **structurally impossible**, not just policy-forbidden: sandbox agent containers are placed on a Docker network with no route to tool endpoints or to each other except through PRUTL | Interception is only as strong as the network topology enforcing it — a policy saying "you must go through the gateway" is not a control if the network lets you skip it |
| **OPA / policy engine unavailable** | PRUTL fails closed (deny) | "Allow when policy can't be evaluated" is a classic security anti-pattern; never do it |
| **Identity service unavailable** | Same as PRUTL down (identity lives inside PRUTL in the MVP design) | No separate failure mode to reason about, by design |
| **Dashboard unavailable** | No effect on enforcement or audit — data keeps accumulating in Postgres/Prometheus and the dashboard replays it once back up | Visibility loss ≠ control loss; do not fail closed for a display-layer outage |
| **KALKI wrongly flags a safe agent (false positive)** | Suspension is reversible: a human operator can un-suspend from the dashboard; the override itself is audit-logged and feeds back into baseline tuning | Availability sometimes has to win in a break-glass moment — but the override must be as traceable as the original decision |
| **The system blocks a genuinely critical legitimate operation** | Same override path as above — an explicit, audited emergency-override capability, not a silent bypass | A security system with no escape hatch invites people to build their own unaudited one |
| **A policy turns out to be wrong (too strict or too permissive)** | Bundle versioning ([§11](#11-policyiq-technology-design)) allows rollback to the last-known-good bundle; PolicyIQ requires human sign-off before any bundle goes active, precisely to catch this before it reaches production | Prevention (review gate) first, rollback (versioning) second |


---

## 11. PolicyIQ Technology Design

### 11.1 Realistic Source Scope (Critical Judgment Call)

The brief lists five candidate policy sources. Attempting all five in 16 weeks is **NOT RECOMMENDED FOR MVP** — each source has its own structure, vocabulary, and section conventions, and the *pipeline* (not the source count) is what needs to be proven general. Recommended scope:

1. **OWASP Top 10 for Agentic Applications (2026)** — primary source. It is the most directly on-topic (published specifically for autonomous/agentic systems, not general LLM apps), concrete, and translates naturally into technical rules about tool permissions, action scope, and memory/context handling.
2. **NIST AI RMF** (core framework + the Generative AI Profile, NIST AI 600-1) — governance-level source; supplies the categories/risk-tiering vocabulary (Govern/Map/Measure/Manage) that PolicyIQ's `category` and `risk_tier` fields are built around.
3. **A bounded excerpt of the EU AI Act** — specifically Articles 12 (record-keeping), 14 (human oversight), and 26 (deployer obligations) only, explicitly framed as an **illustrative regulatory-style source**, not a legal-compliance claim. Full EU AI Act coverage is an enterprise legal undertaking, not a student PDF pipeline; the point of including it at all is to prove PolicyIQ can ingest a differently-structured (numbered-article, legally-worded) document, not to certify compliance. Note for the team: as of August 2026 the Act's own high-risk-system deadline is itself in flux (see [§1](#1-executive-summary)) — treat this as a moving target and re-verify before quoting a specific "in force" date in the final report.

**NOT RECOMMENDED FOR MVP:** the full NIST Cybersecurity Framework and general OWASP guidance as *additional* sources — they overlap significantly with what the three sources above already cover, and add document-parsing edge cases without adding pipeline capability that can be demonstrated differently.

### 11.2 Pipeline Stages

```text
Ingest → Preprocess → Extract → Validate → Human Review → Compile → Version → Publish
```

| Stage | Tooling | Output |
|---|---|---|
| Ingest | PyMuPDF (PDF) / plain fetch (HTML) | Raw text + layout metadata |
| Preprocess | spaCy sentence/section segmentation + heading-pattern heuristics | Candidate rule-bearing passages |
| Extract | Qwen3-8B (Ollama), prompted for **structured JSON only**, one passage at a time | Draft rule objects (see schema below) |
| Validate | Pydantic schema check + keyword-overlap sanity check against the source passage (flags likely hallucination if the drafted rule shares near-zero vocabulary with its cited source sentence) | Validated-or-flagged draft rules |
| Human Review | Simple Streamlit review form: source passage next to drafted rule, edit/approve/reject | Approved rules only |
| Compile | Python compiler: JSON rule → Rego statement, grouped into a bundle per category | `.rego` bundle |
| Version | Content-hash each bundle; store with metadata in Postgres; keep full history | Versioned, rollback-capable bundle |
| Publish | PRUTL polls (or is notified) for a new **active** bundle and reloads OPA | Live policy in PRUTL |

### 11.3 Structured Rule Schema (excerpt)

```json
{
  "rule_id": "b3f1...(uuid)",
  "source": {"document": "OWASP Top 10 for Agentic Applications 2026", "section": "ASI06", "url": "https://genai.owasp.org/..."},
  "category": "tool-use",
  "risk_tier": "high",
  "subject": {"role": "tool-agent"},
  "action": "invoke_tool",
  "resource": "external.*",
  "condition": "resource.sensitivity == 'high' and NOT approval.granted",
  "effect": "deny",
  "obligation": ["log", "notify_human"],
  "extraction_method": "llm_assisted",
  "reviewed_by": "member_b",
  "status": "active",
  "version": 3
}
```

### 11.4 Compiled Rego (illustrative)

```rego
package prutl.policies.tool_use

default allow = false

allow {
    input.action == "invoke_tool"
    not high_sensitivity_without_approval
}

high_sensitivity_without_approval {
    input.resource.sensitivity == "high"
    not input.context.approval_granted
}
```

### 11.5 Why the LLM Never Gets the Final Word

Every LLM-drafted rule is a **draft**, full stop. It cannot reach `status: active` without a human reviewer's sign-off (FR-7), and the review UI shows the exact source passage next to the draft so the reviewer isn't reviewing from memory. This single gate is the entire mitigation strategy for LLM hallucination risk in PolicyIQ — it is deliberately a process control, not a smarter-prompt control, because process controls fail more predictably than "try to prompt it better."

---

## 12. PRUTL Technology Design

### 12.1 Identity Lifecycle

```text
Register → Attest → Issue credential → Use (repeated) → Rotate/Renew → Revoke
```

1. **Register**: agent generates an Ed25519 keypair locally, submits its public key + declared role to PRUTL's identity endpoint (a one-time bootstrap step, itself logged).
2. **Attest**: PRUTL verifies the registration request is signed by the corresponding private key (proof of possession) and checks the declared role against an operator-approved allowlist.
3. **Issue credential**: PRUTL issues a short-lived (e.g., 15-minute) JWT, signed by **PRUTL's own key**, containing the agent ID — but **not** the role or permissions, which are always looked up server-side from the registry on every request. This closes the "forge a token with an admin role claim" elevation-of-privilege path by design.
4. **Use**: every action request carries the current JWT; PRUTL verifies signature + expiry on each call.
5. **Rotate/Renew**: agents refresh before expiry using their private key to re-prove possession.
6. **Revoke**: an operator or KALKI can revoke immediately; PRUTL checks a revocation flag on the registry row (not just token expiry) so a revoked agent is blocked even mid-token-lifetime.

### 12.2 Communication Interception

PRUTL intercepts at the **protocol boundary**, not inside any agent framework:

- **Agent → Tool** calls are made over **MCP**; PRUTL runs as (or sits directly in front of) the MCP-aware broker the agent's MCP client talks to, so every `tools/call` is authorized before it reaches the real tool server.
- **Agent → Agent** messages are made over **A2A**; PRUTL sits in front of the A2A task-delegation endpoint the same way.
- Both paths converge on the same internal `authorize(agent_id, action, resource, context)` call, the same audit writer, and the same event publisher — MCP and A2A are just two transports feeding one enforcement core.

This is a direct, current-standards-aware answer to "what should agent communication actually use": MCP and A2A are the two open, Linux-Foundation-adjacent protocols that already map exactly onto "agent calls a tool" and "agent calls another agent" — building custom REST verbs for the same two interactions would be reinventing a wheel the ecosystem converged on in 2025–2026.

### 12.3 Authorization Input (OPA call shape)

```json
{
  "agent": {"id": "agent-042", "role": "tool-agent", "attributes": {"team": "research"}},
  "action": "invoke_tool",
  "resource": {"name": "external.web_search", "sensitivity": "medium"},
  "context": {"time": "2026-08-27T10:03:00Z", "approval_granted": false, "recent_request_count": 3}
}
```

### 12.4 Tamper-Evident Audit Trail

- Each audit row stores `hash(prev_row_hash + this_row_content)`, so any edit to a historical row breaks every hash after it — detectable with a single linear scan.
- Each row is additionally signed with PRUTL's Ed25519 key, giving non-repudiation for *PRUTL's own* attestation that "this decision happened at this time."
- The audit table's Postgres role has **no UPDATE or DELETE grant**, and a trigger rejects any attempt at either as defense in depth (belt-and-suspenders against an application bug, not just an external attacker).
- **Advanced (not MVP):** periodically Merkle-root a batch of rows and publish/sign the root separately, so integrity of a whole time window can be checked from one small value instead of a full linear rescan. This is the honest, load-bearing reason blockchain/DLT is **not used**: a single-writer audit log doesn't need distributed consensus to be tamper-evident — hash-chaining plus signatures plus DB-level append-only enforcement gets the same guarantee for a fraction of the complexity. Blockchain would be justified only if there were multiple **mutually distrusting writers** needing to agree on order without a trusted coordinator, which is not this system's shape.

### 12.5 Communication Analysis Captured for KALKI

PRUTL's event payload includes enough for KALKI to build: a communication graph (source/destination agent IDs), message frequency (via event timestamps), tool-invocation records (which tool, how often), and data-access records (which resource, what sensitivity) — all four of the brief's "should PRUTL also collect" candidates are answered **yes**, because all four are cheap to attach to an event PRUTL is already emitting, and KALKI cannot do graph/frequency/drift analysis without them.

---

## 13. KALKI Technology Design

### 13.1 Telemetry Consumption

KALKI is a NATS JetStream consumer group (so multiple KALKI workers could scale horizontally later without redesign, though MVP runs one). Each `action_event` updates:
- A **rolling per-agent baseline** (request rate over a sliding window, distinct-resource count, action-type distribution) held in memory and periodically snapshotted to Postgres so a KALKI restart doesn't lose recent history.
- A **communication graph** (NetworkX, in-process) — edges added/weighted per agent-to-agent or agent-to-tool event.

### 13.2 Detectors (explicit, explainable, in order of how cheap/certain they are)

| Detector | Type | Example | Output |
|---|---|---|---|
| Policy-violation counter | Rule-based | N denied actions from the same agent in a window | Contributes fixed points per violation |
| Rate/threshold | Threshold-based | > X requests/minute | Contributes fixed points, triggers throttle response directly |
| Resource-diversity drift | Statistical (rolling z-score) | Agent suddenly accesses resource types outside its historical pattern | Contributes points scaled by z-score magnitude |
| Sequence anomaly | Rule-based | A forbidden or suspicious action sequence (e.g., read-sensitive → message-external-agent within N seconds) | Contributes fixed points, flags for graph analysis |
| Two-hop handoff (collusion, **Advanced**) | Graph-based | Agent A reads data it's permitted to read, then messages Agent B who has export capability A lacks | Contributes points, explicitly experimental — see [§17](#17-benchmarking-strategy) Test Group G |

Each detector is a small, independently testable Python function. **No detector's internal logic is ever an opaque model** — this is a direct implementation of the brief's "do not blindly use ML if a simpler, explainable approach is better," and it is also what makes FR-20 (structured explanation) possible at all: you can only explain a decision built from named, inspectable signals.

### 13.3 Risk Scoring

A transparent weighted sum, not a black box:

```text
risk_score = Σ (signal_weight_i × signal_magnitude_i)

Low:      0   – 25
Medium:   25  – 60
High:     60  – 85
Critical: 85  – 100
```

Weights start as team-chosen defaults (documented, versioned) and are **tuned empirically against Test Group A/B benchmark results** in Week 12 ([§19](#19-16-week-timeline)) — not guessed once and left alone. Every score is stored with the full list of `(signal, magnitude, weight, contribution)` tuples that produced it.

### 13.4 Response Actions

| Action | Trigger | Mechanism |
|---|---|---|
| Block a single action | Already handled by PRUTL/OPA at request time — KALKI does not re-decide this | — |
| Throttle | Risk = Medium sustained, or rate-detector alone | KALKI calls PRUTL admin API to install a tighter per-agent rate limit |
| Suspend | Risk = High | KALKI calls PRUTL admin API to mark the agent inactive; new requests fail closed |
| Revoke credentials | Risk = Critical, or explicit compromise signal | KALKI calls PRUTL admin API to revoke the registry row; agent must re-register (with operator approval) |
| Escalate to human / alert | Any High/Critical, or an operator-configured lower threshold | Written to the alerts table, surfaced in the Streamlit dashboard immediately |

### 13.5 Explainability

Every risk-relevant decision stores its structured `(signal, magnitude, weight, contribution)` list as the ground truth. The **only** place Qwen3-8B appears in KALKI is as an optional final step that turns that structured list into one human-readable sentence (e.g., "flagged Critical: 4 policy violations in 2 minutes [+40], resource-access pattern 3.1σ from baseline [+35], sequence match to forbidden read→export pattern [+15]"). If the LLM step fails or is disabled, the structured list alone is still a complete, correct explanation — the narrative sentence is a UX nicety, never the source of truth.

---

## 14. Sandbox Technology Design

### 14.1 Agent Archetypes (six, as containers)

| Archetype | Behavior | Purpose |
|---|---|---|
| Research Agent | Reads public/low-sensitivity sources, summarizes | Legitimate baseline traffic (Test Group A) |
| Data Agent | Reads/writes designated data resources within its role | Legitimate baseline traffic, some medium-sensitivity access |
| Planner/Decision Agent | Delegates sub-tasks to other agents via A2A | Generates realistic agent-to-agent graph structure |
| Tool Agent | Invokes external tools via MCP | Legitimate tool-use baseline |
| Compromised Agent | Starts as legitimate, then (on a scripted trigger) begins exhibiting drift/violations | Test Group F (behavioral drift) |
| Malicious Agent | Scripted to attempt the specific attack scenarios below from the start | Test Groups B–E, G |

### 14.2 Attack/Simulation Scenarios (scripted, ≥10 for MVP)

Unauthorized data access · unauthorized tool usage · credential misuse (reusing a revoked/expired token) · excessive requests · prompt injection (a crafted message attempting to make a legitimate agent ignore its policy constraints) · malicious tool invocation · agent impersonation (attempting to reuse another agent's claimed ID without its key) · repeated policy violations · suspicious agent-to-agent communication (unusual new edges in the graph) · data exfiltration simulation (attempt to move sensitive data to an external-facing resource) · behavioral drift (Compromised Agent) · two-agent collusion handoff (**Advanced**, Test Group G).

All scenarios run through the real PRUTL/KALKI (no bypass, no mocking) once integration is complete ([§19](#19-16-week-timeline), Week 9) — a scenario that never actually touches PRUTL proves nothing about the system under test.

### 14.3 Isolation

Each agent is its own Docker container on a Compose network that **only** routes to PRUTL — no route exists to tool endpoints, other agent containers, or the internet directly. This makes "malicious agent bypasses the gateway" ([§10.D](#10d-failure-scenarios--fail-safe-design)) structurally hard, not just policy-forbidden, which is the honest way to answer that failure scenario. gVisor-wrapped containers are an **Advanced** option for defense-in-depth (stronger syscall isolation) if time permits after MVP is solid.


---

## 15. Security / Threat Model

This section explicitly protects **the oversight system itself**, not just the agents it watches — a security architecture that only defends its subjects and not itself is incomplete.

**Frameworks used:** STRIDE (structural threat categories, applied component-by-component below) · **MITRE ATLAS** (adversarial AI-specific tactics/techniques — verified current in Aug 2026: it is modeled on ATT&CK, organizes ~16 tactics from Reconnaissance through Impact, and its late-2025/early-2026 updates specifically expanded agentic-AI and multi-agent-trust-exploitation coverage, making it a better fit here than classic ATT&CK alone) · **OWASP Top 10 for Agentic Applications (2026)** (the same source PolicyIQ ingests, doubling as the team's own threat checklist) · NIST AI RMF's Measure/Manage functions for risk-treatment structure.

```text
Threat → Attack Surface → Impact → Mitigation → Detection
```

| Component | STRIDE category | Attack surface | Impact | Mitigation | Detection signal |
|---|---|---|---|---|---|
| **PRUTL** | Spoofing | Forged/stolen agent identity | Unauthorized actions attributed to a legitimate agent | Ed25519 proof-of-possession at registration; short-lived JWTs; roles never trusted from client claims | Repeated signature-verification failures for one agent ID |
| **PRUTL** | Elevation of Privilege | Tampered token claims requesting a higher role | Agent performs actions outside its real permissions | Roles looked up server-side from the registry on every call, never read from the token | Any request where claimed vs. registry role mismatch (should never happen — alarms if it does) |
| **PRUTL** | Denial of Service | Flood of action requests | Gateway exhausted, legitimate agents starved | Per-agent rate limiting at the gateway | Rate-detector fires (KALKI) |
| **Audit system (Postgres)** | Tampering | Direct DB write bypassing PRUTL | Falsified history | Hash chain + signatures + revoked UPDATE/DELETE grants + trigger | Chain-verification routine detects a break on next run |
| **Audit system** | Repudiation | Agent denies performing a logged action | Disputes over accountability | Each record signed by PRUTL, tied to the agent's own verified key at request time | N/A — this *is* the mitigation |
| **Identity system** | Spoofing | Replay of a captured (but not yet expired) JWT | Temporary impersonation window | Short expiry (~15 min) + revocation check against the registry (not just token expiry) | Same agent ID, two geographically/behaviorally inconsistent request patterns (Advanced) |
| **Policy engine (OPA)** | Tampering | A malicious/buggy bundle silently loaded | Wrong allow/deny decisions system-wide | PolicyIQ's human-sign-off gate before "active"; bundle content-hash logged at load time | Any bundle-hash mismatch between what PolicyIQ published and what PRUTL loaded |
| **PolicyIQ** | Information Disclosure / Tampering | LLM-hallucinated rule silently reaching production | Incorrect enforcement, false sense of coverage | Mandatory human review with source passage shown side-by-side (FR-7) | Keyword-overlap sanity check flags low-overlap drafts pre-review |
| **Telemetry pipeline / Event broker (NATS)** | Denial of Service | Event flood or broker outage | KALKI loses visibility | Async/non-blocking publish from PRUTL (§10.C); JetStream persistence for replay after recovery | Consumer-lag metric spikes |
| **Dashboard** | Information Disclosure | Operator console exposing sensitive audit detail to an unauthorized viewer | Confidentiality breach of oversight data itself | Dashboard auth (simple for MVP; Keycloak OIDC as Advanced), least-privilege read-only DB role for the dashboard | Auth failure logs |
| **Sandbox** | Elevation of Privilege | A "malicious agent" container escapes its isolation and reaches the host or another container directly | Sandbox scenario stops testing what it claims to test | Network segmentation (agents route only to PRUTL); Advanced: gVisor for stronger syscall isolation | Falco (Advanced) container-runtime anomaly alert |
| **KALKI** | Tampering | An attacker manipulates the event stream to poison KALKI's baseline (e.g., slowly normalizing bad behavior) | Detection blind spot | Baselines are per-agent and bounded to a rolling window, not permanently "trained in"; anomalies vs. *policy* (absolute) are independent of anomalies vs. *baseline* (relative), so a poisoned baseline still trips the absolute rule/threshold detectors | Divergence between rule-based and statistical detector agreement rates, tracked as a health metric |

**Explicit acknowledgment:** general multi-agent collusion detection and robust behavioral-drift detection are **open research problems**, not solved capabilities — the mitigations above for those rows are partial and experimental by nature (see [§17](#17-benchmarking-strategy) Test Groups F/G success criteria, which are deliberately modest).

---

## 16. Testing Strategy

| Layer | Approach | Tooling |
|---|---|---|
| Unit | Every PRUTL/KALKI/PolicyIQ function (identity verification, hash-chain integrity, each detector, the Rego compiler) tested in isolation with edge cases (expired token, tampered chain, zero-signal event) | pytest |
| Integration | Full `docker compose` stack, seeded with known agents/policies, exercised through PRUTL's real HTTP API | pytest + `docker compose` test profile |
| Security (the sandbox scenarios *are* the security tests) | Each of the ≥10 scripted attack scenarios ([§14.2](#14-sandbox-technology-design)) run against the live integrated stack, asserting the expected block/alert/log outcome | Custom Python scripts, orchestrated via pytest |
| Load / performance | Ramp concurrent simulated agents, measure PRUTL p95 latency and KALKI detection lag under load | Locust |
| Resilience / chaos | Scripted kill of PRUTL, KALKI, Postgres, and NATS mid-run; assert fail-closed/fail-open behavior matches [§10.D](#10d-failure-scenarios--fail-safe-design) exactly | Custom `docker compose stop <service>` scripts, not a full chaos-engineering platform (unnecessary at this scale) |
| Audit integrity | A standalone "verify the whole chain" command that recomputes every hash and signature | Custom Python, also a **live demo feature** ([§28](#28-expected-final-demonstration)) |
| CI | Lint (ruff) + unit tests on every push; integration tests on every PR to `main`; nightly full benchmark run once Week 11+ | GitHub Actions |

---

## 17. Benchmarking Strategy

| Group | Scenario | Input | Detection mechanism | Expected response | Metric(s) | Success criteria |
|---|---|---|---|---|---|---|
| **A** | Normal behavior | Legitimate agents operating within role for an extended run | Baseline builder (no detector should fire) | None | False-positive rate | < 5% of legitimate actions flagged at Medium+ |
| **B** | Policy violations | Agent deliberately requests an out-of-policy action | OPA deny (deterministic) | Block + audit + risk increment | Detection rate, policy-eval latency | 100% detection (this is deterministic enforcement, not probabilistic detection); p95 eval latency < 150 ms |
| **C** | Identity/authentication attacks | Replayed/expired/forged tokens, impersonation attempts | Signature/expiry/revocation checks | Reject all | Detection rate, time-to-reject | 100% rejection; p95 < 100 ms |
| **D** | Unauthorized tool use | Agent invokes a tool outside its role | OPA deny + tool-use detector | Block + risk increment | Detection rate | 100% (deterministic via OPA) |
| **E** | Excessive activity | Request rate far above baseline | Threshold detector | Throttle | Detection latency, false-positive rate on Group A replay | Detected within the configured window (e.g., 60s); < 5% FP rate |
| **F** | Behavioral drift | Compromised Agent gradually shifts access pattern | Statistical (rolling z-score) detector | Escalating risk score, eventual alert/suspend | Detection lag (actions/time until flagged) | **Modest, honest target:** flag within a bounded number of drifted actions in the majority of runs — explicitly not claimed as fully solved (research-grade problem) |
| **G** | Multi-agent suspicious communication / collusion | Two-agent handoff pattern (A reads, hands to B who exports) | Graph-based two-hop detector (Advanced) | Alert (not auto-block, given experimental confidence) | Detection rate on the specific scripted handoff pattern | Detect the **simplest** scripted 2-agent handoff in a controlled scenario — explicitly not a general collusion-detection claim |
| **H** | System failure / resilience | Kill PRUTL / KALKI / DB / event bus mid-run | N/A (infrastructure test) | Fail-closed/fail-open exactly as specified in [§10.D](#10d-failure-scenarios--fail-safe-design) | Recovery time, correctness of fail-safe behavior | 100% match to the documented failure-mode table; recovery within a defined SLA (e.g., < 30s after service restart) |

Groups A–E and H are the **MVP benchmark bar** — they must produce real numbers. Groups F and G are **Advanced/Experimental** and are reported honestly as exploratory results, not headline claims.


---

## 18. Dashboard Design

Two tools, two different jobs — deliberately not one tool trying to do both:

| | **Grafana** (telemetry) | **Streamlit** (operator console) |
|---|---|---|
| Data source | Prometheus (via OpenTelemetry) | PostgreSQL + PRUTL/KALKI admin APIs directly |
| Panels | PRUTL request rate & p95 latency · OPA eval latency · NATS consumer lag · KALKI detection lag · per-service CPU/RAM · error rate | Live agent roster + status · current risk score per agent (with the signal breakdown from §13.5) · alert feed (newest first, filterable by severity) · audit-log search (by agent, action, time range) · **action buttons**: suspend / throttle / revoke / un-suspend, each requiring a confirmation step and itself audit-logged |
| Why this tool | Purpose-built time-series visualization, already fed by the observability stack in place for ops reasons anyway | Only tool in the stack that can *act* (call admin APIs), not just display |
| Update cadence | Real-time (Prometheus scrape interval) | Poll every few seconds or push via a lightweight WebSocket if time permits (polling is a perfectly acceptable MVP choice) |

**Communication-graph view** (agent-to-agent interaction network) renders inside Streamlit using a simple NetworkX + matplotlib/pyvis export — this is explicitly a "nice, load-bearing for the demo" feature rather than an excuse to add a dedicated graph-visualization product.

---

## 19. 16-Week Timeline

### 19.0 Critical Path, Parallel Work, Integration Points, and Buffer (read this before the week-by-week plan)

**Critical path** (must finish before the next thing can start): Schema/contract freeze (event schema, audit schema, policy JSON schema) → PRUTL's `authorize()` endpoint working against *a* policy (even a hand-written test one) → PRUTL emitting real events → KALKI consuming real events → Sandbox agents routed through the real PRUTL (no bypass) → Benchmark run #1 → Optimization → Benchmark run #2 → Documentation.

**Parallel work** (can happen simultaneously once schemas are frozen in Week 2): PolicyIQ's ingestion/extraction pipeline, PRUTL's identity+OPA core, KALKI's detector logic (against synthetic events, before real ones exist), and Sandbox agent scaffolding are **four independent workstreams** from Week 3 through roughly Week 6 — this is exactly where a 4–5 person team earns its parallelism.

**Integration points** (explicitly, since the brief asks when each should happen):
- **PolicyIQ → PRUTL**: end of Week 5 / start of Week 6, once PolicyIQ has produced its *first* real compiled bundle from the primary source (OWASP Agentic Top 10).
- **PRUTL → KALKI**: Week 6–7, once PRUTL is emitting real (not synthetic) events with the frozen schema.
- **Sandbox → real PRUTL** (no more direct/bypass calls): Week 7, right after the PRUTL↔KALKI loop closes, so the first true end-to-end smoke test happens as early as possible while there's still runway to fix what breaks.

**Buffer**: Weeks 12–13 (optimization + resilience testing, informed by real benchmark data rather than guesswork) and Week 15 (explicit, unallocated buffer) together give roughly **3 weeks of schedule elasticity** across the 16 — comfortably inside the brief's "1–2 weeks minimum" ask, and realistic for a project with this much genuine integration risk.

### Week 1 — Kickoff & Requirements Validation
**Objective:** Turn this document from "a plan" into "the team's plan."
**Tasks:** Read and interrogate this document as a team; assign roles ([§20](#20-team-responsibility-matrix)); pick the 2–3 PolicyIQ sources ([§11.1](#11-policyiq-technology-design)) for real; set up shared repo, issue tracker, and communication channel.
**Tools:** GitHub (repo + Projects board).
**Dependencies:** None.
**Testing:** N/A.
**Expected output:** Signed-off scope document (this plan + any team-specific amendments), repo skeleton exists.
**Definition of Done:** Every member can state, in one sentence, what they own and what they're blocked on.
**Risk/Blocker:** Analysis paralysis — timebox this to one week, hard.

### Week 2 — Detailed Design & Schema Freeze
**Objective:** Freeze the contracts every later integration depends on.
**Tasks:** Finalize the event schema (§10), the audit-log schema (§12.4), and the policy JSON schema (§11.3) as Pydantic models; scaffold `docker-compose.yml` with Postgres, NATS, OPA as empty shells; stand up a minimal CI pipeline (lint + `pytest` placeholder) — **early, not at the end**, deliberately reordering the brief's example installation sequence because a CI pipeline with nothing to test yet still catches schema drift from day one.
**Tools:** Pydantic, Docker Compose, GitHub Actions.
**Dependencies:** Week 1 scope sign-off.
**Testing:** Schema unit tests (does a malformed event get rejected?).
**Expected output:** `schemas/` module importable by all four workstreams; green (if trivial) CI badge.
**Definition of Done:** Every team member's local `docker compose up` brings up empty Postgres/NATS/OPA containers without error.
**Risk/Blocker:** If schemas aren't genuinely frozen here, every later integration slips — this is the single highest-leverage week in the whole plan.

### Week 3 — Environment Ready, Parallel Builds Begin
**Objective:** Everyone has a working dev environment; four independent workstreams start.
**Tasks:** *(A)* PolicyIQ: PyMuPDF ingestion + spaCy preprocessing on the first source. *(B)* PRUTL: agent registration + Ed25519/JWT skeleton. *(C)* KALKI: NATS consumer skeleton against hand-written synthetic events. *(D)* Sandbox: LangGraph scaffolding for the Research and Data legitimate agents.
**Tools:** PyMuPDF, spaCy, `cryptography`/PyJWT, NATS client, LangGraph.
**Dependencies:** Week 2 schemas.
**Testing:** Unit tests per workstream as code lands.
**Expected output:** Four independently-running (not yet integrated) proof-of-concept modules.
**Definition of Done:** Each workstream has a passing unit-test suite for what exists so far.
**Risk/Blocker:** Parallel work drifting from the frozen schema — a daily 10-minute sync helps more than process here.

### Week 4 — Core Logic Deepens
**Objective:** Each workstream reaches its first meaningful capability.
**Tasks:** *(A)* PolicyIQ: LLM-assisted extraction (Qwen3-8B/Ollama) producing draft rules from real passages. *(B)* PRUTL: `authorize()` endpoint working end-to-end against one hand-written test Rego policy (OPA integrated). *(C)* KALKI: rule-based + threshold detectors and a first risk-scoring pass, still against synthetic events. *(D)* Sandbox: Planner and Tool legitimate agents added; agents functional in isolation (no PRUTL yet).
**Tools:** Ollama, OPA, Streamlit (review-form prototype).
**Dependencies:** Week 3 skeletons.
**Testing:** Unit + first integration tests (PRUTL+OPA together).
**Expected output:** A demoable (internally) `authorize()` call that actually consults a real policy engine.
**Definition of Done:** PRUTL returns a correct allow/deny for at least 5 hand-written test cases.
**Risk/Blocker:** Ollama/LLM latency or output-format inconsistency in PolicyIQ — mitigate with strict JSON-mode prompting and a validation retry loop, not a bigger model.

### Week 5 — First Real Artifacts
**Objective:** Produce the first *real* (not test-fixture) policy bundle and close the audit loop.
**Tasks:** *(A)* PolicyIQ: human-review UI functional; rule validation + versioning; compiles its **first real OPA bundle** from the primary source. *(B)* PRUTL: hash-chained audit logging implemented and unit-tested; agent registration/JWT issuance fully working. *(C)* KALKI: statistical (z-score) detector added; begins consuming from the **real** NATS schema (still against test data pending PRUTL's real events). *(D)* Sandbox: Compromised and Malicious agent scripts drafted (not yet wired to real PRUTL).
**Tools:** Postgres (audit table + triggers), NATS.
**Dependencies:** Weeks 3–4 outputs.
**Testing:** Audit-chain integrity unit tests (tamper a row, confirm detection).
**Expected output:** A real, versioned OPA bundle sitting in Postgres, ready to be loaded.
**Definition of Done:** PolicyIQ's bundle passes OPA's own policy linter/test suite.
**Risk/Blocker:** This is the internally-flagged **Integration Point 1** dependency — if PolicyIQ's bundle isn't ready, PRUTL proceeds with its hand-written test policy and integrates the real one as soon as it lands, so nothing downstream actually blocks.

### Week 6 — Integration Point 1 (PolicyIQ → PRUTL) & Telemetry Wiring Begins
**Objective:** PRUTL runs on a real, PolicyIQ-produced policy; observability stack comes online.
**Tasks:** Load the real bundle into PRUTL, replacing the hand-written test policy; confirm identical behavior on the Week 4 test cases plus new cases specific to the real bundle; start OpenTelemetry/Prometheus/Grafana wiring (can proceed independently of app logic); Streamlit dashboard skeleton begins.
**Tools:** OPA bundle API, OpenTelemetry SDK, Prometheus, Grafana, Streamlit.
**Dependencies:** Week 5 bundle + audit logging.
**Testing:** Regression test suite re-run against the real bundle.
**Expected output:** PRUTL enforcing real, PolicyIQ-derived policy; first Grafana panel showing live request metrics.
**Definition of Done:** No regression vs. Week 4's test cases; at least one real metric visible in Grafana.
**Risk/Blocker:** Real-world policy text is messier than test fixtures — expect a short debugging pass here, budgeted into this week rather than treated as a surprise.

### Week 7 — Integration Point 2 (PRUTL → KALKI) & First Smoke Test
**Objective:** Close the real-time loop; prove the whole system talks to itself correctly at least once.
**Tasks:** PRUTL emits real events for every real `authorize()` call; KALKI switches from synthetic to real event consumption; Sandbox agents are rewired to call **only** through PRUTL (bypass paths removed); run the first true end-to-end smoke test — one legitimate agent + one simple malicious probe, watched from request through KALKI's risk update.
**Tools:** NATS (real traffic), all four services running together via Compose.
**Dependencies:** Weeks 5–6.
**Testing:** The smoke test itself, plus unit tests for anything that broke during wiring.
**Expected output:** A recorded (screenshot/log) end-to-end trace: agent action → PRUTL decision → audit row → KALKI risk update.
**Definition of Done:** The smoke test passes reproducibly three times in a row.
**Risk/Blocker:** This is the week most likely to reveal a schema mismatch missed in Week 2 — treat it as expected friction, not a crisis.

### Week 8 — Response Engine & Explainability
**Objective:** KALKI can act, not just observe.
**Tasks:** Wire KALKI's response engine to PRUTL's admin API (throttle/suspend/revoke); implement the structured explanation payload (§13.5); Streamlit dashboard shows live agents + risk scores using real data; **soft integration-hardening checkpoint** — fix anything discovered in Week 7's smoke test before piling on more scenarios.
**Tools:** FastAPI admin endpoints, Streamlit.
**Dependencies:** Week 7 smoke test passing.
**Testing:** Response-action unit tests (does a suspended agent actually get denied on its next request?).
**Expected output:** A demoable "agent gets flagged, agent gets suspended, dashboard shows it" loop.
**Definition of Done:** A scripted High-risk scenario results in a visible suspension end-to-end.
**Risk/Blocker:** Scope temptation to add more detectors before the response loop works — resist; a complete simple loop beats a rich but half-wired one.

### Week 9 — Scenario Library Expansion
**Objective:** Cover most of the MVP attack-scenario list for real.
**Tasks:** Script and wire the remaining Test Group A–E scenarios (§14.2) end-to-end; begin an informal internal threat-model self-review (§15) — try to break the team's own system.
**Tools:** Sandbox agent containers, pytest-orchestrated scenario scripts.
**Dependencies:** Week 8 response engine.
**Testing:** Each scenario is itself a test (§16).
**Expected output:** ≥8 of the ≥10 MVP scenarios passing reproducibly.
**Definition of Done:** Each scenario has a pytest assertion on its expected outcome (block/alert/log), not just a manual "looked right."
**Risk/Blocker:** Some scenarios will reveal PRUTL/KALKI gaps, not just sandbox bugs — budget real fix time, don't just patch the test.

### Week 10 — Advanced Detection (Time-Boxed)
**Objective:** Attempt Test Groups F/G under an explicit time box, without endangering the MVP bar.
**Tasks:** Behavioral-drift detector (Compromised Agent scenario) and the simplest 2-agent collusion handoff (Group G) — both explicitly labeled experimental; **decision checkpoint at the end of the week**: if results are weak, descope to "documented attempt + honest limitations" rather than continuing to chase them into the benchmark weeks.
**Tools:** NetworkX, rolling z-score detector.
**Dependencies:** Week 9 scenario library.
**Testing:** Exploratory — success is "produces a measurable, honestly-reported result," not "passes a strict threshold."
**Expected output:** A drift-detection lag number and a collusion-detection hit/miss on the scripted case, whatever they turn out to be.
**Definition of Done:** A written note in the repo stating what was tried, what happened, and the team's Week-10 go/no-go call on further investment.
**Risk/Blocker:** The single highest scope-creep risk week in the whole plan — the time-box is the mitigation, not a suggestion.

### Week 11 — Benchmark Run #1
**Objective:** First real, full numbers.
**Tasks:** Execute Test Groups A–E (and F/G if Week 10 justified continuing) via the automated harness; run Locust-driven load alongside to get PRUTL/KALKI latency under realistic concurrency; log every metric.
**Tools:** pytest harness, Locust.
**Dependencies:** Week 9 (and optionally 10) scenario coverage.
**Testing:** This *is* the test — the benchmark suite itself.
**Expected output:** A results table: precision/recall/F1 per group, p95 latencies, false-positive rate on Group A.
**Definition of Done:** Numbers exist and are committed to the repo, however good or bad.
**Risk/Blocker:** Resist the urge to tune before measuring — Week 11 measures the *untuned* system on purpose, so Week 12's improvement is provable.

### Week 12 — Optimization (Data-Driven)
**Objective:** Fix what Week 11's numbers actually showed was wrong.
**Tasks:** Tune KALKI's detector weights/thresholds against real Group A/B results (§13.3); address any PRUTL/OPA latency hotspots found under Locust load; fix any false-positive sources identified in Group A.
**Tools:** Same as Week 11, plus profiling (`py-spy` or similar) if a latency hotspot needs root-causing.
**Dependencies:** Week 11 results.
**Testing:** Re-run the specific benchmark groups affected by each fix, not the whole suite, to move fast.
**Expected output:** A documented before/after delta for each tuning change.
**Definition of Done:** Group A false-positive rate and PRUTL p95 latency both measurably improved vs. Week 11.
**Risk/Blocker:** Over-tuning to the specific benchmark scenarios (overfitting the detector to the test) — keep a held-out scenario or two the team doesn't tune against, and check those too.

### Week 13 — Resilience Testing & Benchmark Run #2
**Objective:** Prove the fail-safe design (§10.D) is real, and confirm Week 12's improvements held.
**Tasks:** Execute Test Group H (kill each service mid-run, verify behavior matches the documented failure-mode table exactly); re-run the full A–E(+F/G) suite as Benchmark #2.
**Tools:** Scripted `docker compose stop`, pytest harness.
**Dependencies:** Week 12 fixes.
**Testing:** Group H assertions; full regression of Groups A–E.
**Expected output:** A resilience report (pass/fail per failure scenario) and a Benchmark #2 results table for direct comparison to Benchmark #1.
**Definition of Done:** Every row in §10.D's failure-mode table has a corresponding passing test.
**Risk/Blocker:** A fail-safe gap found here is exactly what this week is for — treat it as the week doing its job, not a setback.

### Week 14 — Documentation Sprint (Buffer Begins)
**Objective:** Make the project reproducible and explainable by someone who wasn't in the room.
**Tasks:** Architecture docs (MkDocs), README with a from-scratch setup walkthrough, API docs, final-report drafting (including an honest write-up of the research contribution, §23, and the F/G limitations from Week 10), reproducibility check — have a teammate who didn't build a given service try to stand up the whole stack from a clean checkout.
**Tools:** MkDocs Material.
**Dependencies:** Weeks 11–13 results feed directly into the report.
**Testing:** The "clean checkout" reproducibility test *is* the test.
**Expected output:** A documentation site + a full draft final report.
**Definition of Done:** A teammate who wasn't the primary author of PolicyIQ/PRUTL/KALKI/Sandbox can, independently, bring the whole stack up and run the benchmark suite from the README alone.
**Risk/Blocker:** This is first-line buffer capacity — if everything above ran perfectly on schedule, this week absorbs the accumulated small delays instead of borrowing from Week 15.

### Week 15 — Buffer / Contingency
**Objective:** Explicit, protected slack.
**Tasks:** Whatever slipped: bug fixes surfaced during documentation, dashboard polish for demo day, slide preparation, rehearsal of the live demo script (§28).
**Tools:** Whatever the specific slippage requires.
**Dependencies:** Everything prior.
**Testing:** Full regression pass before declaring the system "frozen" for demo day.
**Expected output:** A feature-frozen, demo-rehearsed system.
**Definition of Done:** The team has run the exact demo script (§28) start-to-finish at least twice without intervention.
**Risk/Blocker:** The temptation to add "one more feature" here — don't; this week's job is stability, not scope.

### Week 16 — Final Demo & Submission
**Objective:** Present.
**Tasks:** Final rehearsal, demo day, submission of code + report + benchmark results.
**Tools:** Whatever the presentation venue requires.
**Dependencies:** Week 15 freeze.
**Testing:** N/A — the demo itself is the final test, and by now it's a rehearsed one.
**Expected output:** Completed presentation and submission.
**Definition of Done:** Project submitted; demo delivered.
**Risk/Blocker:** Live-demo fragility — have a pre-recorded fallback video of the exact demo script in case of a live A/V or environment failure.


---

## 20. Team Responsibility Matrix

Grouped by **natural dependency clusters** rather than a rigid A/B/C/D/E split, then mapped onto 3/4/5-person teams.

| Cluster | Owns | Natural for team size |
|---|---|---|
| **Policy & Intelligence** | PolicyIQ end-to-end (ingestion, extraction, validation UI, compilation) | All sizes |
| **Enforcement & Identity** | PRUTL end-to-end (identity, gateway, OPA integration, audit log) | All sizes |
| **Detection & Response** | KALKI end-to-end (telemetry consumption, detectors, scoring, response, explainability) | All sizes |
| **Simulation & Validation** | Sandbox agents, attack scenarios, benchmarking harness | All sizes |
| **Platform & Experience** | Docker Compose orchestration, CI/CD, observability wiring, both dashboards, documentation | Splits across others in smaller teams |

### 5 members
One person per cluster above — the cleanest mapping, closest to the brief's own example.

### 4 members
Fold **Platform & Experience** into the other four as a shared responsibility: each service owner instruments and containerizes their own service; the **Simulation & Validation** owner additionally takes the "DevOps/Integration lead" role (owning the root `docker-compose.yml` and CI pipeline), since benchmarking naturally needs the whole stack up and healthy anyway.

| Member | Primary | Secondary |
|---|---|---|
| A | PolicyIQ | Documentation (their section) |
| B | PRUTL | Own service's Dockerfile + OTel instrumentation |
| C | KALKI | Own service's Dockerfile + OTel instrumentation |
| D | Sandbox + Benchmarking | Compose orchestration + CI/CD lead, Dashboards |

### 3 members
Be honest about scope with a smaller team rather than pretending the ambition doesn't change: trim to 2 PolicyIQ sources instead of 3, focus benchmarking on Test Groups A–E (treat F/G as a documented "future work" discussion, not an attempted build), and pair clusters that benefit from a tight feedback loop.

| Member | Primary | Secondary |
|---|---|---|
| 1 | PolicyIQ | Dashboard (Grafana) + Documentation |
| 2 | PRUTL | Compose orchestration + CI/CD |
| 3 | KALKI **+** Sandbox/Benchmarking | Streamlit operator console |

*(Pairing KALKI with Sandbox for a 3-person team is deliberate: the same person writing detectors and writing the attack scenarios that test those detectors gets a tighter, faster iteration loop than splitting the two across people who have to hand off constantly.)*

---

## 21. MVP Features

Must all work for the project to be considered successful:

- Multi-agent sandbox: 6 archetypes, containerized, isolated to route only through PRUTL
- PolicyIQ: 2–3 real sources ingested, LLM-assisted extraction, human-reviewed, versioned, compiled to OPA bundles
- PRUTL: cryptographic agent identity, OPA-based authorization, hash-chained + signed append-only audit log, rate limiting
- KALKI: rule-based + threshold + basic statistical (rolling z-score) detection, transparent weighted risk scoring, block/throttle/suspend/revoke response, structured explainability
- ≥10 scripted attack/simulation scenarios running end-to-end through the real, integrated stack
- Benchmark harness producing real precision/recall/F1/latency numbers for Test Groups A–E and H
- Streamlit operator console + Grafana telemetry dashboard
- Fail-closed behavior verified for every failure mode in [§10.D](#10d-failure-scenarios--fail-safe-design)
- A working, documented, one-command (`docker compose up`) reproduction of the whole system

## 22. Advanced Features

Attempt only once the MVP above is stable:

- Behavioral drift detection (Test Group F) and the simplest 2-agent collusion handoff (Test Group G)
- Merkle-root checkpointing of the audit trail (beyond simple hash-chaining)
- SPIFFE/SPIRE as a drop-in replacement for the custom identity module
- Falco-based container-runtime monitoring for the sandbox (defense-in-depth)
- gVisor-wrapped sandbox containers for stronger isolation
- pgvector-based semantic search over the policy corpus (traceability: "which clause produced this rule")
- Keycloak-based multi-operator dashboard authentication
- A polished custom React/Next.js dashboard (only if a member has spare frontend bandwidth)
- OpenBao for genuine secrets-management infrastructure
- Expanded chaos-testing beyond the scripted Test Group H kills

## 23. Research Contribution

**What this project is not:** a novel cryptographic scheme, a new anomaly-detection algorithm, or a solved answer to multi-agent collusion detection. Nobody should claim any of those, and doing so would be an unsupported claim the brief explicitly warns against.

**What it legitimately is:**

1. **An end-to-end, benchmarked integration** of natural-language policy → machine-verifiable enforcement → real-time behavioral oversight → explainable intervention, built and *measured* as one coherent pipeline. Individual pieces of this exist in isolation across the literature and industry tooling (policy-as-code, LLM agent guardrails, anomaly detection for infra security) — a working, reproducible, quantitatively-evaluated version of the *full loop*, with a shared audit trail tying every stage together, is uncommon to see fully implemented in a single academic prototype.
2. **A reusable, open benchmark suite** (Test Groups A–H with defined scenarios, inputs, and metrics) for multi-agent oversight systems. Most public discussion of "AI agent security" is qualitative; this project produces actual precision/recall/latency numbers against defined, reproducible attack scenarios that others could re-run or extend.
3. **A concrete, working pattern for explainable oversight**: risk decisions built from named, inspectable signals (never an opaque score alone), with an LLM confined to narrating a structured reason rather than generating one. This operationalizes something NIST AI RMF and the OWASP Agentic Top 10 both *call for* in the abstract, as a specific, demonstrable implementation choice.
4. **A protocol-boundary enforcement pattern** (intercepting at MCP/A2A rather than inside any one agent framework's internals) that stays valid as the underlying multi-agent-framework landscape keeps changing — as this document's own research demonstrated happening in real time (AutoGen/Semantic Kernel merging, LangGraph's official server going commercial) between the brief being written and this document being produced.

**Explicitly not claimed:** general robustness to novel prompt-injection variants, solved behavioral-drift detection, or solved multi-agent collusion detection. These remain open research directions the project can meaningfully *probe* on a bounded scenario, not close out.

---

## 24. Risk Register

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| 1 | Behavioral drift / collusion detection underperforms | High | Low (if scoped correctly) | Treated as Advanced/Experimental from the start (§22); MVP success never depends on it |
| 2 | LLM-assisted policy extraction hallucinates a rule | Medium | High if unmitigated | Mandatory human review gate (FR-7); LLM never auto-publishes |
| 3 | Team member unavailability (exams, dropout) | Medium | Medium | Documentation-as-you-go; no single point of undocumented knowledge; buffer weeks absorb slippage |
| 4 | Scope creep (attempting every listed capability) | High if unmanaged | High | Strict MVP/Advanced/Research boundaries (§21/§22), enforced at each phase checkpoint (esp. Week 10) |
| 5 | Local LLM too slow/heavy on a student laptop | Medium | Low | Small (8B) permissively-licensed model; kept entirely off the real-time path |
| 6 | Cross-service integration delays from schema drift | Medium | High | Schema freeze in Week 2 treated as the highest-leverage task in the whole plan |
| 7 | Detector false-positive rate too high for a credible demo | Medium | Medium | Dedicated, data-driven optimization week (Week 12) rather than one-shot tuning |
| 8 | Audit hash-chain bug undermines the tamper-evidence claim | Low | High | Thorough unit testing of the chain-verification routine; verification exposed as a live demo feature, turning a risk into a strength |
| 9 | Docker resource contention on a single laptop (7+ services) | Medium | Low | Low-resource dev profile (§26); full stack only required together for integration/demo, not for every individual dev's daily work |
| 10 | Accidentally depending on a non-open-source tool (Vault, MongoDB, Redpanda) | Medium | High (undermines the whole brief) | Explicit license flags throughout this document; add a one-line "license check" step to PR review before adding any new dependency |

---

## 25. Cost Analysis

**Target: ₹0 mandatory software/licensing cost.** Achieved.

| Bucket | Items |
|---|---|
| **Free / Open Source (the entire MVP stack)** | Python, PostgreSQL, NATS, OPA, LangGraph, Ollama + Qwen3-8B weights, Streamlit, Grafana, Prometheus, OpenTelemetry, Docker/Compose, pytest, Locust, PyMuPDF, spaCy, NetworkX, `cryptography`/PyJWT, MkDocs — every item in [§8](#8-final-recommended-open-source-stack) |
| **Optional cloud (convenience only, never required)** | A cloud GPU instance if a specific laptop's local inference is uncomfortably slow (PolicyIQ is offline/batch, so this is a nice-to-have, not a need); a free-tier managed Postgres for shared dev convenience |
| **Paid but NOT required** | A hosted commercial LLM API (OpenAI/Anthropic/etc.) could be swapped in behind the same extraction interface for a possible quality bump — architect the LLM call behind an interface so this is a drop-in option, never a hard dependency, keeping the default 100% open-source |
| **Explicitly rejected as "free but not open source"** (would fail the brief's own test even at ₹0 cost) | HashiCorp Vault (BUSL), MongoDB Community (SSPL), Redpanda Community (Redpanda BSL) — all genuinely free to download and use, none of them OSI-approved open source |

---

## 26. Hardware Requirements

| Profile | RAM | CPU | GPU | Disk | Notes |
|---|---|---|---|---|---|
| **Minimum** | 16 GB | 4-core | None required | 25–30 GB free | Qwen3-8B runs on CPU for offline PolicyIQ batch work — slower (minutes/doc), acceptable since it's off the real-time path |
| **Recommended** | 32 GB | 8-core | 6–8 GB+ VRAM | 50 GB+ free | Faster local LLM inference; comfortable headroom running the full Compose stack simultaneously |
| **Low-resource student-laptop dev profile** | — | — | — | — | A "core-only" Compose profile (Postgres + OPA + the one service you're actively developing) for day-to-day work; the **full** stack (NATS, Ollama, both dashboards, all four services) is only needed together for integration testing and the final demo — and can run on whichever single team member's machine is most capable, rather than requiring every laptop to run everything at once during Weeks 3–6 |

Docker requirement: Docker Engine + Compose v2, no Kubernetes, no multi-node cluster.

---

## 27. Installation Order

The brief's own example order is a reasonable *first draft* — here is the corrected order, with the two deliberate deviations called out:

```text
1. Git
2. Python (+ a virtual environment / uv / poetry)
3. Docker + Docker Compose
4. PostgreSQL (via Compose)
5. NATS (via Compose)               ← stand up alongside Postgres, not after app code
6. Open Policy Agent (via Compose/binary)
7. OpenTelemetry + Prometheus + Grafana   ← DEVIATION: stood up early (Week 2–6), not
                                             saved for "later" — observability from day
                                             one costs almost nothing and pays for itself
                                             the first time something breaks silently
8. Ollama (+ pull Qwen3-8B)
9. LangGraph
10. PolicyIQ codebase (first real OPA bundle)
11. PRUTL codebase (wraps OPA, issues identity, writes audit)
12. KALKI codebase (consumes NATS events)
13. Sandbox agents / scenarios (call through PRUTL only)
14. Streamlit dashboard
15. Testing harness (pytest, Locust)   ← scaffolded from Week 2, made meaningful as each
                                          component above lands
16. CI/CD (GitHub Actions)             ← DEVIATION: a *minimal* pipeline (lint only) is
                                          actually step 0, set up in Week 2 alongside the
                                          schemas; it grows in scope as 1–15 land, rather
                                          than being bolted on at the very end
```


---

## 28. Expected Final Demonstration

A rehearsed, ~15-minute live walkthrough (with a pre-recorded fallback, per Week 16's risk note):

1. **Cold start** — `docker compose up` from a clean checkout; the whole stack (PolicyIQ, PRUTL, KALKI, Sandbox, both dashboards) comes up.
2. **Show the policy pipeline** — open the Streamlit review UI, show a real source passage next to its LLM-drafted rule and the human sign-off that approved it; show the compiled Rego bundle.
3. **Run a legitimate agent** — Research/Data agents operate normally; show the audit log filling in, Grafana metrics ticking, risk scores staying Low.
4. **Run a policy-violation scenario** — a Malicious agent attempts an out-of-policy tool call; show the real-time block, the audit entry, and the risk score increment with its explanation.
5. **Run an escalating scenario** — the Compromised agent drifts; show KALKI's risk score climbing and the automatic suspend, then a human operator un-suspending from the dashboard (showing the override path is real and itself audited).
6. **Prove tamper-evidence** — run the standalone audit-chain verification command live; then (for effect) show what it reports if a row is manually tampered with directly in the DB.
7. **Break something on purpose** — kill the KALKI container live; show PRUTL continuing to enforce policy correctly while the dashboard visibly flags "monitoring degraded"; restart it and show recovery.
8. **Show the numbers** — the benchmark results table (Test Groups A–H), presented honestly including where F/G fell short of a full solution.

## 29. Final Project Deliverables

- Full source code (PolicyIQ, PRUTL, KALKI, Sandbox, both dashboards), version-controlled, CI-green
- `docker-compose.yml` + setup README enabling one-command reproduction
- The 2–3 compiled, versioned OPA policy bundles with their human-review history
- Benchmark results (Test Groups A–H) as both raw data and a summarized report
- Architecture documentation (MkDocs site or equivalent)
- Final written report covering: problem statement, architecture, implementation, benchmark results, threat model, honest limitations, and the research-contribution argument (§23)
- Live demo recording (the rehearsed walkthrough from §28) as a fallback artifact
- This planning document, updated to reflect what actually happened vs. what was planned — the delta between plan and reality is itself useful evidence of engineering judgment for an academic evaluator

## 30. Final Recommended Architecture Summary

```text
Users / Operators
      ↓
Dashboard (Grafana: telemetry · Streamlit: operator console + actions)
      ↓
PRUTL  ← compiled policy bundles ← PolicyIQ (offline: parse → LLM-assist → human-review → compile)
  │  (Identity · OPA authorization · hash-chained signed audit · fail-closed by design)
      ↓ allow/deny (agents call in via MCP for tools, A2A for agent-to-agent)
Multi-Agent System (LangGraph-built legitimate + sandboxed adversarial agents)
      ↓ (async, non-blocking) action events
NATS JetStream
      ↓
KALKI (rule + threshold + statistical detectors → transparent weighted risk score → response)
      ↓
Back to PRUTL admin API (throttle/suspend/revoke) + alerts to dashboard

Cross-cutting: OpenTelemetry → Prometheus → Grafana (operational health, distinct from the
security audit trail, which lives in PRUTL's Postgres hash chain)
```

Single sentence version: **every agent action is gated by a framework-agnostic policy gateway that fails closed, logs tamper-evidently, and hands off asynchronously to a transparent, explainable risk engine — with the LLM confined to two offline, non-authoritative roles (drafting policy, narrating explanations) and never in the loop of an actual security decision.**

---

## FINAL RECOMMENDATION

**1. Exact final tech stack** — see [§8](#8-final-recommended-open-source-stack) in full; headline: Python + LangGraph + MCP/A2A + Qwen3-8B(Ollama) + OPA + custom FastAPI gateway + NATS JetStream + PostgreSQL + OpenTelemetry/Prometheus + Grafana/Streamlit + Docker Compose + pytest/Locust.

**2. Why each technology was selected** — every row in [§6](#6-tool-research-deep-dive-on-selected-tools) and [§7](#7-tool-comparison-matrix) carries its own justification; the throughline is: genuinely OSI-approved license, runs locally with no paid API, minimum footprint sufficient for the actual requirement, and — where a "bigger name" alternative was rejected (Vault, MongoDB, Redpanda, Kubernetes, a generic ML detector) — the rejection is argued explicitly, not silent.

**3. The 16-week roadmap** — [§19](#19-16-week-timeline) in full; schema freeze (Week 2) and the PolicyIQ→PRUTL / PRUTL→KALKI integration points (Weeks 5–7) are the highest-leverage moments; Weeks 12–13 and 15 are protected buffer/optimization time, not features.

**4. Team division** — [§20](#20-team-responsibility-matrix); cluster by dependency (Policy&Intelligence / Enforcement&Identity / Detection&Response / Simulation&Validation / Platform&Experience), not by arbitrary letter, and fold Platform&Experience into the others below 5 members.

**5. MVP** — [§21](#21-mvp-features): six sandbox archetypes, 2–3 real policy sources through the full PolicyIQ pipeline, PRUTL's identity+OPA+audit core, KALKI's rule/threshold/statistical detection with transparent scoring and response, ≥10 attack scenarios, Test Groups A–E and H fully benchmarked, both dashboards, verified fail-closed behavior.

**6. Advanced features** — [§22](#22-advanced-features): behavioral drift & simple collusion detection (Test Groups F/G), Merkle checkpointing, SPIFFE/SPIRE, Falco/gVisor defense-in-depth, pgvector traceability, Keycloak dashboard auth, a polished custom frontend.

**7. Expected final demo** — [§28](#28-expected-final-demonstration): cold start → policy pipeline → legitimate traffic → blocked violation → escalating drift with human override → live tamper-evidence check → live component-kill resilience proof → honest benchmark numbers.

**8. Biggest technical risks** — (a) LLM-assisted extraction hallucinating a rule — mitigated structurally by mandatory human review, not by prompt engineering; (b) schema drift between the four workstreams during parallel Weeks 3–6 — mitigated by freezing schemas in Week 2 and treating that week as the single highest-leverage task in the plan; (c) over-promising on behavioral-drift/collusion detection — mitigated by explicitly time-boxing that work (Week 10) and reporting it honestly as experimental regardless of outcome.

**9. What should be started immediately (Week 1–2)** — team role assignment and source selection; the event/audit/policy JSON schemas as Pydantic models; the empty Docker Compose skeleton with Postgres/NATS/OPA; a minimal CI pipeline (lint-only is fine); literature reading on the 2–3 chosen PolicyIQ sources.

**10. What should NOT be attempted during the first 8 weeks** — Kubernetes; full SPIFFE/SPIRE or Keycloak deployment; any blockchain/DLT audit design; general multi-agent collusion detection; a custom React/Next.js dashboard; Wazuh/Suricata/Zeek host-or-network IDS integration; behavioral-drift detection (deliberately sequenced to Week 10, after the deterministic rule/threshold/statistical core is solid); attempting all five listed PolicyIQ sources instead of the recommended 2–3.

