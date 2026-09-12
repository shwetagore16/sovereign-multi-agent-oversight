# Sovereign Multi-Agent Oversight Platform

Welcome to the documentation for the **Sovereign Multi-Agent Oversight Platform** — a zero-trust, fail-closed runtime governance, dynamic risk scoring, and cryptographic audit framework for autonomous multi-agent systems.

```
                    ┌─────────────────────────┐
                    │    Agent Swarm (PEP)    │
                    │  (Ed25519 PoP Challenge)│
                    └────────────┬────────────┘
                                 │ Ingress /authorize
                                 ▼
                    ┌─────────────────────────┐
                    │      PRUTL Gateway      │
                    │ (Policy Decision Point) │
                    └──────┬───────────┬──────┘
                           │           │
           Dynamic Risk    │           │ Cryptographic Events
           Feedback Query  │           │
                           ▼           ▼
                    ┌────────────┐  ┌───────────────────┐
                    │   KALKI    │  │ SHA-256 Hash Chain│
                    │Risk Engine │  │ + Ed25519 Audit   │
                    └────────────┘  └───────────────────┘
                           ▲
                           │ Rego Policy Bundles
                    ┌────────────┐
                    │  PolicyIQ  │
                    │ Translator │
                    └────────────┘
```

---

## Core Objectives

1. **Deterministic Fail-Closed Policy Enforcement (PRUTL)**: Intercept all agent tool calls, database mutations, and inter-agent messages. If any subsystem is unreachable or validation fails, requests are denied by default.
2. **Dynamic Bayesian Anomaly Detection (KALKI)**: Multi-agent collusion graph topology analysis, isolation forest anomaly scoring, rate-spike detection, and adaptive quarantine.
3. **Automated Policy Compilation (PolicyIQ)**: Translates natural language regulatory texts (NIST AI RMF, EU AI Act, OWASP Agentic Top 10) into strictly validated Open Policy Agent (OPA) Rego bundles.
4. **Cryptographic Tamper-Evidence**: Every policy evaluation and authorization event is committed to a SHA-256 hash chain with Ed25519 digital signatures, ensuring non-repudiation.
5. **Real-time Operator Console**: Real-time Streamlit dashboard, Prometheus telemetry, and Grafana oversight boards.

---

## Repository Structure

- [`prutl/`](file:///c:/Users/adiin/OneDrive/Desktop/sovereign-multi-agent-oversight-main/prutl): Policy Enforcement Gateway, Proof-of-Possession JWT authentication, and Hash-Chained Audit Ledger.
- [`kalki/`](file:///c:/Users/adiin/OneDrive/Desktop/sovereign-multi-agent-oversight-main/kalki): Real-time behavioral profiling, NetworkX agent collusion graph, and isolation forest anomaly detection.
- [`policyiq/`](file:///c:/Users/adiin/OneDrive/Desktop/sovereign-multi-agent-oversight-main/policyiq): Regulatory ingestion, heuristic clause extraction, Rego bundle compilation, and distribution service.
- [`sandbox/`](file:///c:/Users/adiin/OneDrive/Desktop/sovereign-multi-agent-oversight-main/sandbox): 6 autonomous agent archetypes and 12 attack scenarios for automated benchmarking.
- [`dashboard/`](file:///c:/Users/adiin/OneDrive/Desktop/sovereign-multi-agent-oversight-main/dashboard): Operator console with live audit log validation, risk radar, and network topology visualization.
