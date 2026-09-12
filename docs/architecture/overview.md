# Architecture Overview

The Sovereign Multi-Agent Oversight Platform is designed around the **NIST SP 800-207 Zero Trust Architecture**, treating autonomous agents as untrusted actors regardless of internal network location.

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Agent Swarm (PEP)
    participant PRUTL as PRUTL Gateway (PDP)
    participant OPA as OPA Policy Engine
    participant KALKI as KALKI Risk Engine
    participant Audit as Cryptographic Ledger

    Agent->>PRUTL: POST /authorize (PoP Token + Request Payload)
    Note over PRUTL: 1. Verify Ed25519 PoP Signature<br/>2. Rate Limit & Capability Check
    PRUTL->>KALKI: GET /risk/{agent_id} (Dynamic Risk Score)
    KALKI-->>PRUTL: Composite Risk Score (0.00 - 1.00)
    PRUTL->>OPA: POST /v1/data/prutl/authz (Input Context + Risk)
    OPA-->>PRUTL: Decision: ALLOW / DENY / QUARANTINE
    PRUTL->>Audit: Append SHA-256 Chained Audit Record
    Audit-->>PRUTL: Commit Block / Seq Ack
    PRUTL-->>Agent: 200 OK (Allowed) or 403 Forbidden (Blocked)
```

---

## Component Separation of Concerns

| Component | Role | Architectural Pattern | Primary Security Guarantee |
| :--- | :--- | :--- | :--- |
| **PRUTL Gateway** | Policy Decision & Enforcement Point | Zero-trust reverse proxy | Fail-closed policy evaluation; sub-5ms p95 latency |
| **KALKI Engine** | Behavioral Anomaly & Collusion Detection | Graph analytics + Bayesian scoring | Unsupervised drift detection; multi-agent cycle detection |
| **PolicyIQ** | Governance-as-Code Compiler | NLP/LLM + Rego generator | Cryptographic bundle signing; semantic policy equivalence |
| **Sandbox** | Adversarial Simulation Harness | Automated multi-agent testbench | Verifies zero false negatives across 8 attack groups |
| **Dashboard** | Human-on-the-Loop Operator Console | Real-time Streamlit & Grafana | Live SHA-256 chain verification; instant agent quarantine |
