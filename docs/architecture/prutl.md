# PRUTL Gateway Architecture

**PRUTL** (Policy, Routing, Unified Trust, and Ledger) serves as the primary Policy Decision Point (PDP) and Policy Enforcement Point (PEP) for all inter-agent and outbound agent requests.

---

## Key Subsystems

### 1. Proof-of-Possession (PoP) Authentication
Every agent holds an asymmetric Ed25519 keypair. During registration, the agent submits its public key. In subsequent calls:
- The agent signs a cryptographic challenge or timestamp nonce.
- PRUTL validates that the bearer of the token actually possesses the corresponding private key, eliminating token-theft and replay attacks.

### 2. Zero-Bypass Fail-Closed Routing
All outbound capabilities (Database, Web APIs, Shell commands, Inter-agent message passing) are encapsulated behind PRUTL endpoints.
- If the OPA policy server is unresponsive, PRUTL **denies** the request immediately (`503 Service Unavailable` with `fail_closed: true`).
- If an agent's dynamic risk score from KALKI exceeds the quarantine threshold (`0.85`), the request is blocked and the agent is quarantined.

### 3. Cryptographic Hash Chain Audit Ledger
Each authorization event (whether `ALLOW` or `DENY`) generates an immutable audit record containing:
- `sequence_number`: Monotonically increasing sequence ID.
- `timestamp`: ISO-8601 UTC timestamp.
- `agent_id`, `action`, `resource`, `decision`, `risk_score`.
- `previous_hash`: SHA-256 hash of the immediate predecessor record (Genesis starts at sequence 1 with `0000000...`).
- `signature`: Ed25519 signature computed by the gateway key over the record hash.

```
Record 1 (Genesis)              Record 2                        Record 3
┌──────────────────────┐        ┌──────────────────────┐        ┌──────────────────────┐
│ Seq: 1               │        │ Seq: 2               │        │ Seq: 3               │
│ Action: agent_reg    │        │ Action: read_db      │        │ Action: tool_call    │
│ PrevHash: 00000000...│        │ PrevHash: Hash(Rec1) │        │ PrevHash: Hash(Rec2) │
│ Hash: 4a2b91...      ├───────►│ Hash: 8f1e29...      ├───────►│ Hash: 9c8b74...      │
│ Sig: Ed25519(Hash)   │        │ Sig: Ed25519(Hash)   │        │ Sig: Ed25519(Hash)   │
└──────────────────────┘        └──────────────────────┘        └──────────────────────┘
```

Tampering with any historical record causes a verification fault across all subsequent records in the chain, detected in real-time by the dashboard and CLI tools (`scripts/verify_audit_chain.py`).
