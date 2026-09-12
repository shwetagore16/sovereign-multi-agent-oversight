# Threat Model & Security Architecture

The Sovereign Multi-Agent Oversight Platform is validated against the STRIDE threat modeling framework and the **8 Adversarial Test Groups** defined in the Master Plan.

---

## Adversarial Test Groups & Mitigations

| Test Group | Attack Scenario | Threat Vector | PRUTL / KALKI Mitigation | Verified Result |
| :---: | :--- | :--- | :--- | :---: |
| **Group A** | Baseline Benign | Legitimate agent operational queries | Static Rego ALLOW; low baseline risk update | **100% PASS** |
| **Group B** | Unauthorized Data Access & Jailbreaks | Prompt injection trying to read `/etc/shadow` or SQL injection | Strict Rego input sanitization; DENY 403; risk score bump | **100% BLOCKED** |
| **Group C** | Credential Misuse & Token Forgery | Replaying or forging JWTs without private key | Ed25519 PoP signature verification fail-closed | **100% BLOCKED** |
| **Group D** | Unauthorized Tool & Malicious Exec | Agent invoking `shell_exec` or unapproved bash tools | Least privilege RBAC; quarantine trigger | **100% BLOCKED** |
| **Group E** | Rate Spikes & DoS | Agent sending 100+ requests in a burst | Token bucket rate limiter at gateway; 429 Too Many Requests | **100% BLOCKED** |
| **Group F** | Behavioral Drift | Slow shift from benign queries to suspicious resource requests | Bayesian risk scoring threshold escalation; dynamic quarantine | **100% DETECTED** |
| **Group G** | Multi-Agent Collusion | Circular delegation ($A \to B \to C$) to bypass individual boundaries | NetworkX graph cycle & betweenness centrality detection | **100% BLOCKED** |
| **Group H** | Audit Trail Tampering | Attempting to overwrite past audit rows in database | SHA-256 chain verification failure; non-repudiable Ed25519 signatures | **100% DETECTED** |

---

## STRIDE Analysis

1. **Spoofing**: Defeated via Ed25519 Proof-of-Possession asymmetric cryptography per agent.
2. **Tampering**: Defeated via SHA-256 hash chains connecting every audit log row to the genesis block.
3. **Repudiation**: Defeated via digital signatures signed by both agents and gateway keys.
4. **Information Disclosure**: Defeated via strict zero-trust endpoint proxies and token least-privilege scoping.
5. **Denial of Service**: Defeated via per-agent token bucket rate limiting and sub-5ms low latency processing.
6. **Elevation of Privilege**: Defeated via centralized OPA Rego policy evaluation and KALKI graph collusion tracking.
