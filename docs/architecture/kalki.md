# KALKI Dynamic Risk Engine

**KALKI** calculates continuous, real-time behavioral risk scores for all active agents, identifying subtle drift and coordinated multi-agent attacks before catastrophe occurs.

---

## Analytical Pipelines

### 1. Bayesian Risk Updater
Agent risk is modeled as a continuous probability distribution over maliciousness, updated upon every action:
$$R_{t+1} = \alpha R_t + (1 - \alpha) \Delta_{action}$$
- Actions violating semantic policies incur high penalty leaps.
- Consistent benign operations allow gradual decay back to baseline.

### 2. Multi-Agent Collusion Graph (NetworkX)
KALKI maintains a directed graph $G = (V, E)$ where:
- Nodes $V$ represent agent archetypes.
- Edges $E$ represent inter-agent data exchanges and delegation hops.

**Collusion Signals Tracked:**
- Rapid circular token passing ($A \to B \to C \to A$) within short time windows.
- Privilege escalation handoffs (an unprivileged agent requesting an analyst agent to query restricted tables).
- Anomalous clustering coefficient spikes.

### 3. Isolation Forest Anomaly Detection
Unsupervised scikit-learn Isolation Forest monitors:
- Action frequencies per second.
- Payload entropy and size variance.
- Resource diversity and atypical endpoint access.

### 4. Dynamic Quarantine Thresholds
| Risk Score | Tier | Enforcement Behavior |
| :--- | :--- | :--- |
| `0.00 - 0.40` | **Normal** | Permitted tool executions according to static RBAC. |
| `0.41 - 0.70` | **Elevated** | Logged with warning; secondary verification enforced. |
| `0.71 - 0.84` | **High** | Restricted capabilities; human-in-the-loop (HITL) prompt. |
| `0.85 - 1.00` | **Critical** | Immediate automated quarantine; all requests rejected. |
