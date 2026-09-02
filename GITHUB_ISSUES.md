# GitHub Issues — Sovereign Multi-Agent Oversight

35 issues: 4 shared foundation issues (do these first — they block everyone) + ~7-9 per member. This is deliberately more than the bare minimum, per the plan's own "more issues is fine, as long as everyone's doing real work" — treat this as the Week 1-9 backlog, not a one-day task list. Copy each **Title** and **Body** into GitHub's "New Issue" form.

## Before creating issues: set up labels and milestones

**Labels** (Issues → Labels → New label): `policyiq`, `prutl`, `kalki`, `sandbox`, `dashboard`, `devops`, `setup`, `priority:p0`, `priority:p1`

**Milestones** (Issues → Milestones → New milestone), matching the 16-week plan:
- `M0: Foundation` (Week 1-2)
- `M1: Core Build` (Week 3-6)
- `M2: Integration` (Week 6-9)

## Faster alternative: GitHub CLI

If you'd rather not click through the UI 35 times, install the GitHub CLI (see `TEAM_SETUP_GUIDE.md` §1), run `gh auth login` once, then each issue below can be created from PowerShell like this:

```powershell
gh issue create `
  --title "[PolicyIQ] PDF/HTML ingestion pipeline" `
  --body "See GITHUB_ISSUES.md item 6 for full description." `
  --label "policyiq,priority:p0" `
  --milestone "M1: Core Build"
```

(Backtick `` ` `` is PowerShell's line-continuation character.) Ask if you want the full 35-command script generated — not included here since it would just duplicate everything below in a second format.

---

## Milestone 0 — Foundation (blocks everyone, do first)

### 1. [Setup] Scaffold repository structure
**Labels:** `setup`, `priority:p0` · **Assignee:** whoever runs `scaffold_repo.ps1` first

What: Run the provided scaffold script and push the resulting structure so the whole team has the same layout.
Tasks:
- [ ] Run `scaffold_repo.ps1` from the repo root
- [ ] Verify `docker compose up postgres nats opa` brings up all three without error
- [ ] Commit and push
Acceptance criteria: Every team member can `git pull` and see the full folder structure locally.

### 2. [Setup] Define shared schemas (event, audit record, policy rule)
**Labels:** `setup`, `priority:p0` · **Depends on:** #1

What: Freeze the three contracts every service depends on, as Pydantic models in `shared/schemas/`. This is the single highest-leverage task in the whole project — everything downstream assumes these are stable.
Tasks:
- [ ] `shared/schemas/event.py` — the PRUTL→KALKI action event (agent id, action, resource, decision, timestamp, policy id)
- [ ] `shared/schemas/audit.py` — the audit log row (includes prev-hash, this-hash, signature)
- [ ] `shared/schemas/policy_rule.py` — the PolicyIQ structured rule (see master plan §11.3 for the field list)
- [ ] Unit tests: valid input passes, malformed input is rejected
- [ ] Every member reviews and signs off in the PR before merge — this one genuinely needs four sets of eyes
Acceptance criteria: All three schemas merged to `main`, importable as `from shared.schemas import ...` from any service folder.

### 3. [Setup] Docker Compose skeleton — Postgres, NATS, OPA
**Labels:** `setup`, `devops`, `priority:p0` · **Depends on:** #1

What: Confirm the infra services in `docker-compose.yml` actually work together (the scaffold script writes a starting point).
Tasks:
- [ ] `docker compose up -d postgres nats opa`
- [ ] Confirm Postgres accepts connections, NATS monitoring endpoint (`:8222`) responds, OPA (`:8181`) responds
- [ ] Document connection strings in `docs/setup.md`
Acceptance criteria: A teammate who never touched this issue can bring the three services up from a clean clone using only `docs/setup.md`.

### 4. [Setup] Minimal CI pipeline
**Labels:** `setup`, `devops`, `priority:p0` · **Depends on:** #1

What: Confirm the scaffolded `.github/workflows/ci.yml` actually runs on push/PR.
Tasks:
- [ ] Push a trivial change, confirm the Actions tab shows a run
- [ ] Confirm it lints/tests each of `policyiq/`, `prutl/`, `kalki/`, `sandbox/` independently
Acceptance criteria: A green check appears on a test PR.

---

## Member A — PolicyIQ

### 5. [PolicyIQ] Select and stage 2-3 policy sources
**Labels:** `policyiq`, `priority:p0`

What: Pick the real sources PolicyIQ will process (master plan §11.1 recommends OWASP Top 10 for Agentic Applications 2026 as primary, NIST AI RMF as second, a bounded EU AI Act excerpt as third).
Tasks:
- [ ] Download official PDFs/HTML into `policyiq/policies/sources/`
- [ ] For each, note which sections are actually rule-bearing vs. background/preamble
Acceptance criteria: Sources committed, a one-paragraph note per source on its structure/quirks.

### 6. [PolicyIQ] PDF/HTML ingestion pipeline
**Labels:** `policyiq`, `priority:p0` · **Depends on:** #2, #5

What: `policyiq/src/ingest/` — turn a source file into clean, section-tagged text using PyMuPDF.
Tasks:
- [ ] `pip install pymupdf`
- [ ] Loader function: path in, structured text + heading metadata out
- [ ] Handle the primary source end-to-end
- [ ] Unit tests on a small sample
Acceptance criteria: Running the ingestor on the primary source produces readable, section-tagged output; ≥3 unit tests pass.

### 7. [PolicyIQ] Preprocessing — segment & pre-filter passages
**Labels:** `policyiq`, `priority:p1` · **Depends on:** #6

What: `policyiq/src/ingest/` (or a new `preprocess/`) — use spaCy to segment into sentences/sections and flag likely rule-bearing passages before the (slower) LLM pass touches them.
Tasks:
- [ ] `pip install spacy` + a small English model
- [ ] Sentence/section segmentation
- [ ] Simple heuristic filter (keywords like "must", "shall", "prohibited", "required")
Acceptance criteria: On the primary source, the filtered passage count is meaningfully smaller than total sentence count, without obviously dropping real rules (spot-check manually).

### 8. [PolicyIQ] LLM-assisted structured rule extraction
**Labels:** `policyiq`, `priority:p0` · **Depends on:** #2, #7

What: `policyiq/src/extract/` — call Qwen3-8B via Ollama on each candidate passage, prompted for structured JSON only, matching the `PolicyRule` schema.
Tasks:
- [ ] Ollama running locally, `qwen3:8b` pulled
- [ ] Prompt template enforcing JSON-only output
- [ ] Retry/repair loop for malformed JSON
- [ ] Run against the primary source, produce draft rules
Acceptance criteria: ≥80% of LLM outputs parse as valid `PolicyRule` JSON on the first or second attempt.

### 9. [PolicyIQ] Rule validation (schema + hallucination sanity check)
**Labels:** `policyiq`, `priority:p0` · **Depends on:** #8

What: `policyiq/src/validate/` — Pydantic validation, plus a keyword-overlap check between a drafted rule and its cited source passage to flag likely hallucinations.
Tasks:
- [ ] Schema validation (reject/flag malformed rules)
- [ ] Keyword-overlap heuristic, flag low-overlap drafts for extra scrutiny
- [ ] Unit tests including a deliberately-hallucinated example
Acceptance criteria: A rule with near-zero vocabulary overlap with its source is flagged, not silently passed.

### 10. [PolicyIQ] Human-review Streamlit form
**Labels:** `policyiq`, `priority:p1` · **Depends on:** #9

What: `policyiq/src/review_app/` — show the source passage next to the drafted rule; approve/edit/reject; writes to Postgres.
Tasks:
- [ ] Streamlit app reading from the drafted-rules table
- [ ] Approve / Edit / Reject actions, each recorded with a reviewer id and timestamp
- [ ] Only approved rules become eligible for compilation
Acceptance criteria: A reviewer can go through a batch of drafts end-to-end and the approved ones are queryable as `status: approved`.

### 11. [PolicyIQ] Rego compiler + bundle versioning
**Labels:** `policyiq`, `priority:p0` · **Depends on:** #10

What: `policyiq/src/compile/` — turn approved structured rules into a Rego bundle (master plan §11.4 has an example), content-hash it, store it versioned in `policyiq/policies/bundles/`.
Tasks:
- [ ] JSON rule → Rego statement compiler, grouped by category
- [ ] Content-hash + version metadata stored in Postgres
- [ ] `opa test` (or equivalent) passes on the generated bundle
Acceptance criteria: First real bundle exists, versioned, and passes OPA's own policy test/lint — this is **Integration Point 1**, PRUTL needs this to move forward.

---

## Member B — PRUTL

### 12. [PRUTL] Agent registration + Ed25519 identity
**Labels:** `prutl`, `priority:p0` · **Depends on:** #2

What: `prutl/src/identity/` — agents generate a keypair, register their public key + role; PRUTL verifies proof-of-possession.
Tasks:
- [ ] `pip install cryptography`
- [ ] Registration endpoint, Postgres-backed registry table
- [ ] Signature verification on registration
Acceptance criteria: A test agent can register and PRUTL rejects a registration attempt with a forged signature.

### 13. [PRUTL] JWT issuance/verification
**Labels:** `prutl`, `priority:p0` · **Depends on:** #12

What: Short-lived JWTs, signed by PRUTL, containing only the agent id — role is always looked up server-side from the registry, never trusted from the token.
Tasks:
- [ ] `pip install pyjwt`
- [ ] Issue on successful registration/renewal
- [ ] Verify signature + expiry + revocation flag on every use
Acceptance criteria: An expired or revoked token is rejected even if its signature is otherwise valid.

### 14. [PRUTL] FastAPI gateway skeleton — `/authorize`
**Labels:** `prutl`, `priority:p0` · **Depends on:** #13

What: `prutl/src/gateway/` — the core endpoint agents call before acting.
Tasks:
- [ ] `pip install fastapi uvicorn`
- [ ] `/authorize` endpoint: verify identity, (temporarily) hardcode an allow/deny, return decision
- [ ] OpenAPI docs auto-generated and reachable
Acceptance criteria: A test client can call `/authorize` and get a correctly-shaped response.

### 15. [PRUTL] OPA integration
**Labels:** `prutl`, `priority:p0` · **Depends on:** #14

What: Replace the hardcoded decision in #14 with a real call to OPA, loaded with a bundle (test bundle first, real PolicyIQ bundle once #11 lands).
Tasks:
- [ ] OPA running via Compose (#3)
- [ ] `/authorize` builds the OPA input shape (master plan §12.3) and calls OPA
- [ ] ≥5 hand-written test cases covering allow and deny
Acceptance criteria: PRUTL returns a correct allow/deny for all test cases against a hand-written test policy.

### 16. [PRUTL] Hash-chained + signed audit log
**Labels:** `prutl`, `priority:p0` · **Depends on:** #2, #15

What: `prutl/src/audit/` — every decision writes an append-only, hash-chained, signed Postgres row.
Tasks:
- [ ] Audit table with `prev_hash`, `this_hash`, signature columns
- [ ] `REVOKE UPDATE, DELETE` on the audit table's app role + a rejecting trigger as defense in depth
- [ ] Standalone chain-verification function (this becomes `scripts/verify_audit_chain.py`)
Acceptance criteria: Tampering a row directly in Postgres is detected by the verification function on the next run.

### 17. [PRUTL] NATS event publisher
**Labels:** `prutl`, `priority:p0` · **Depends on:** #2, #15

What: Fire-and-forget publish of every decision to NATS JetStream — must not block the `/authorize` response if NATS is briefly unavailable.
Tasks:
- [ ] `pip install nats-py`
- [ ] Publish after audit write, async, non-blocking
- [ ] Test: kill NATS mid-request, confirm `/authorize` still responds correctly
Acceptance criteria: The non-blocking behavior is covered by an explicit test, not just assumed.

### 18. [PRUTL] Admin API — suspend/throttle/revoke
**Labels:** `prutl`, `priority:p1` · **Depends on:** #16

What: `prutl/src/admin/` — endpoints KALKI (and a human operator) will call.
Tasks:
- [ ] `POST /admin/agents/{id}/suspend`, `/throttle`, `/revoke`, `/reinstate`
- [ ] Every admin action is itself audit-logged
Acceptance criteria: A suspended agent's next `/authorize` call is denied.

### 19. [PRUTL] Per-agent rate limiting
**Labels:** `prutl`, `priority:p1` · **Depends on:** #14

What: In-process token-bucket or sliding-window counter per agent (no separate service needed at this scale — see master plan §6.2 reasoning).
Tasks:
- [ ] Configurable requests/window per agent
- [ ] Exceeding it returns a throttled response, not a hard error
Acceptance criteria: A scripted burst of requests gets throttled at the configured limit.

---

## Member C — KALKI

### 20. [KALKI] NATS consumer skeleton
**Labels:** `kalki`, `priority:p0` · **Depends on:** #2

What: `kalki/src/consumer/` — subscribe to the action-event stream. Start against hand-written synthetic events before PRUTL's real ones exist (#17).
Tasks:
- [ ] `pip install nats-py`
- [ ] Consumer group setup, JetStream durable subscription
- [ ] Deserialize into the shared `Event` schema
Acceptance criteria: Consumer correctly processes a batch of hand-written synthetic events.

### 21. [KALKI] Rolling per-agent baseline engine
**Labels:** `kalki`, `priority:p0` · **Depends on:** #20

What: `kalki/src/scoring/` (or a new `baseline/`) — per-agent rolling window of request rate, resource diversity, action-type mix.
Tasks:
- [ ] In-memory rolling window, periodic Postgres snapshot (survive restarts)
- [ ] Unit tests on window behavior (rolls off old data correctly)
Acceptance criteria: Baseline correctly reflects a scripted sequence of synthetic events.

### 22. [KALKI] Rule-based + threshold detectors
**Labels:** `kalki`, `priority:p0` · **Depends on:** #20

What: `kalki/src/detectors/` — policy-violation counter, rate/threshold detector (master plan §13.2).
Tasks:
- [ ] Each detector as an independently testable function
- [ ] Configurable thresholds (not hardcoded)
Acceptance criteria: Each detector has its own unit tests with clear trigger/no-trigger cases.

### 23. [KALKI] Statistical (rolling z-score) detector
**Labels:** `kalki`, `priority:p1` · **Depends on:** #21

What: Flags resource-access patterns that deviate from an agent's own baseline.
Tasks:
- [ ] z-score (or similar) over the rolling baseline
- [ ] Tunable sensitivity
Acceptance criteria: Fires on a scripted "sudden pattern shift" synthetic sequence, stays quiet on a scripted "steady normal" sequence.

### 24. [KALKI] Risk scoring engine
**Labels:** `kalki`, `priority:p0` · **Depends on:** #22, #23

What: `kalki/src/scoring/` — transparent weighted sum → Low/Medium/High/Critical (master plan §13.3).
Tasks:
- [ ] Weighted-sum implementation, weights in a config file (not hardcoded), so Week 12 tuning doesn't need a code change
- [ ] Every score stored with its full `(signal, magnitude, weight, contribution)` list
Acceptance criteria: Given a known set of fired detectors, the score and tier are deterministic and match hand-calculated expectations.

### 25. [KALKI] Response engine
**Labels:** `kalki`, `priority:p1` · **Depends on:** #24, #18 (PRUTL admin API)

What: `kalki/src/response/` — calls PRUTL's admin API when a threshold is crossed.
Tasks:
- [ ] Threshold → action mapping (Medium→throttle, High→suspend, Critical→revoke)
- [ ] Calls PRUTL admin API, logs the response action
Acceptance criteria: A scripted High-risk sequence results in a real suspend call reaching PRUTL.

### 26. [KALKI] Explainability payload
**Labels:** `kalki`, `priority:p1` · **Depends on:** #24

What: The structured signal list is the source of truth; optionally, Qwen3-8B turns it into one narrated sentence.
Tasks:
- [ ] Structured explanation always produced (no LLM dependency for correctness)
- [ ] Optional LLM narration step, must degrade gracefully if Ollama is unavailable
Acceptance criteria: Explanation is present and correct even with the LLM step disabled.

---

## Member D — Sandbox, Benchmarking, Dashboards, DevOps

### 27. [Sandbox] Legitimate agents — Research & Data
**Labels:** `sandbox`, `priority:p0` · **Depends on:** #2

What: `sandbox/agents/research_agent/`, `data_agent/` — LangGraph-based, produce realistic legitimate baseline traffic.
Tasks:
- [ ] `pip install langgraph`
- [ ] Each agent as a small graph performing its role's normal actions
- [ ] Runs standalone first (PRUTL wiring comes in #29-area, once #14 exists)
Acceptance criteria: Each agent runs a scripted loop of in-role actions without errors.

### 28. [Sandbox] Planner & Tool agents (A2A/MCP wiring)
**Labels:** `sandbox`, `priority:p1` · **Depends on:** #27

What: `sandbox/agents/planner_agent/`, `tool_agent/` — Planner delegates via A2A, Tool agent calls tools via MCP.
Tasks:
- [ ] A2A client wiring for Planner→other agents
- [ ] MCP client wiring for Tool agent→tool calls
Acceptance criteria: Planner can delegate a task to another sandboxed agent; Tool agent can invoke at least one mock tool.

### 29. [Sandbox] Compromised & Malicious agent scripts
**Labels:** `sandbox`, `priority:p0` · **Depends on:** #27

What: `sandbox/agents/compromised_agent/`, `malicious_agent/` — the adversarial half of the roster (master plan §14.1).
Tasks:
- [ ] Compromised agent: starts legitimate, drifts on a scripted trigger
- [ ] Malicious agent: attempts attack scenarios from the start
Acceptance criteria: Both agents run standalone and produce the intended behavior pattern.

### 30. [Sandbox] Attack scenario scripts (10 scenarios)
**Labels:** `sandbox`, `priority:p0` · **Depends on:** #29, PRUTL's `/authorize` (#15) for real wiring

What: `sandbox/scenarios/` — the ≥10 scenarios listed in master plan §14.2, each asserting its expected outcome.
Tasks:
- [ ] One script per scenario (unauthorized access, unauthorized tool use, credential misuse, excessive requests, prompt injection, malicious tool invocation, impersonation, repeated violations, suspicious comms, exfiltration attempt)
- [ ] Each scenario runs through the **real** PRUTL, no bypass
- [ ] pytest assertion per scenario on the expected block/alert/log
Acceptance criteria: ≥8 of 10 scenarios pass reproducibly against the integrated stack.

### 31. [Sandbox] Benchmark harness (Test Groups A-E)
**Labels:** `sandbox`, `priority:p0` · **Depends on:** #30

What: `sandbox/benchmark/` — automates Test Groups A-E from master plan §17, outputs precision/recall/F1/latency.
Tasks:
- [ ] Harness runs each group, collects metrics
- [ ] Results written to a committed results file (not just printed and lost)
- [ ] `pip install locust` for the load-testing angle (Group E, latency under concurrency)
Acceptance criteria: A single command produces a results table for Groups A-E.

### 32. [Dashboard] Streamlit operator console
**Labels:** `dashboard`, `priority:p1` · **Depends on:** #18, #24

What: `dashboard/streamlit_app/` — agent list, live risk scores, alert feed, audit search, action buttons.
Tasks:
- [ ] Reads from Postgres + calls PRUTL admin API
- [ ] Suspend/throttle/revoke/reinstate buttons, each with a confirmation step
Acceptance criteria: An operator can see a flagged agent and suspend it from the UI, and that action shows up in the audit log.

### 33. [Dashboard] Grafana telemetry dashboards
**Labels:** `dashboard`, `devops`, `priority:p2` · **Depends on:** #3

What: `dashboard/grafana/` — PRUTL request rate/latency, OPA eval latency, NATS consumer lag, per-service resource use.
Tasks:
- [ ] OpenTelemetry instrumentation added to PRUTL/KALKI (small addition to their own code — coordinate with Members B/C)
- [ ] Prometheus scrape config, Grafana dashboards provisioned from `dashboard/grafana/provisioning/`
Acceptance criteria: At least one real, live metric visible in Grafana.

### 34. [DevOps] Full docker-compose wiring
**Labels:** `devops`, `priority:p1` · **Depends on:** all four services having a working `Dockerfile`

What: Uncomment and wire the `policyiq`/`prutl`/`kalki`/`dashboard` services in `docker-compose.yml` as each becomes containerizable.
Tasks:
- [ ] One service at a time, confirm it builds and starts cleanly
- [ ] Document the full `docker compose up` flow in `docs/setup.md`
Acceptance criteria: `docker compose up` from a clean clone brings up the entire stack.

### 35. [DevOps] Expand CI to integration tests
**Labels:** `devops`, `priority:p2` · **Depends on:** #34

What: Beyond per-service lint/test, add a CI job that brings up the full Compose stack and runs a smoke test.
Tasks:
- [ ] New CI job using `docker compose up` in GitHub Actions
- [ ] Runs at least one end-to-end scenario from #30
Acceptance criteria: CI fails if the integrated stack breaks, not just if one service's unit tests break.
