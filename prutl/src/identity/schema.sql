-- PRUTL identity registry (FR-8/FR-9, GitHub issue #12).
-- One row per registered agent. PRUTL stores only public keys — never private keys.
--
--   status      'active' | 'suspended' | 'revoked'   (see AgentStatus in models.py)
--               'suspended' is REVERSIBLE (reinstate()); 'revoked' is not.
--   revoked_at  NULL until revoked, then set by revoke()

CREATE TABLE IF NOT EXISTS agent_registry (
    agent_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'revoked')),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

-- Replay protection for registration (issue #12 follow-up).
-- Every challenge PRUTL issues is recorded here; register() consumes it
-- atomically (UPDATE ... WHERE used = FALSE) inside the same transaction as
-- the agent_registry INSERT, so a captured (public_key, challenge, signature)
-- tuple can never be replayed to mint another identity.
--
--   challenge   the exact challenge string an agent must sign
--   issued_at   when PRUTL generated it
--   expires_at  hard deadline — register() rejects challenges past this
--   used        FALSE -> TRUE exactly once, under a conditional UPDATE

CREATE TABLE IF NOT EXISTS pending_challenges (
    challenge TEXT PRIMARY KEY,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE
);

-- Authentication challenges for token issuance (FR-10/FR-11, issue #13).
-- Bound to a specific agent; issued by request_auth_challenge() and consumed
-- atomically by issue_token() (UPDATE ... WHERE used = FALSE), so a captured
-- (agent_id, challenge, signature) tuple can never be replayed to mint a JWT.
--
--   challenge   the exact challenge string the agent must sign
--   agent_id    the agent this challenge was issued for (FK to agent_registry)
--   issued_at   when PRUTL generated it
--   expires_at  hard deadline — issue_token() rejects challenges past this
--   used        FALSE -> TRUE exactly once, under a conditional UPDATE

CREATE TABLE IF NOT EXISTS auth_challenges (
    challenge TEXT PRIMARY KEY,
    agent_id UUID NOT NULL REFERENCES agent_registry(agent_id),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE
);

-- Per-agent rate-limit overrides (issue #18 throttle / issue #19).
-- A row here overrides PRUTL_RATE_LIMIT_PER_MINUTE for that agent; set via the
-- admin API. Absence means "use the default". prutl_app needs INSERT/UPDATE
-- (upsert) plus SELECT; see db._ensure_app_role().

CREATE TABLE IF NOT EXISTS agent_rate_limits (
    agent_id UUID PRIMARY KEY REFERENCES agent_registry(agent_id),
    requests_per_minute INTEGER NOT NULL CHECK (requests_per_minute >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- All tables use IF NOT EXISTS, so re-running this file on service startup is
-- always safe (no-op once the tables exist).