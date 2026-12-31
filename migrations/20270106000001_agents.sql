-- M5 governed agentic execution (workstream G). Agent definitions, kill switches, runs and their
-- audited steps, model-call audit (hashes only), drafts (proposed ontology actions) with a
-- principal-bound review state machine, and the durable agent job queue.
--
-- Every table: tenant_id defaulting to the bound tenant, RLS ENABLE + FORCE via
-- axiom.apply_tenant_rls, tenant-composite foreign keys, no DELETE grant. History tables are
-- append-only. Draft decisions are bound to the transaction's authenticated principal: a
-- decision must be made by an MFA human who is not the requester; edits only by the requester;
-- execution outcomes only by an agent or service principal (the worker).

CREATE TABLE axiom.agent_definitions (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    agent_id         text NOT NULL CHECK (agent_id ~ '^[a-z][a-z0-9_-]{2,63}$'),
    version          integer NOT NULL CHECK (version > 0),
    definition       jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object' AND pg_column_size(definition) <= 65536),
    action_needs     jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(action_needs) = 'array'),
    definition_sha256 text NOT NULL CHECK (definition_sha256 ~ '^[0-9a-f]{64}$'),
    catalog_asset_id uuid,
    created_by       text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_id, version),
    FOREIGN KEY (tenant_id, catalog_asset_id) REFERENCES axiom.catalog_assets (tenant_id, id)
);

CREATE TABLE axiom.agent_kill_switches (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    -- '*' = every agent of the tenant
    scope      text NOT NULL CHECK (scope = '*' OR scope ~ '^[a-z][a-z0-9_-]{2,63}$'),
    engaged    boolean NOT NULL,
    reason     text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, scope)
);

CREATE TABLE axiom.agent_kill_switch_events (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    seq        bigint GENERATED ALWAYS AS IDENTITY,
    scope      text NOT NULL,
    engaged    boolean NOT NULL,
    reason     text NOT NULL,
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, seq)
);

-- Kill switches change only by an MFA-authenticated human bound to the transaction (release also
-- needs the agents.administer capability); every change is copied to the append-only event table.
CREATE FUNCTION axiom.agent_kill_switch_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind <> 'human' OR NOT v_p.principal_mfa THEN
        RAISE EXCEPTION 'kill switches change only by an MFA-authenticated human' USING ERRCODE = '42501';
    END IF;
    IF NEW.changed_by IS DISTINCT FROM v_p.principal_id THEN
        RAISE EXCEPTION 'changed_by must be the bound principal' USING ERRCODE = '42501';
    END IF;
    -- Releasing a switch (resuming agents) additionally needs the 'agents.administer' capability,
    -- bound by the API only after an Administer permit on the agent was redeemed.
    IF NOT NEW.engaged AND NOT ('agents.administer' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]))) THEN
        RAISE EXCEPTION 'releasing a kill switch requires the agents.administer capability' USING ERRCODE = '42501';
    END IF;
    NEW.changed_at := clock_timestamp();
    INSERT INTO axiom.agent_kill_switch_events (tenant_id, scope, engaged, reason, changed_by, changed_at)
    VALUES (NEW.tenant_id, NEW.scope, NEW.engaged, NEW.reason, NEW.changed_by, NEW.changed_at);
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_kill_switches_guard BEFORE INSERT OR UPDATE ON axiom.agent_kill_switches
    FOR EACH ROW EXECUTE FUNCTION axiom.agent_kill_switch_guard();

CREATE TABLE axiom.agent_runs (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    agent_id      text NOT NULL,
    agent_version integer NOT NULL,
    requested_by  text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 256),
    -- Snapshot of the human (roles, clearance, markings, groups) the session acts for.
    human         jsonb NOT NULL CHECK (jsonb_typeof(human) = 'object'),
    task          text NOT NULL CHECK (length(task) BETWEEN 1 AND 4000),
    status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'planning', 'completed', 'failed', 'killed', 'budget_exceeded')),
    outcome       text,
    summary       text CHECK (length(summary) <= 4000),
    tokens        bigint NOT NULL DEFAULT 0 CHECK (tokens >= 0),
    created_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, agent_id, agent_version) REFERENCES axiom.agent_definitions (tenant_id, agent_id, version)
);
CREATE INDEX agent_runs_requester_idx ON axiom.agent_runs (tenant_id, requested_by, created_at DESC);

CREATE TABLE axiom.agent_run_steps (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    run_id          uuid NOT NULL,
    idx             integer NOT NULL CHECK (idx >= 0),
    kind            text NOT NULL CHECK (kind IN ('model', 'tool')),
    name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    outcome         text NOT NULL CHECK (length(outcome) BETWEEN 1 AND 256),
    injection_flags text[] NOT NULL DEFAULT '{}',
    output_sha256   text CHECK (output_sha256 ~ '^[0-9a-f]{64}$'),
    tokens          bigint NOT NULL DEFAULT 0,
    recorded_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, run_id, idx),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.agent_runs (tenant_id, id)
);

-- Model gateway audit: hashes and counts only, never prompt or response text.
CREATE TABLE axiom.agent_model_calls (
    tenant_id           uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    call_id             uuid NOT NULL,
    run_id              uuid,
    principal           text NOT NULL,
    agent_id            text,
    operation           text NOT NULL CHECK (operation IN ('chat', 'complete', 'embed')),
    model_id            text,
    provider_id         text,
    region              text,
    request_sha256      text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    response_sha256     text CHECK (response_sha256 ~ '^[0-9a-f]{64}$'),
    segments_redacted   integer NOT NULL DEFAULT 0,
    response_redactions integer NOT NULL DEFAULT 0,
    input_tokens        integer NOT NULL DEFAULT 0,
    output_tokens       integer NOT NULL DEFAULT 0,
    cost_micros         bigint NOT NULL DEFAULT 0,
    latency_ms          bigint NOT NULL DEFAULT 0,
    outcome             text NOT NULL CHECK (length(outcome) BETWEEN 1 AND 64),
    called_at           timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, call_id),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.agent_runs (tenant_id, id)
);
CREATE INDEX agent_model_calls_day_idx ON axiom.agent_model_calls (tenant_id, called_at);

CREATE TABLE axiom.agent_drafts (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id               uuid NOT NULL DEFAULT axiom.new_id(),
    run_id           uuid NOT NULL,
    agent_id         text NOT NULL,
    requested_by     text NOT NULL,
    proposal_index   integer NOT NULL CHECK (proposal_index >= 0),
    action_type      text NOT NULL CHECK (action_type ~ '^[a-z][a-z0-9_]{0,62}$'),
    parameters       jsonb NOT NULL CHECK (jsonb_typeof(parameters) = 'object' AND pg_column_size(parameters) <= 32768),
    rationale        text NOT NULL CHECK (length(rationale) <= 4000),
    diff             jsonb NOT NULL CHECK (jsonb_typeof(diff) = 'object'),
    -- Objects the plan touches with the version the diff was computed against.
    touched          jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(touched) = 'object'),
    classification   text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings         text[] NOT NULL DEFAULT '{}',
    risk_class       text NOT NULL DEFAULT 'medium' CHECK (risk_class IN ('low', 'medium', 'high')),
    status           text NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('pending_approval', 'changes_requested', 'approved',
                         'rejected', 'cancelled', 'executed', 'failed', 'compensated')),
    version          integer NOT NULL DEFAULT 1 CHECK (version > 0),
    approval_ref     text CHECK (approval_ref ~ '^apr_[0-9a-f]{32}$'),
    approved_version integer,
    decided_by       text,
    decided_at       timestamptz,
    decision_comment text CHECK (length(decision_comment) <= 2000),
    execution        jsonb,
    compensation     jsonb,
    error            text CHECK (length(error) <= 1000),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, run_id, proposal_index),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.agent_runs (tenant_id, id),
    CHECK (decided_by IS NULL OR decided_by <> requested_by),
    CHECK (status NOT IN ('approved', 'executed', 'failed', 'compensated') OR (approval_ref IS NOT NULL AND approved_version IS NOT NULL))
);
CREATE INDEX agent_drafts_status_idx ON axiom.agent_drafts (tenant_id, status, created_at DESC);

CREATE TABLE axiom.agent_draft_events (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    seq         bigint GENERATED ALWAYS AS IDENTITY,
    draft_id    uuid NOT NULL,
    event       text NOT NULL,
    actor       text NOT NULL,
    actor_kind  text NOT NULL,
    from_status text,
    to_status   text NOT NULL,
    version     integer NOT NULL,
    at          timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, seq),
    FOREIGN KEY (tenant_id, draft_id) REFERENCES axiom.agent_drafts (tenant_id, id)
);

-- The draft state machine, bound to the transaction's principal (independent of Rust code).
CREATE FUNCTION axiom.agent_draft_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p      record;
    v_ok     boolean := false;
    v_frozen boolean;
    c_class  constant text[] := ARRAY['public', 'internal', 'confidential', 'restricted'];
    c_risk   constant text[] := ARRAY['low', 'medium', 'high'];
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'agent drafts change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending_approval' OR NEW.version <> 1 OR NEW.decided_by IS NOT NULL OR NEW.approval_ref IS NOT NULL THEN
            RAISE EXCEPTION 'a draft starts pending approval' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.run_id <> OLD.run_id OR NEW.agent_id <> OLD.agent_id OR NEW.requested_by <> OLD.requested_by
       OR NEW.action_type <> OLD.action_type OR NEW.proposal_index <> OLD.proposal_index OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'draft identity is immutable' USING ERRCODE = '42501';
    END IF;
    -- What a reviewer saw (and an approval covers) is frozen outside a requester edit.
    v_frozen := NEW.parameters = OLD.parameters AND NEW.diff = OLD.diff AND NEW.touched = OLD.touched
                AND NEW.rationale = OLD.rationale AND NEW.classification = OLD.classification
                AND NEW.markings = OLD.markings AND NEW.risk_class = OLD.risk_class;
    IF OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status = 'pending_approval' THEN
        -- A requester edit resets every approval field and never lowers the draft's labels
        -- (classification, markings, risk class): repointing a draft cannot hide it from the
        -- labels it already carried.
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.requested_by AND NEW.version = OLD.version + 1
                AND NEW.decided_by IS NULL AND NEW.decided_at IS NULL AND NEW.approval_ref IS NULL AND NEW.approved_version IS NULL
                AND array_position(c_class, NEW.classification) >= array_position(c_class, OLD.classification)
                AND NEW.markings @> OLD.markings
                AND array_position(c_risk, NEW.risk_class) >= array_position(c_risk, OLD.risk_class);
    ELSIF OLD.status = 'pending_approval' AND NEW.status IN ('approved', 'changes_requested')
       OR OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status = 'rejected' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.requested_by
                AND NEW.decided_by = v_p.principal_id AND NEW.version = OLD.version AND v_frozen
                AND (NEW.status <> 'approved' OR (
                    NEW.approval_ref IS NOT NULL AND NEW.approved_version = OLD.version
                    -- the reference must be a live durable approval by THIS principal for exactly
                    -- this agent, Execute, this draft
                    AND EXISTS (SELECT 1 FROM axiom.authz_approvals a
                                WHERE a.tenant_id = OLD.tenant_id AND a.approval_ref = NEW.approval_ref
                                  AND a.requester_id = OLD.agent_id AND a.resource_type = 'ontology_action'
                                  AND a.resource_id = OLD.id::text AND a.verb = 'execute'
                                  AND a.approver_id = v_p.principal_id AND a.revoked_at IS NULL
                                  AND a.expires_at > clock_timestamp())));
    ELSIF OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status = 'cancelled' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.requested_by AND v_frozen;
    ELSIF OLD.status = 'approved' AND NEW.status IN ('executed', 'failed') THEN
        v_ok := v_p.principal_kind IN ('agent', 'service') AND NEW.approval_ref = OLD.approval_ref
                AND NEW.approved_version = OLD.approved_version AND NEW.version = OLD.version AND v_frozen;
    ELSIF OLD.status = 'executed' AND NEW.status = 'compensated' THEN
        -- The worker, or an MFA human who is NOT the requester.
        v_ok := (v_p.principal_kind IN ('agent', 'service')
                 OR (v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.requested_by))
                AND v_frozen AND NEW.approval_ref = OLD.approval_ref AND NEW.version = OLD.version;
    END IF;
    IF NOT v_ok THEN
        RAISE EXCEPTION 'agent draft transition % -> % refused for this principal', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_drafts_guard BEFORE INSERT OR UPDATE ON axiom.agent_drafts
    FOR EACH ROW EXECUTE FUNCTION axiom.agent_draft_guard();

-- Every accepted change is logged (AFTER, so the event can reference the draft row).
CREATE FUNCTION axiom.agent_draft_log() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    INSERT INTO axiom.agent_draft_events (tenant_id, draft_id, event, actor, actor_kind, from_status, to_status, version)
    VALUES (NEW.tenant_id, NEW.id,
            CASE WHEN TG_OP = 'INSERT' THEN 'proposed' WHEN NEW.status = 'pending_approval' THEN 'edited' ELSE NEW.status END,
            v_p.principal_id, v_p.principal_kind, CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE OLD.status END, NEW.status, NEW.version);
    RETURN NULL;
END
$$;
CREATE TRIGGER agent_drafts_log AFTER INSERT OR UPDATE ON axiom.agent_drafts
    FOR EACH ROW EXECUTE FUNCTION axiom.agent_draft_log();

-- Durable agent job queue: claimed with FOR UPDATE SKIP LOCKED under a lease; an expired lease
-- is reclaimable (crash recovery); attempts are counted at claim; a job that reaches
-- max_attempts is dead-lettered (poison handling).
CREATE TABLE axiom.agent_jobs (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id               uuid NOT NULL DEFAULT axiom.new_id(),
    kind             text NOT NULL CHECK (kind IN ('plan', 'execute', 'compensate', 'bench')),
    ref_id           uuid NOT NULL,
    idempotency_key  text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'leased', 'done', 'dead', 'cancelled')),
    attempts         integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts     integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 50),
    available_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner      text,
    lease_expires_at timestamptz,
    last_error       text CHECK (length(last_error) <= 1000),
    created_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at      timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key),
    CHECK (status <> 'leased' OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE INDEX agent_jobs_ready_idx ON axiom.agent_jobs (tenant_id, available_at) WHERE status IN ('queued', 'leased');

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.agent_definitions', 'axiom.agent_kill_switches', 'axiom.agent_kill_switch_events', 'axiom.agent_runs',
    'axiom.agent_run_steps', 'axiom.agent_model_calls', 'axiom.agent_drafts', 'axiom.agent_draft_events', 'axiom.agent_jobs'
]::regclass[]) AS t;

GRANT SELECT, INSERT ON axiom.agent_definitions, axiom.agent_kill_switch_events, axiom.agent_run_steps, axiom.agent_model_calls,
    axiom.agent_draft_events TO axiom_runtime;
GRANT SELECT, INSERT, UPDATE ON axiom.agent_kill_switches, axiom.agent_runs, axiom.agent_drafts, axiom.agent_jobs TO axiom_runtime;

CREATE TRIGGER agent_definitions_append_only BEFORE UPDATE OR DELETE ON axiom.agent_definitions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_kill_switch_events_append_only BEFORE UPDATE OR DELETE ON axiom.agent_kill_switch_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_run_steps_append_only BEFORE UPDATE OR DELETE ON axiom.agent_run_steps
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_model_calls_append_only BEFORE UPDATE OR DELETE ON axiom.agent_model_calls
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_draft_events_append_only BEFORE UPDATE OR DELETE ON axiom.agent_draft_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_drafts_no_delete BEFORE DELETE ON axiom.agent_drafts
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
