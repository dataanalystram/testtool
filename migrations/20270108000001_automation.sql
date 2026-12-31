-- M7 automation: governed workflow definitions (axiom.workflow/v1), durable runs on a
-- PostgreSQL job queue, human approval steps, an in-app notification feed and kill switches.
-- Every data change a workflow makes is an M5 agent draft executed by the M5 governed executor;
-- nothing here writes ontology objects. All tables: RLS forced (axiom.apply_tenant_rls), no
-- DELETE grant, principal-bound guards for the security-relevant transitions.

CREATE TABLE axiom.automation_workflows (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    workflow_id text NOT NULL CHECK (workflow_id ~ '^[a-z][a-z0-9_]{2,63}$'),
    owner_id    text NOT NULL CHECK (length(owner_id) BETWEEN 1 AND 256),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, workflow_id)
);

CREATE TABLE axiom.automation_workflow_versions (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    workflow_id       text NOT NULL,
    version           integer NOT NULL CHECK (version >= 1),
    definition        jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object' AND pg_column_size(definition) <= 262144),
    definition_sha256 text NOT NULL CHECK (definition_sha256 ~ '^[0-9a-f]{64}$'),
    -- Snapshot of the owner (roles, clearance, markings, groups) the workflow runs for, taken
    -- from the owner's validated token when the version was created.
    owner_snapshot    jsonb NOT NULL CHECK (jsonb_typeof(owner_snapshot) = 'object'),
    executor_agent    text NOT NULL,
    agent_version     integer,
    classification    text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings          text[] NOT NULL DEFAULT '{}',
    status            text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'submitted', 'published', 'superseded', 'retired')),
    created_by        text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    submitted_at      timestamptz,
    certified_by      text,
    certified_at      timestamptz,
    PRIMARY KEY (tenant_id, workflow_id, version),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES axiom.automation_workflows (tenant_id, workflow_id),
    -- Separation of duties: the certifier is never the author.
    CHECK (certified_by IS NULL OR certified_by <> created_by),
    CHECK (status NOT IN ('published', 'superseded') OR (certified_by IS NOT NULL AND agent_version IS NOT NULL))
);
CREATE UNIQUE INDEX automation_one_published ON axiom.automation_workflow_versions (tenant_id, workflow_id) WHERE status = 'published';

CREATE FUNCTION axiom.automation_version_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p  record;
    v_ok boolean := false;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'workflow versions change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'draft' OR NEW.certified_by IS NOT NULL OR v_p.principal_kind <> 'human'
           OR NEW.created_by <> v_p.principal_id THEN
            RAISE EXCEPTION 'a workflow version starts as a draft created by the bound human' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.workflow_id <> OLD.workflow_id OR NEW.version <> OLD.version OR NEW.created_by <> OLD.created_by
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'workflow version identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status <> 'draft' AND (NEW.definition <> OLD.definition OR NEW.definition_sha256 <> OLD.definition_sha256
       OR NEW.owner_snapshot <> OLD.owner_snapshot OR NEW.classification <> OLD.classification OR NEW.markings <> OLD.markings
       OR NEW.executor_agent <> OLD.executor_agent) THEN
        RAISE EXCEPTION 'a submitted workflow version is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'draft' AND NEW.status = 'draft' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.created_by AND NEW.certified_by IS NULL;
    ELSIF OLD.status = 'draft' AND NEW.status = 'submitted' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.created_by AND NEW.certified_by IS NULL;
    ELSIF OLD.status = 'submitted' AND NEW.status = 'draft' THEN
        -- returned to the author by a reviewer
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.created_by AND NEW.certified_by IS NULL;
    ELSIF OLD.status = 'submitted' AND NEW.status = 'published' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.created_by
                AND NEW.certified_by = v_p.principal_id AND NEW.certified_at IS NOT NULL
                AND 'automation.certify' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]));
    ELSIF OLD.status = 'published' AND NEW.status IN ('superseded', 'retired') THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND NEW.certified_by = OLD.certified_by;
    END IF;
    IF NOT v_ok THEN
        RAISE EXCEPTION 'workflow version transition % -> % refused for this principal', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_versions_guard BEFORE INSERT OR UPDATE ON axiom.automation_workflow_versions
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_version_guard();

CREATE FUNCTION axiom.automation_owner_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.owner_id <> OLD.owner_id OR NEW.workflow_id <> OLD.workflow_id) THEN
        RAISE EXCEPTION 'workflow owner is immutable' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_workflows_owner BEFORE UPDATE ON axiom.automation_workflows
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_owner_guard();

-- Kill switches: '*' = every workflow of the tenant.
CREATE TABLE axiom.automation_kill_switches (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    scope      text NOT NULL CHECK (scope = '*' OR scope ~ '^[a-z][a-z0-9_]{2,63}$'),
    engaged    boolean NOT NULL,
    reason     text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, scope)
);
CREATE TABLE axiom.automation_kill_switch_events (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    seq        bigint GENERATED ALWAYS AS IDENTITY,
    scope      text NOT NULL,
    engaged    boolean NOT NULL,
    reason     text NOT NULL,
    changed_by text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, seq)
);
CREATE FUNCTION axiom.automation_kill_switch_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind <> 'human' OR NOT v_p.principal_mfa THEN
        RAISE EXCEPTION 'automation kill switches change only by an MFA-authenticated human' USING ERRCODE = '42501';
    END IF;
    IF NEW.changed_by IS DISTINCT FROM v_p.principal_id THEN
        RAISE EXCEPTION 'changed_by must be the bound principal' USING ERRCODE = '42501';
    END IF;
    IF NOT NEW.engaged AND NOT ('automation.administer' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]))) THEN
        RAISE EXCEPTION 'releasing an automation kill switch needs the automation.administer capability' USING ERRCODE = '42501';
    END IF;
    INSERT INTO axiom.automation_kill_switch_events (tenant_id, scope, engaged, reason, changed_by)
    VALUES (NEW.tenant_id, NEW.scope, NEW.engaged, NEW.reason, NEW.changed_by);
    NEW.changed_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_kill_switches_guard BEFORE INSERT OR UPDATE ON axiom.automation_kill_switches
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_kill_switch_guard();

CREATE TABLE axiom.automation_runs (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    workflow_id    text NOT NULL,
    version        integer NOT NULL,
    trigger_kind   text NOT NULL CHECK (trigger_kind IN ('manual', 'schedule', 'business_event', 'insight', 'outcome_breach')),
    -- Idempotency per trigger event: one run per (workflow, trigger_key).
    trigger_key    text NOT NULL CHECK (length(trigger_key) BETWEEN 1 AND 300),
    -- References only (object ids, event ids, inputs as given); never copied object data.
    trigger_ref    jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(trigger_ref) = 'object' AND pg_column_size(trigger_ref) <= 16384),
    started_by     text NOT NULL,
    status         text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'waiting_for_approval', 'succeeded', 'failed',
                                                                    'cancelled', 'compensating', 'compensated')),
    current_step   text,
    outcome        text CHECK (length(outcome) <= 200),
    error          text CHECK (length(error) <= 1000),
    classification text NOT NULL,
    markings       text[] NOT NULL DEFAULT '{}',
    correlation_id text NOT NULL,
    simulated      boolean NOT NULL DEFAULT false CHECK (NOT simulated),
    -- Manual starts: gating and the workflow condition are evaluated by the worker (never in the
    -- start request), so the start answer is the same whatever the hidden data says.
    condition_deferred  boolean NOT NULL DEFAULT false,
    -- Whether the starter's view of the trigger covered the workflow principal's view when the
    -- run was created; when false, a starter who is neither owner nor run reviewer sees no outcome.
    starter_view_covers boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at     timestamptz,
    finished_at    timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, workflow_id, trigger_key),
    FOREIGN KEY (tenant_id, workflow_id, version) REFERENCES axiom.automation_workflow_versions (tenant_id, workflow_id, version)
);
CREATE INDEX automation_runs_active_idx ON axiom.automation_runs (tenant_id, workflow_id)
    WHERE status IN ('pending', 'running', 'waiting_for_approval');
CREATE INDEX automation_runs_created_idx ON axiom.automation_runs (tenant_id, created_at DESC);

CREATE FUNCTION axiom.automation_run_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'workflow runs change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        -- The starter is the bound principal: a human starts as themselves; `trigger:<kind>` runs are
        -- created only by a service principal (trigger ingestion).
        IF NEW.started_by LIKE 'trigger:%' THEN
            IF v_p.principal_kind <> 'service' THEN
                RAISE EXCEPTION 'trigger runs are created only by the trigger service' USING ERRCODE = '42501';
            END IF;
        ELSIF v_p.principal_kind <> 'human' OR NEW.started_by <> v_p.principal_id THEN
            RAISE EXCEPTION 'a run is started by the bound human' USING ERRCODE = '42501';
        END IF;
        IF NEW.status <> 'pending' THEN
            RAISE EXCEPTION 'a run starts pending' USING ERRCODE = '42501';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.id <> OLD.id OR NEW.workflow_id <> OLD.workflow_id OR NEW.version <> OLD.version OR NEW.trigger_key <> OLD.trigger_key
           OR NEW.trigger_ref <> OLD.trigger_ref OR NEW.started_by <> OLD.started_by OR NEW.created_at <> OLD.created_at
           OR NEW.classification <> OLD.classification OR NEW.markings <> OLD.markings
           OR NEW.condition_deferred <> OLD.condition_deferred OR NEW.starter_view_covers <> OLD.starter_view_covers THEN
            RAISE EXCEPTION 'workflow run identity is immutable' USING ERRCODE = '42501';
        END IF;
        IF OLD.status IN ('succeeded', 'compensated') AND NEW.status <> OLD.status THEN
            RAISE EXCEPTION 'a finished workflow run cannot change status' USING ERRCODE = '42501';
        END IF;
        -- Compensation of executed steps is applied by a human (MFA) through the M5 executor.
        IF NEW.status = 'compensated' AND OLD.status <> 'compensated'
           AND NOT (v_p.principal_kind = 'human' AND v_p.principal_mfa) THEN
            RAISE EXCEPTION 'only an MFA-authenticated human marks a run compensated' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_runs_guard BEFORE INSERT OR UPDATE ON axiom.automation_runs
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_run_guard();

CREATE TABLE axiom.automation_run_steps (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    run_id       uuid NOT NULL,
    name         text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,63}$'),
    seq          integer NOT NULL CHECK (seq >= 0),
    kind         text NOT NULL CHECK (kind IN ('action', 'approval', 'wait', 'notify', 'branch')),
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'waiting', 'waiting_for_approval', 'succeeded',
                                                                  'failed', 'skipped', 'cancelled', 'compensated')),
    agent_run_id uuid,
    draft_id     uuid,
    approval_id  uuid,
    wake_at      timestamptz,
    deadline_at  timestamptz,
    detail       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object' AND pg_column_size(detail) <= 65536),
    error        text CHECK (length(error) <= 1000),
    started_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at  timestamptz,
    PRIMARY KEY (tenant_id, run_id, name),
    UNIQUE (tenant_id, run_id, seq),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.automation_runs (tenant_id, id)
);
CREATE UNIQUE INDEX automation_steps_draft_idx ON axiom.automation_run_steps (tenant_id, draft_id) WHERE draft_id IS NOT NULL;

-- A step's success is tied to the evidence that justifies it (independent of the worker code):
-- an action step succeeds only when its M5 draft was EXECUTED at its first version (an edited
-- draft is not the certified action); an approval step only when its approval was approved.
CREATE FUNCTION axiom.automation_step_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'workflow run steps change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status NOT IN ('pending', 'running') THEN
            RAISE EXCEPTION 'a step starts pending or running' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.run_id <> OLD.run_id OR NEW.name <> OLD.name OR NEW.seq <> OLD.seq OR NEW.kind <> OLD.kind
       OR (OLD.draft_id IS NOT NULL AND NEW.draft_id IS DISTINCT FROM OLD.draft_id)
       OR (OLD.approval_id IS NOT NULL AND NEW.approval_id IS DISTINCT FROM OLD.approval_id) THEN
        RAISE EXCEPTION 'step identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.status = 'succeeded' AND OLD.status <> 'succeeded' THEN
        IF NEW.kind = 'action' AND NOT EXISTS (
               SELECT 1 FROM axiom.agent_drafts d
               WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.draft_id AND d.status = 'executed' AND d.version = 1) THEN
            RAISE EXCEPTION 'an action step succeeds only when its draft was executed as proposed' USING ERRCODE = '42501';
        END IF;
        IF NEW.kind = 'approval' AND NOT EXISTS (
               SELECT 1 FROM axiom.automation_approvals a
               WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.approval_id AND a.run_id = NEW.run_id AND a.status = 'approved') THEN
            RAISE EXCEPTION 'an approval step succeeds only on a recorded approval' USING ERRCODE = '42501';
        END IF;
    END IF;
    IF NEW.status = 'compensated' AND OLD.status <> 'compensated' AND NOT (
           v_p.principal_kind = 'human' AND v_p.principal_mfa
           AND EXISTS (SELECT 1 FROM axiom.agent_drafts d
                       WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.draft_id AND d.status = 'compensated')) THEN
        RAISE EXCEPTION 'a step is compensated only by an MFA human after its draft was compensated' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_run_steps_guard BEFORE INSERT OR UPDATE ON axiom.automation_run_steps
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_step_guard();

CREATE TABLE axiom.automation_approvals (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    run_id      uuid NOT NULL,
    step_name   text NOT NULL,
    workflow_id text NOT NULL,
    -- Principals who may never decide this approval (the workflow owner, the run initiator).
    excluded    text[] NOT NULL,
    classification text NOT NULL,
    markings    text[] NOT NULL DEFAULT '{}',
    summary     text NOT NULL CHECK (length(summary) BETWEEN 1 AND 2000),
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired')),
    decided_by  text,
    decided_at  timestamptz,
    comment     text CHECK (length(comment) <= 2000),
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, run_id, step_name),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.automation_runs (tenant_id, id)
);
CREATE FUNCTION axiom.automation_approval_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p  record;
    v_ok boolean := false;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'automation approvals change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' OR NEW.decided_by IS NOT NULL OR cardinality(NEW.excluded) = 0 THEN
            RAISE EXCEPTION 'an approval starts pending and names its excluded principals' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.run_id <> OLD.run_id OR NEW.step_name <> OLD.step_name OR NEW.excluded <> OLD.excluded
       OR NEW.classification <> OLD.classification OR NEW.markings <> OLD.markings OR NEW.summary <> OLD.summary THEN
        RAISE EXCEPTION 'approval identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected') THEN
        -- A different, MFA-authenticated human; never the owner or the initiator (no self-approval).
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND NOT (v_p.principal_id = ANY (OLD.excluded))
                AND NEW.decided_by = v_p.principal_id AND NEW.decided_at IS NOT NULL
                AND 'automation.approve' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]));
    ELSIF OLD.status = 'pending' AND NEW.status = 'expired' THEN
        -- Only the system (the worker) lets an approval expire.
        v_ok := NEW.decided_by IS NULL AND v_p.principal_kind IN ('agent', 'service');
    ELSIF OLD.status = 'pending' AND NEW.status = 'cancelled' THEN
        -- The system, the workflow owner, the run's human starter, or an MFA automation
        -- administrator (cancelling the run).
        v_ok := NEW.decided_by IS NULL AND (
            v_p.principal_kind IN ('agent', 'service')
            OR (v_p.principal_kind = 'human' AND EXISTS (
                    SELECT 1 FROM axiom.automation_runs r
                    JOIN axiom.automation_workflows w ON w.tenant_id = r.tenant_id AND w.workflow_id = r.workflow_id
                    WHERE r.tenant_id = OLD.tenant_id AND r.id = OLD.run_id
                      AND v_p.principal_id IN (r.started_by, w.owner_id)))
            OR (v_p.principal_kind = 'human' AND v_p.principal_mfa
                AND 'automation.administer' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]))));
    END IF;
    IF NOT v_ok THEN
        RAISE EXCEPTION 'automation approval % -> % refused for this principal', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_approvals_guard BEFORE INSERT OR UPDATE ON axiom.automation_approvals
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_approval_guard();

-- In-app notification feed (the only notification channel of this milestone).
CREATE TABLE axiom.automation_notifications (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    run_id      uuid NOT NULL,
    step_name   text NOT NULL,
    workflow_id text NOT NULL,
    recipient   text NOT NULL CHECK (length(recipient) BETWEEN 1 AND 256),
    message     text NOT NULL CHECK (length(message) BETWEEN 1 AND 2000),
    classification text NOT NULL,
    markings    text[] NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, run_id, step_name, recipient),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.automation_runs (tenant_id, id)
);

-- Owner attestation (freshness of the owner's authority). A run acts for its owner with the
-- owner's rights as last ATTESTED from the owner's own validated token: the snapshot taken when the
-- workflow was created, refreshed only by the owner (MFA) through the attest route. Runs and
-- triggers use the attestation only while it is younger than the maximum age enforced in the store
-- (24 h) and no session revocation of the owner was recorded after it; otherwise no run starts
-- and in-flight runs pause until the owner re-attests (or the run times out).
CREATE TABLE axiom.automation_owner_attestations (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    workflow_id text NOT NULL,
    owner_id    text NOT NULL,
    snapshot    jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    mfa         boolean NOT NULL DEFAULT false,
    attested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, workflow_id),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES axiom.automation_workflows (tenant_id, workflow_id)
);
CREATE FUNCTION axiom.automation_attestation_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p     record;
    v_owner text;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind <> 'human' THEN
        RAISE EXCEPTION 'an owner attestation is made only by the bound human owner' USING ERRCODE = '42501';
    END IF;
    SELECT w.owner_id INTO v_owner FROM axiom.automation_workflows w WHERE w.tenant_id = NEW.tenant_id AND w.workflow_id = NEW.workflow_id;
    IF v_owner IS NULL OR v_owner <> v_p.principal_id OR NEW.owner_id <> v_p.principal_id
       OR NEW.snapshot->>'id' IS DISTINCT FROM v_p.principal_id THEN
        RAISE EXCEPTION 'only the workflow owner attests for themselves' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.workflow_id <> OLD.workflow_id OR NEW.tenant_id <> OLD.tenant_id THEN
            RAISE EXCEPTION 'attestation identity is immutable' USING ERRCODE = '42501';
        END IF;
        IF NOT v_p.principal_mfa THEN
            RAISE EXCEPTION 'refreshing an owner attestation needs MFA' USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.mfa := v_p.principal_mfa;
    NEW.attested_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_owner_attestations_guard BEFORE INSERT OR UPDATE ON axiom.automation_owner_attestations
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_attestation_guard();

-- Simulation log: every simulation is recorded (who, which workflow, when) and the per-principal
-- rate limit is counted from it.
CREATE TABLE axiom.automation_simulations (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id           uuid NOT NULL DEFAULT axiom.new_id(),
    workflow_id  text NOT NULL,
    principal_id text NOT NULL CHECK (length(principal_id) BETWEEN 1 AND 256),
    at           timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES axiom.automation_workflows (tenant_id, workflow_id)
);
CREATE INDEX automation_simulations_principal_idx ON axiom.automation_simulations (tenant_id, principal_id, at DESC);
CREATE FUNCTION axiom.automation_simulation_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR NEW.principal_id <> v_p.principal_id THEN
        RAISE EXCEPTION 'a simulation is logged for the bound principal' USING ERRCODE = '42501';
    END IF;
    NEW.at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_simulations_guard BEFORE INSERT ON axiom.automation_simulations
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_simulation_guard();

-- Separation of duties on the write path (M5 drafts a workflow run proposed). The M5 draft guard
-- refuses the requester (= the workflow owner); this guard adds, for drafts referenced by a run
-- step: the run's starter never decides the draft (approve / reject / request changes) and the
-- owner never either; and such a draft is never edited by its requester (the certified definition
-- is what gets approved). Joins through axiom.automation_run_steps (draft_id is unique per tenant).
CREATE FUNCTION axiom.automation_draft_sod_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p   record;
    v_run record;
BEGIN
    IF NEW.status = OLD.status AND NEW.version = OLD.version THEN
        RETURN NEW;
    END IF;
    SELECT r.started_by, w.owner_id INTO v_run
    FROM axiom.automation_run_steps s
    JOIN axiom.automation_runs r ON r.tenant_id = s.tenant_id AND r.id = s.run_id
    JOIN axiom.automation_workflows w ON w.tenant_id = r.tenant_id AND w.workflow_id = r.workflow_id
    WHERE s.tenant_id = OLD.tenant_id AND s.draft_id = OLD.id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'agent drafts change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status IN ('approved', 'rejected', 'changes_requested')
       AND v_p.principal_id IN (v_run.started_by, v_run.owner_id) THEN
        RAISE EXCEPTION 'separation of duties: the workflow owner and the run starter never decide a draft their run proposed'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.version <> OLD.version THEN
        RAISE EXCEPTION 'a draft proposed by a workflow run is decided as proposed; it cannot be edited' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_agent_drafts_sod BEFORE UPDATE ON axiom.agent_drafts
    FOR EACH ROW EXECUTE FUNCTION axiom.automation_draft_sod_guard();

-- Durable job queue (same semantics as axiom.agent_jobs: SKIP LOCKED leases, attempts counted at
-- claim, capped backoff, dead letter, idempotent enqueue).
CREATE TABLE axiom.automation_jobs (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id               uuid NOT NULL DEFAULT axiom.new_id(),
    kind             text NOT NULL CHECK (kind IN ('advance')),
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
CREATE INDEX automation_jobs_ready_idx ON axiom.automation_jobs (tenant_id, available_at) WHERE status IN ('queued', 'leased');

-- Trigger source cursors (business events: (recorded_at, id); outbox: seq).
CREATE TABLE axiom.automation_trigger_cursors (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    source      text NOT NULL CHECK (source IN ('business_events', 'outbox')),
    last_at     timestamptz,
    last_id     uuid,
    last_seq    bigint,
    updated_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, source)
);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.automation_workflows', 'axiom.automation_workflow_versions', 'axiom.automation_kill_switches',
    'axiom.automation_kill_switch_events', 'axiom.automation_runs', 'axiom.automation_run_steps', 'axiom.automation_approvals',
    'axiom.automation_notifications', 'axiom.automation_jobs', 'axiom.automation_trigger_cursors',
    'axiom.automation_owner_attestations', 'axiom.automation_simulations'
]::regclass[]) AS t;

GRANT SELECT, INSERT ON axiom.automation_workflows, axiom.automation_kill_switch_events, axiom.automation_notifications,
    axiom.automation_simulations TO axiom_runtime;
GRANT SELECT, INSERT, UPDATE ON axiom.automation_workflow_versions, axiom.automation_kill_switches, axiom.automation_runs,
    axiom.automation_run_steps, axiom.automation_approvals, axiom.automation_jobs, axiom.automation_trigger_cursors,
    axiom.automation_owner_attestations TO axiom_runtime;

CREATE TRIGGER automation_kill_switch_events_append_only BEFORE UPDATE OR DELETE ON axiom.automation_kill_switch_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_notifications_append_only BEFORE UPDATE OR DELETE ON axiom.automation_notifications
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_versions_no_delete BEFORE DELETE ON axiom.automation_workflow_versions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_runs_no_delete BEFORE DELETE ON axiom.automation_runs
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_run_steps_no_delete BEFORE DELETE ON axiom.automation_run_steps
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_simulations_append_only BEFORE UPDATE OR DELETE ON axiom.automation_simulations
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_owner_attestations_no_delete BEFORE DELETE ON axiom.automation_owner_attestations
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER automation_approvals_no_delete BEFORE DELETE ON axiom.automation_approvals
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
