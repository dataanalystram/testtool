-- M7b: environment discovery (scheduled read-only inventory, snapshots, schema drift),
-- reconciliation (axiom.reconcile/v1 rules, runs, FACT findings with evidence, fix proposals that
-- reference M5 drafts) and dry-run migration plans. Nothing here writes ontology objects or any
-- external system. All tables: RLS forced (axiom.apply_tenant_rls), no DELETE grant, author
-- columns bound to the transaction's principal by a trigger.

-- Generic guard: column TG_ARGV[0] must equal the bound principal; TG_ARGV[1] = 'human' also
-- requires a human principal, 'service' a service principal.
CREATE FUNCTION axiom.reconcile_actor_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION '% rows are written only with a bound principal', TG_TABLE_NAME USING ERRCODE = '42501';
    END IF;
    IF (to_jsonb(NEW) ->> TG_ARGV[0]) IS DISTINCT FROM v_p.principal_id THEN
        RAISE EXCEPTION '%.% must be the bound principal', TG_TABLE_NAME, TG_ARGV[0] USING ERRCODE = '42501';
    END IF;
    IF TG_NARGS > 1 AND v_p.principal_kind IS DISTINCT FROM TG_ARGV[1] THEN
        RAISE EXCEPTION '% rows are written only by a % principal', TG_TABLE_NAME, TG_ARGV[1] USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

-- Rule versions: immutable, append-only (a change is a new version).
CREATE TABLE axiom.reconcile_rules (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    rule_id           text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{2,63}$'),
    version           integer NOT NULL CHECK (version >= 1),
    definition        jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object' AND pg_column_size(definition) <= 131072),
    definition_sha256 text NOT NULL CHECK (definition_sha256 ~ '^[0-9a-f]{64}$'),
    object_type       text NOT NULL CHECK (length(object_type) BETWEEN 2 AND 64),
    classification    text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings          text[] NOT NULL DEFAULT '{}',
    created_by        text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, rule_id, version)
);
CREATE TRIGGER reconcile_rules_author BEFORE INSERT ON axiom.reconcile_rules
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('created_by', 'human');

-- Explicit edit grants: the author of a rule's CURRENT latest version lets another person add the
-- next version. A grant names the version it was given on, so it lapses when a newer version is
-- added (the new version's author decides again).
CREATE TABLE axiom.reconcile_rule_editors (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    rule_id      text NOT NULL,
    rule_version integer NOT NULL,
    principal_id text NOT NULL CHECK (length(principal_id) BETWEEN 1 AND 256),
    granted_by   text NOT NULL CHECK (length(granted_by) BETWEEN 1 AND 256),
    granted_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, rule_id, rule_version, principal_id),
    FOREIGN KEY (tenant_id, rule_id, rule_version) REFERENCES axiom.reconcile_rules (tenant_id, rule_id, version),
    CHECK (principal_id <> granted_by)
);
CREATE TRIGGER reconcile_rule_editors_granter BEFORE INSERT ON axiom.reconcile_rule_editors
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('granted_by', 'human');

-- Only the author of the latest version may grant, and only on the latest version.
CREATE FUNCTION axiom.reconcile_rule_editor_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_latest record;
BEGIN
    SELECT version, created_by INTO v_latest FROM axiom.reconcile_rules
     WHERE tenant_id = NEW.tenant_id AND rule_id = NEW.rule_id ORDER BY version DESC LIMIT 1;
    IF NOT FOUND OR v_latest.version <> NEW.rule_version OR v_latest.created_by IS DISTINCT FROM NEW.granted_by THEN
        RAISE EXCEPTION 'only the author of a rule''s latest version grants edits on it' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER reconcile_rule_editors_guard BEFORE INSERT ON axiom.reconcile_rule_editors
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_rule_editor_guard();

-- A rule id is taken by its first version. A later version must be the next number and come from
-- the author of the current latest version or a person that author granted edits on it. A
-- version number at or below the latest is a unique violation (409 on the API); anything else is
-- refused (42501). The API creates new rules under server-generated ids, so a caller never learns
-- whether an id they cannot see exists.
CREATE FUNCTION axiom.reconcile_rule_version_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p      record;
    v_latest record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rule versions are written only with a bound principal' USING ERRCODE = '42501';
    END IF;
    SELECT version, created_by INTO v_latest FROM axiom.reconcile_rules
     WHERE tenant_id = NEW.tenant_id AND rule_id = NEW.rule_id ORDER BY version DESC LIMIT 1;
    IF NOT FOUND THEN
        IF NEW.version <> 1 THEN
            RAISE EXCEPTION 'a new rule starts at version 1' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.version <= v_latest.version THEN
        RAISE EXCEPTION 'rule version already exists' USING ERRCODE = '23505';
    END IF;
    IF NEW.version <> v_latest.version + 1 THEN
        RAISE EXCEPTION 'rule versions are contiguous' USING ERRCODE = '42501';
    END IF;
    IF v_latest.created_by = v_p.principal_id OR EXISTS (
        SELECT 1 FROM axiom.reconcile_rule_editors e
         WHERE e.tenant_id = NEW.tenant_id AND e.rule_id = NEW.rule_id AND e.rule_version = v_latest.version
           AND e.principal_id = v_p.principal_id) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'only the author of the latest version (or a person they granted edits) adds a version' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER reconcile_rules_version_guard BEFORE INSERT ON axiom.reconcile_rules
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_rule_version_guard();

-- A run: what its starter saw. `input_entities` lists every record that was visible to the
-- starter and compared (a later reader sees the run only when they can see all of them).
CREATE TABLE axiom.reconcile_runs (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    rule_id        text NOT NULL,
    rule_version   integer NOT NULL,
    started_by     text NOT NULL CHECK (length(started_by) BETWEEN 1 AND 256),
    classification text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings       text[] NOT NULL DEFAULT '{}',
    counts         jsonb NOT NULL CHECK (jsonb_typeof(counts) = 'object'),
    input_entities uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(input_entities) <= 40000),
    started_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, rule_id, rule_version) REFERENCES axiom.reconcile_rules (tenant_id, rule_id, version)
);
CREATE INDEX reconcile_runs_rule_idx ON axiom.reconcile_runs (tenant_id, rule_id, started_at DESC);
CREATE TRIGGER reconcile_runs_starter BEFORE INSERT ON axiom.reconcile_runs
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('started_by');

-- Findings: FACT comparisons of stored values, evidence from both sides, labels = union / max.
CREATE TABLE axiom.reconcile_findings (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    run_id         uuid NOT NULL,
    finding_key    text NOT NULL CHECK (finding_key ~ '^[0-9a-f]{32}$'),
    kind           text NOT NULL CHECK (kind IN ('field_mismatch', 'missing_in_left', 'missing_in_right', 'duplicate_key', 'missing_key')),
    match_key      text NOT NULL CHECK (length(match_key) <= 2048),
    label          text NOT NULL DEFAULT 'FACT' CHECK (label = 'FACT'),
    diffs          jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(diffs) = 'array'),
    evidence       jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'array'),
    entity_ids     uuid[] NOT NULL,
    classification text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings       text[] NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, run_id, finding_key),
    FOREIGN KEY (tenant_id, run_id) REFERENCES axiom.reconcile_runs (tenant_id, id)
);

-- A person's proposal to fix a finding: the M5 draft it created (a different MFA human approves
-- it through the M5 review route; nothing is applied here).
CREATE TABLE axiom.reconcile_fix_proposals (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    finding_id   uuid NOT NULL,
    requested_by text NOT NULL,
    draft_id     uuid NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, finding_id, requested_by),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES axiom.reconcile_findings (tenant_id, id),
    FOREIGN KEY (tenant_id, draft_id) REFERENCES axiom.agent_drafts (tenant_id, id)
);
CREATE TRIGGER reconcile_fix_proposals_requester BEFORE INSERT ON axiom.reconcile_fix_proposals
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('requested_by', 'human');

-- Discovery sources: which connection is inventoried, how often, and the labels its metadata
-- carries. Configured by humans; `next_due_at` / `last_*` advanced by the runner.
CREATE TABLE axiom.discovery_sources (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    name             text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{1,62}$'),
    connector_id     text NOT NULL CHECK (connector_id ~ '^[a-z][a-z0-9_]{1,62}$'),
    interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 300 AND 604800),
    classification   text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings         text[] NOT NULL DEFAULT '{}',
    -- The M3 catalog source this source feeds (NULL = snapshots and drift only, no catalog
    -- ingest). Set only at creation, by a person holding catalog update rights on it, and only
    -- when its connector matches; `catalog_authority` is that person's frozen authority
    -- (re-checked against the live policy on every run).
    catalog_source_id uuid,
    catalog_authority jsonb CHECK (catalog_authority IS NULL OR jsonb_typeof(catalog_authority) = 'object'),
    enabled          boolean NOT NULL DEFAULT true,
    next_due_at      timestamptz NOT NULL DEFAULT now(),
    last_run_at      timestamptz,
    last_status      text CHECK (last_status IS NULL OR length(last_status) <= 400),
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name),
    FOREIGN KEY (tenant_id, catalog_source_id) REFERENCES axiom.catalog_sources (tenant_id, id),
    CHECK ((catalog_source_id IS NULL) = (catalog_authority IS NULL))
);
CREATE TRIGGER discovery_sources_creator BEFORE INSERT ON axiom.discovery_sources
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('created_by', 'human');

-- Classification order (unknown = above restricted: fail closed).
CREATE FUNCTION axiom.reconcile_class_rank(p text) RETURNS integer
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog, pg_temp
AS $$ SELECT COALESCE(array_position(ARRAY['public', 'internal', 'confidential', 'restricted'], p), 99) $$;

-- A catalog link needs the catalog source's connector and labels at least the catalog source's.
CREATE FUNCTION axiom.discovery_source_link_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_c record;
BEGIN
    IF NEW.catalog_source_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT connector_id, classification INTO v_c FROM axiom.catalog_sources
     WHERE tenant_id = NEW.tenant_id AND id = NEW.catalog_source_id;
    IF NOT FOUND OR v_c.connector_id IS DISTINCT FROM NEW.connector_id THEN
        RAISE EXCEPTION 'a discovery source links only to a catalog source of the same connector' USING ERRCODE = '42501';
    END IF;
    IF axiom.reconcile_class_rank(NEW.classification) < axiom.reconcile_class_rank(v_c.classification) THEN
        RAISE EXCEPTION 'a discovery source is labelled at least as high as its catalog source' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER discovery_sources_link_guard BEFORE INSERT ON axiom.discovery_sources
    FOR EACH ROW EXECUTE FUNCTION axiom.discovery_source_link_guard();

-- Snapshots of a source's schema (metadata only: names, types, nullability; never records).
CREATE TABLE axiom.discovery_snapshots (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    source_name text NOT NULL,
    inventory   jsonb NOT NULL CHECK (jsonb_typeof(inventory) = 'object' AND pg_column_size(inventory) <= 8388608),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    object_count integer NOT NULL CHECK (object_count >= 0),
    event_id    uuid,
    taken_by    text NOT NULL,
    taken_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, source_name) REFERENCES axiom.discovery_sources (tenant_id, name)
);
CREATE INDEX discovery_snapshots_source_idx ON axiom.discovery_snapshots (tenant_id, source_name, taken_at DESC);
CREATE TRIGGER discovery_snapshots_taker BEFORE INSERT ON axiom.discovery_snapshots
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('taken_by');

-- Drift between consecutive snapshots (one row per changed object; a FACT).
CREATE TABLE axiom.discovery_drift (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    source_name   text NOT NULL,
    snapshot_id   uuid NOT NULL,
    previous_id   uuid NOT NULL,
    object        text NOT NULL CHECK (length(object) BETWEEN 1 AND 256),
    change        text NOT NULL CHECK (change IN ('object_added', 'object_removed', 'object_changed')),
    breaking      boolean NOT NULL,
    detail        jsonb NOT NULL CHECK (jsonb_typeof(detail) = 'object'),
    detected_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, snapshot_id, object),
    FOREIGN KEY (tenant_id, source_name) REFERENCES axiom.discovery_sources (tenant_id, name),
    FOREIGN KEY (tenant_id, snapshot_id) REFERENCES axiom.discovery_snapshots (tenant_id, id),
    FOREIGN KEY (tenant_id, previous_id) REFERENCES axiom.discovery_snapshots (tenant_id, id)
);
CREATE INDEX discovery_drift_source_idx ON axiom.discovery_drift (tenant_id, source_name, detected_at DESC);

-- Dry-run migration plans (spec, validation result and report; never executed).
CREATE TABLE axiom.migration_plans (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    plan_key       text NOT NULL CHECK (plan_key ~ '^[a-z][a-z0-9_]{2,63}$'),
    source_name    text NOT NULL,
    spec           jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object' AND pg_column_size(spec) <= 262144),
    spec_sha256    text NOT NULL CHECK (spec_sha256 ~ '^[0-9a-f]{64}$'),
    snapshot_id    uuid NOT NULL,
    summary        jsonb NOT NULL CHECK (jsonb_typeof(summary) = 'object'),
    report         jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object' AND pg_column_size(report) <= 8388608),
    classification text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings       text[] NOT NULL DEFAULT '{}',
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, source_name) REFERENCES axiom.discovery_sources (tenant_id, name),
    FOREIGN KEY (tenant_id, snapshot_id) REFERENCES axiom.discovery_snapshots (tenant_id, id)
);
CREATE TRIGGER migration_plans_author BEFORE INSERT ON axiom.migration_plans
    FOR EACH ROW EXECUTE FUNCTION axiom.reconcile_actor_guard('created_by', 'human');

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.reconcile_rules', 'axiom.reconcile_rule_editors', 'axiom.reconcile_runs', 'axiom.reconcile_findings', 'axiom.reconcile_fix_proposals',
    'axiom.discovery_sources', 'axiom.discovery_snapshots', 'axiom.discovery_drift', 'axiom.migration_plans'
]::regclass[]) AS t;

GRANT SELECT, INSERT ON axiom.reconcile_rules, axiom.reconcile_rule_editors, axiom.reconcile_runs, axiom.reconcile_findings, axiom.reconcile_fix_proposals,
    axiom.discovery_snapshots, axiom.discovery_drift, axiom.migration_plans TO axiom_runtime;
GRANT SELECT, INSERT, UPDATE ON axiom.discovery_sources TO axiom_runtime;

CREATE TRIGGER reconcile_rules_append_only BEFORE UPDATE OR DELETE ON axiom.reconcile_rules
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER reconcile_rule_editors_append_only BEFORE UPDATE OR DELETE ON axiom.reconcile_rule_editors
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER reconcile_runs_append_only BEFORE UPDATE OR DELETE ON axiom.reconcile_runs
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER reconcile_findings_append_only BEFORE UPDATE OR DELETE ON axiom.reconcile_findings
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER reconcile_fix_proposals_append_only BEFORE UPDATE OR DELETE ON axiom.reconcile_fix_proposals
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER discovery_snapshots_append_only BEFORE UPDATE OR DELETE ON axiom.discovery_snapshots
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER discovery_drift_append_only BEFORE UPDATE OR DELETE ON axiom.discovery_drift
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER migration_plans_append_only BEFORE UPDATE OR DELETE ON axiom.migration_plans
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER discovery_sources_no_delete BEFORE DELETE ON axiom.discovery_sources
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

-- Discovery sources: identity, labels and catalog link are immutable once created; the runner advances only
-- the schedule / status columns.
CREATE FUNCTION axiom.discovery_source_update_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.name <> OLD.name OR NEW.connector_id <> OLD.connector_id OR NEW.classification <> OLD.classification
       OR NEW.markings <> OLD.markings OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at
       OR NEW.catalog_source_id IS DISTINCT FROM OLD.catalog_source_id OR NEW.catalog_authority IS DISTINCT FROM OLD.catalog_authority THEN
        RAISE EXCEPTION 'a discovery source''s identity and labels are immutable' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER discovery_sources_update_guard BEFORE UPDATE ON axiom.discovery_sources
    FOR EACH ROW EXECUTE FUNCTION axiom.discovery_source_update_guard();
