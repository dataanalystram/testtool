-- M10: enterprise data intelligence. Versioned discovery snapshots and drift, connector
-- capability versions, connection tests (health), credential references (secret-store names,
-- never values), mapping specs with an approval workflow (author != approver, humans only, MFA
-- for decisions), resumable sync cursors, sync runs, the record ledger (source record -> ontology
-- entity, content hash, tombstones), field-level property provenance (append-only lineage),
-- identity links with a review queue, relationship proposals, data-quality metrics and
-- reconciliation reports. All tables: RLS forced (axiom.apply_tenant_rls), no DELETE grant,
-- actor columns bound to the transaction's principal by triggers.

CREATE FUNCTION axiom.di_actor_guard() RETURNS trigger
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

-- 1. Discovery snapshots (metadata only), numbered per connection.
CREATE TABLE axiom.di_schema_snapshots (
    tenant_id           uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                  uuid NOT NULL DEFAULT axiom.new_id(),
    connector_id        text NOT NULL CHECK (connector_id ~ '^[a-z][a-z0-9_]{0,63}$'),
    connection          text NOT NULL CHECK (connection ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    version             integer NOT NULL CHECK (version >= 1),
    schema              jsonb NOT NULL CHECK (jsonb_typeof(schema) = 'object' AND pg_column_size(schema) <= 67108864),
    fingerprint         text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    object_count        integer NOT NULL CHECK (object_count >= 0),
    custom_object_count integer NOT NULL CHECK (custom_object_count >= 0),
    field_count         integer NOT NULL CHECK (field_count >= 0),
    rejected_count      integer NOT NULL CHECK (rejected_count >= 0),
    capability_version  integer,
    taken_by            text NOT NULL CHECK (length(taken_by) BETWEEN 1 AND 256),
    taken_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, connector_id, connection, version)
);
CREATE TRIGGER di_schema_snapshots_actor BEFORE INSERT ON axiom.di_schema_snapshots
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('taken_by');

-- 2. Drift between consecutive snapshots (one FACT row per changed object).
CREATE TABLE axiom.di_drift_events (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id           uuid NOT NULL DEFAULT axiom.new_id(),
    snapshot_id  uuid NOT NULL,
    previous_id  uuid NOT NULL,
    connector_id text NOT NULL,
    connection   text NOT NULL,
    object       text NOT NULL CHECK (length(object) BETWEEN 1 AND 255),
    change       text NOT NULL CHECK (change IN ('object_added', 'object_removed', 'object_changed')),
    breaking     boolean NOT NULL,
    detail       jsonb NOT NULL CHECK (jsonb_typeof(detail) = 'object'),
    detected_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, snapshot_id, object),
    FOREIGN KEY (tenant_id, snapshot_id) REFERENCES axiom.di_schema_snapshots (tenant_id, id),
    FOREIGN KEY (tenant_id, previous_id) REFERENCES axiom.di_schema_snapshots (tenant_id, id)
);
CREATE INDEX di_drift_events_conn_idx ON axiom.di_drift_events (tenant_id, connector_id, connection, detected_at DESC);

-- 3. Connector capability versions (from the validated manifest; a new fingerprint = new version).
CREATE TABLE axiom.di_capabilities (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    connector_id text NOT NULL CHECK (connector_id ~ '^[a-z][a-z0-9_]{0,63}$'),
    version      integer NOT NULL CHECK (version >= 1),
    fingerprint  text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    descriptor   jsonb NOT NULL CHECK (jsonb_typeof(descriptor) = 'object' AND (descriptor ->> 'writes_enabled') = 'false'),
    recorded_by  text NOT NULL,
    recorded_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, connector_id, version),
    UNIQUE (tenant_id, connector_id, fingerprint)
);
CREATE TRIGGER di_capabilities_actor BEFORE INSERT ON axiom.di_capabilities
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('recorded_by');

-- 4. Connection tests (health history; error class only, never vendor text or secrets).
CREATE TABLE axiom.di_connection_tests (
    tenant_id           uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                  uuid NOT NULL DEFAULT axiom.new_id(),
    connector_id        text NOT NULL CHECK (connector_id ~ '^[a-z][a-z0-9_]{0,63}$'),
    connection          text NOT NULL CHECK (connection ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    kind                text NOT NULL CHECK (kind IN ('test', 'discovery', 'sync')),
    ok                  boolean NOT NULL,
    latency_ms          bigint NOT NULL CHECK (latency_ms >= 0),
    objects_visible     integer,
    error_class         text CHECK (error_class ~ '^[a-z_]{1,40}$'),
    retry_after_seconds bigint,
    tested_by           text NOT NULL,
    tested_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CHECK (ok = (error_class IS NULL))
);
CREATE INDEX di_connection_tests_conn_idx ON axiom.di_connection_tests (tenant_id, connector_id, connection, tested_at DESC);
CREATE TRIGGER di_connection_tests_actor BEFORE INSERT ON axiom.di_connection_tests
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('tested_by');

-- 5. Credential references: the NAME of a secret in the deployment's secret store, versioned by
--    rotation. Never a secret value (the reference pattern cannot hold base64 padding, spaces or
--    long tokens); rotation is an MFA human action.
CREATE TABLE axiom.di_credential_refs (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    connector_id text NOT NULL CHECK (connector_id ~ '^[a-z][a-z0-9_]{0,63}$'),
    connection   text NOT NULL CHECK (connection ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    version      integer NOT NULL CHECK (version >= 1),
    secret_ref   text NOT NULL CHECK (secret_ref ~ '^[a-z0-9][a-z0-9_-]{0,95}$'),
    rotated_by   text NOT NULL,
    rotated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, connector_id, connection, version)
);
CREATE FUNCTION axiom.di_credential_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p   record;
    v_max integer;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind IS DISTINCT FROM 'human' OR v_p.principal_mfa IS NOT TRUE
       OR NEW.rotated_by IS DISTINCT FROM v_p.principal_id THEN
        RAISE EXCEPTION 'credential references are rotated only by the bound MFA human' USING ERRCODE = '42501';
    END IF;
    SELECT max(version) INTO v_max FROM axiom.di_credential_refs
     WHERE tenant_id = NEW.tenant_id AND connector_id = NEW.connector_id AND connection = NEW.connection;
    IF NEW.version <> coalesce(v_max, 0) + 1 THEN
        RAISE EXCEPTION 'credential versions are contiguous' USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER di_credential_refs_guard BEFORE INSERT ON axiom.di_credential_refs
    FOR EACH ROW EXECUTE FUNCTION axiom.di_credential_guard();

-- 6. Mapping versions (immutable content; status moves through the workflow only).
CREATE TABLE axiom.di_mappings (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    mapping_key    text NOT NULL CHECK (mapping_key ~ '^[a-z][a-z0-9_]{2,63}$'),
    version        integer NOT NULL CHECK (version >= 1),
    connector_id   text NOT NULL CHECK (connector_id ~ '^[a-z][a-z0-9_]{0,63}$'),
    connection     text NOT NULL CHECK (connection ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    source_object  text NOT NULL CHECK (length(source_object) BETWEEN 1 AND 255),
    target_type    text NOT NULL CHECK (target_type ~ '^[a-z][a-z0-9_]{0,62}$'),
    spec           jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object' AND pg_column_size(spec) <= 262144),
    spec_sha256    text NOT NULL CHECK (spec_sha256 ~ '^[0-9a-f]{64}$'),
    classification text NOT NULL CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings       text[] NOT NULL DEFAULT '{}',
    status         text NOT NULL CHECK (status IN ('draft', 'in_review', 'approved', 'rejected', 'blocked')),
    snapshot_version integer,
    author         text NOT NULL CHECK (length(author) BETWEEN 1 AND 256),
    submitted_at   timestamptz,
    decided_by     text,
    decided_at     timestamptz,
    decision_note  text CHECK (length(decision_note) <= 2000),
    blocked_reason text CHECK (length(blocked_reason) <= 4000),
    blocked_at     timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, mapping_key, version),
    CHECK (status <> 'approved' OR (decided_by IS NOT NULL AND decided_by <> author))
);
CREATE INDEX di_mappings_source_idx ON axiom.di_mappings (tenant_id, connector_id, connection, source_object);

CREATE FUNCTION axiom.di_mapping_insert_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p      record;
    v_latest record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind IS DISTINCT FROM 'human' OR NEW.author IS DISTINCT FROM v_p.principal_id THEN
        RAISE EXCEPTION 'mapping versions are authored only by the bound human' USING ERRCODE = '42501';
    END IF;
    IF NEW.status <> 'draft' OR NEW.decided_by IS NOT NULL OR NEW.decided_at IS NOT NULL OR NEW.submitted_at IS NOT NULL THEN
        RAISE EXCEPTION 'a mapping version starts as an undecided draft' USING ERRCODE = '42501';
    END IF;
    SELECT version, connector_id, connection, source_object INTO v_latest FROM axiom.di_mappings
     WHERE tenant_id = NEW.tenant_id AND mapping_key = NEW.mapping_key ORDER BY version DESC LIMIT 1;
    IF NOT FOUND THEN
        IF NEW.version <> 1 THEN
            RAISE EXCEPTION 'a new mapping starts at version 1' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.version <= v_latest.version THEN
            RAISE EXCEPTION 'mapping version already exists' USING ERRCODE = '23505';
        END IF;
        IF NEW.version <> v_latest.version + 1 THEN
            RAISE EXCEPTION 'mapping versions are contiguous' USING ERRCODE = '42501';
        END IF;
        IF NEW.connector_id <> v_latest.connector_id OR NEW.connection <> v_latest.connection OR NEW.source_object <> v_latest.source_object THEN
            RAISE EXCEPTION 'a mapping key keeps its source (connector, connection, object)' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER di_mappings_insert_guard BEFORE INSERT ON axiom.di_mappings
    FOR EACH ROW EXECUTE FUNCTION axiom.di_mapping_insert_guard();

CREATE FUNCTION axiom.di_mapping_update_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p record;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'mapping changes need a bound principal' USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.id <> OLD.id OR NEW.mapping_key <> OLD.mapping_key OR NEW.version <> OLD.version
       OR NEW.connector_id <> OLD.connector_id OR NEW.connection <> OLD.connection OR NEW.source_object <> OLD.source_object
       OR NEW.target_type <> OLD.target_type OR NEW.spec <> OLD.spec OR NEW.spec_sha256 <> OLD.spec_sha256
       OR NEW.classification <> OLD.classification OR NEW.markings <> OLD.markings OR NEW.author <> OLD.author
       OR NEW.created_at <> OLD.created_at OR NEW.snapshot_version IS DISTINCT FROM OLD.snapshot_version THEN
        RAISE EXCEPTION 'a mapping version is immutable; only its status moves' USING ERRCODE = '42501';
    END IF;
    IF OLD.status IN ('draft', 'blocked') AND NEW.status = 'in_review' THEN
        IF v_p.principal_kind IS DISTINCT FROM 'human' OR v_p.principal_id IS DISTINCT FROM OLD.author THEN
            RAISE EXCEPTION 'only the human author submits a mapping for review' USING ERRCODE = '42501';
        END IF;
        NEW.submitted_at := now();
        NEW.decided_by := NULL;
        NEW.decided_at := NULL;
    ELSIF OLD.status = 'in_review' AND NEW.status IN ('approved', 'rejected') THEN
        IF v_p.principal_kind IS DISTINCT FROM 'human' OR v_p.principal_mfa IS NOT TRUE THEN
            RAISE EXCEPTION 'only an MFA human decides a mapping' USING ERRCODE = '42501';
        END IF;
        IF v_p.principal_id = OLD.author THEN
            RAISE EXCEPTION 'separation of duties: the author may not decide their own mapping' USING ERRCODE = '42501';
        END IF;
        NEW.decided_by := v_p.principal_id;
        NEW.decided_at := now();
    ELSIF OLD.status = 'approved' AND NEW.status = 'blocked' THEN
        IF NEW.blocked_reason IS NULL OR length(NEW.blocked_reason) = 0 THEN
            RAISE EXCEPTION 'a blocked mapping needs a reason' USING ERRCODE = '23514';
        END IF;
        NEW.blocked_at := now();
    ELSE
        RAISE EXCEPTION 'mapping status % -> % is not allowed', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER di_mappings_update_guard BEFORE UPDATE ON axiom.di_mappings
    FOR EACH ROW EXECUTE FUNCTION axiom.di_mapping_update_guard();

-- 7. Workflow history (append-only).
CREATE TABLE axiom.di_mapping_decisions (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    mapping_id  uuid NOT NULL,
    action      text NOT NULL CHECK (action IN ('create', 'submit', 'approve', 'reject', 'block')),
    from_status text,
    to_status   text NOT NULL,
    actor       text NOT NULL,
    note        text CHECK (length(note) <= 4000),
    decided_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, mapping_id) REFERENCES axiom.di_mappings (tenant_id, id)
);
CREATE TRIGGER di_mapping_decisions_actor BEFORE INSERT ON axiom.di_mapping_decisions
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('actor');

-- 8. Resumable sync cursors (one per mapping key): committed watermark + in-flight run checkpoint.
CREATE TABLE axiom.di_sync_cursors (
    tenant_id            uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    mapping_key          text NOT NULL CHECK (mapping_key ~ '^[a-z][a-z0-9_]{2,63}$'),
    watermark            jsonb,
    run_id               uuid,
    run_mapping_id       uuid,
    run_started_at       timestamptz,
    page_token           jsonb,
    pending_watermark    jsonb,
    run_counts           jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(run_counts) = 'object'),
    last_run_id          uuid,
    last_success_at      timestamptz,
    last_error           text CHECK (last_error ~ '^[a-z_]{1,40}$'),
    retry_after_until    timestamptz,
    consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, mapping_key)
);

-- 9. Finished sync runs (append-only; written once at the end of a run).
CREATE TABLE axiom.di_sync_runs (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                uuid NOT NULL,
    mapping_id        uuid NOT NULL,
    mapping_key       text NOT NULL,
    mapping_version   integer NOT NULL,
    status            text NOT NULL CHECK (status IN ('succeeded', 'failed')),
    counts            jsonb NOT NULL CHECK (jsonb_typeof(counts) = 'object'),
    watermark_before  jsonb,
    watermark_after   jsonb,
    started_at        timestamptz NOT NULL,
    finished_at       timestamptz NOT NULL DEFAULT now(),
    finished_by       text NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, mapping_id) REFERENCES axiom.di_mappings (tenant_id, id)
);
CREATE TRIGGER di_sync_runs_actor BEFORE INSERT ON axiom.di_sync_runs
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('finished_by');

-- 10. Record ledger: source record -> ontology entity (idempotency by content hash; tombstones).
CREATE TABLE axiom.di_record_ledger (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    mapping_key    text NOT NULL,
    record_id      text NOT NULL CHECK (length(record_id) BETWEEN 1 AND 255),
    entity_id      uuid NOT NULL,
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    record_key     text NOT NULL,
    first_run_id   uuid NOT NULL,
    last_run_id    uuid NOT NULL,
    fetched_at     timestamptz NOT NULL,
    deleted_at     timestamptz,
    PRIMARY KEY (tenant_id, mapping_key, record_id),
    FOREIGN KEY (tenant_id, entity_id) REFERENCES axiom.entities (tenant_id, id)
);
CREATE INDEX di_record_ledger_entity_idx ON axiom.di_record_ledger (tenant_id, entity_id);
CREATE FUNCTION axiom.di_ledger_update_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.mapping_key <> OLD.mapping_key OR NEW.record_id <> OLD.record_id
       OR NEW.entity_id <> OLD.entity_id OR NEW.first_run_id <> OLD.first_run_id THEN
        RAISE EXCEPTION 'a ledger row keeps its identity' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER di_record_ledger_update_guard BEFORE UPDATE ON axiom.di_record_ledger
    FOR EACH ROW EXECUTE FUNCTION axiom.di_ledger_update_guard();

-- 11. Field-level provenance (append-only lineage: one row per property per run that wrote it).
CREATE TABLE axiom.di_property_provenance (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    entity_id       uuid NOT NULL,
    property        text NOT NULL CHECK (property ~ '^[a-z][a-z0-9_]{0,62}$'),
    sync_run_id     uuid NOT NULL,
    connector_id    text NOT NULL,
    connection      text NOT NULL,
    source_object   text NOT NULL,
    record_id       text NOT NULL,
    source_field    text NOT NULL,
    transform       text NOT NULL,
    mapping_key     text NOT NULL,
    mapping_version integer NOT NULL,
    value_sha256    text NOT NULL CHECK (value_sha256 ~ '^[0-9a-f]{64}$'),
    fetched_at      timestamptz NOT NULL,
    recorded_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, entity_id, property, sync_run_id),
    FOREIGN KEY (tenant_id, entity_id) REFERENCES axiom.entities (tenant_id, id)
);

-- 12. Identity links (accepted / review queue / rejected) with evidence.
CREATE TABLE axiom.di_identity_links (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    left_entity   uuid NOT NULL,
    left_system   text NOT NULL,
    left_record   text NOT NULL,
    right_entity  uuid NOT NULL,
    right_system  text NOT NULL,
    right_record  text NOT NULL,
    method        text NOT NULL CHECK (method IN ('deterministic', 'fuzzy')),
    score         double precision NOT NULL CHECK (score >= 0 AND score <= 1),
    status        text NOT NULL CHECK (status IN ('accepted', 'review', 'rejected')),
    -- Evidence is attribute + score only: compared (possibly personal) values are never stored.
    evidence      jsonb NOT NULL CHECK (
        jsonb_typeof(evidence) = 'array'
        AND NOT jsonb_path_exists(evidence, '$[*].keyvalue() ? (@.key != "attribute" && @.key != "score")')
    ),
    note          text,
    config_sha256 text NOT NULL CHECK (config_sha256 ~ '^[0-9a-f]{64}$'),
    created_by    text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    decided_by    text,
    decided_at    timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, left_entity, right_entity),
    CHECK (left_entity <> right_entity),
    FOREIGN KEY (tenant_id, left_entity) REFERENCES axiom.entities (tenant_id, id),
    FOREIGN KEY (tenant_id, right_entity) REFERENCES axiom.entities (tenant_id, id)
);
CREATE TRIGGER di_identity_links_actor BEFORE INSERT ON axiom.di_identity_links
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('created_by');
CREATE FUNCTION axiom.di_decision_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p   record;
    v_old jsonb := to_jsonb(OLD);
    v_new jsonb := to_jsonb(NEW);
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind IS DISTINCT FROM 'human' OR v_p.principal_mfa IS NOT TRUE THEN
        RAISE EXCEPTION 'only an MFA human decides %', TG_TABLE_NAME USING ERRCODE = '42501';
    END IF;
    IF (v_old - ARRAY['status', 'decided_by', 'decided_at', 'link_type']) IS DISTINCT FROM (v_new - ARRAY['status', 'decided_by', 'decided_at', 'link_type']) THEN
        RAISE EXCEPTION '% rows change only by a decision', TG_TABLE_NAME USING ERRCODE = '42501';
    END IF;
    IF NOT ((OLD.status IN ('review', 'proposed') AND NEW.status IN ('accepted', 'rejected', 'approved'))
            OR (OLD.status IN ('accepted', 'approved') AND NEW.status = 'rejected')) THEN
        RAISE EXCEPTION 'decision % -> % is not allowed', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    IF (v_old ->> TG_ARGV[0]) = v_p.principal_id THEN
        RAISE EXCEPTION 'separation of duties: the creator may not decide' USING ERRCODE = '42501';
    END IF;
    NEW.decided_by := v_p.principal_id;
    NEW.decided_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER di_identity_links_decision BEFORE UPDATE ON axiom.di_identity_links
    FOR EACH ROW EXECUTE FUNCTION axiom.di_decision_guard('created_by');

-- 13. Relationship proposals from discovery (proposed -> approved / rejected by an MFA human).
CREATE TABLE axiom.di_relationship_proposals (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                uuid NOT NULL DEFAULT axiom.new_id(),
    connector_id      text NOT NULL,
    connection        text NOT NULL,
    proposal_key      text NOT NULL CHECK (length(proposal_key) BETWEEN 3 AND 800),
    from_object       text NOT NULL,
    from_field        text,
    to_object         text NOT NULL,
    cardinality       text NOT NULL CHECK (cardinality IN ('many_to_one', 'one_to_many', 'many_to_many', 'unknown')),
    source            text NOT NULL CHECK (source IN ('reference_field', 'declared')),
    name              text,
    target_discovered boolean NOT NULL,
    snapshot_id       uuid NOT NULL,
    status            text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'approved', 'rejected')),
    link_type         text CHECK (link_type ~ '^[a-z][a-z0-9_]{0,62}$'),
    proposed_by       text NOT NULL,
    proposed_at       timestamptz NOT NULL DEFAULT now(),
    decided_by        text,
    decided_at        timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, connector_id, connection, proposal_key),
    FOREIGN KEY (tenant_id, snapshot_id) REFERENCES axiom.di_schema_snapshots (tenant_id, id),
    CHECK (status <> 'approved' OR link_type IS NOT NULL)
);
CREATE TRIGGER di_relationship_proposals_actor BEFORE INSERT ON axiom.di_relationship_proposals
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('proposed_by');
CREATE TRIGGER di_relationship_proposals_decision BEFORE UPDATE ON axiom.di_relationship_proposals
    FOR EACH ROW EXECUTE FUNCTION axiom.di_decision_guard('proposed_by');

-- 14. Data-quality metrics (append-only).
CREATE TABLE axiom.di_dq_metrics (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    measurement_id uuid NOT NULL,
    mapping_key   text NOT NULL,
    source_object text NOT NULL,
    field         text,
    kind          text NOT NULL CHECK (kind IN ('completeness', 'uniqueness', 'validity', 'freshness')),
    value         double precision,
    threshold     double precision NOT NULL,
    breached      boolean NOT NULL,
    sample_size   bigint NOT NULL CHECK (sample_size >= 0),
    note          text,
    measured_by   text NOT NULL,
    measured_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX di_dq_metrics_mapping_idx ON axiom.di_dq_metrics (tenant_id, mapping_key, measured_at DESC);
CREATE TRIGGER di_dq_metrics_actor BEFORE INSERT ON axiom.di_dq_metrics
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('measured_by');

-- 15. Reconciliation reports (append-only).
CREATE TABLE axiom.di_recon_reports (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id              uuid NOT NULL DEFAULT axiom.new_id(),
    mapping_key     text NOT NULL,
    mapping_version integer NOT NULL,
    in_sync         boolean NOT NULL,
    report          jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object' AND pg_column_size(report) <= 8388608),
    created_by      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE TRIGGER di_recon_reports_actor BEFORE INSERT ON axiom.di_recon_reports
    FOR EACH ROW EXECUTE FUNCTION axiom.di_actor_guard('created_by');

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.di_schema_snapshots', 'axiom.di_drift_events', 'axiom.di_capabilities', 'axiom.di_connection_tests',
    'axiom.di_credential_refs', 'axiom.di_mappings', 'axiom.di_mapping_decisions', 'axiom.di_sync_cursors',
    'axiom.di_sync_runs', 'axiom.di_record_ledger', 'axiom.di_property_provenance', 'axiom.di_identity_links',
    'axiom.di_relationship_proposals', 'axiom.di_dq_metrics', 'axiom.di_recon_reports'
]::regclass[]) AS t;

GRANT SELECT, INSERT ON axiom.di_schema_snapshots, axiom.di_drift_events, axiom.di_capabilities, axiom.di_connection_tests,
    axiom.di_credential_refs, axiom.di_mapping_decisions, axiom.di_sync_runs, axiom.di_property_provenance,
    axiom.di_dq_metrics, axiom.di_recon_reports TO axiom_runtime;
GRANT SELECT, INSERT, UPDATE ON axiom.di_mappings, axiom.di_sync_cursors, axiom.di_record_ledger, axiom.di_identity_links,
    axiom.di_relationship_proposals TO axiom_runtime;

-- Append-only tables reject UPDATE / DELETE; the others reject DELETE (and TRUNCATE everywhere).
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['di_schema_snapshots', 'di_drift_events', 'di_capabilities', 'di_connection_tests', 'di_credential_refs',
                             'di_mapping_decisions', 'di_sync_runs', 'di_property_provenance', 'di_dq_metrics', 'di_recon_reports'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON axiom.%I FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation()', t || '_append_only', t);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['di_mappings', 'di_sync_cursors', 'di_record_ledger', 'di_identity_links', 'di_relationship_proposals'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE DELETE ON axiom.%I FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation()', t || '_no_delete', t);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['di_schema_snapshots', 'di_drift_events', 'di_capabilities', 'di_connection_tests', 'di_credential_refs',
                             'di_mappings', 'di_mapping_decisions', 'di_sync_cursors', 'di_sync_runs', 'di_record_ledger',
                             'di_property_provenance', 'di_identity_links', 'di_relationship_proposals', 'di_dq_metrics', 'di_recon_reports'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON axiom.%I FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation()', t || '_no_truncate', t);
    END LOOP;
END
$$;
