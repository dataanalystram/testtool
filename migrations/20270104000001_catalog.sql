-- M3 catalog and governance (workstream E). Metadata about data and AI assets; never the data.
--
-- Every table is tenant-scoped (tenant_id defaults to the transaction-bound tenant), RLS ENABLE
-- + FORCE with the permissive isolation policy and the restrictive guard (axiom.apply_tenant_rls),
-- and every foreign key is composite (tenant_id, id) so no row can point into another tenant.
-- Version history, quality results and discovery receipts are append-only. Access-request
-- decisions are bound to the transaction's principal and can never be made by the requester.

CREATE TABLE axiom.catalog_sources (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    name           text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    source_system  text NOT NULL CHECK (source_system ~ '^[a-z][a-z0-9_]{0,39}$'),
    description    text CHECK (length(description) <= 8000),
    connector_id   text CHECK (length(connector_id) BETWEEN 1 AND 128),
    classification text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE axiom.catalog_assets (
    tenant_id                uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                       uuid NOT NULL DEFAULT axiom.new_id(),
    asset_type               text NOT NULL CHECK (asset_type IN ('database', 'schema', 'table', 'view', 'column', 'file', 'api',
                                 'dashboard', 'model', 'agent', 'prompt', 'tool', 'workflow', 'evaluation_dataset', 'process')),
    qualified_name           text NOT NULL CHECK (length(qualified_name) BETWEEN 1 AND 512),
    name                     text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    description              text CHECK (length(description) <= 8000),
    parent_id                uuid,
    source_id                uuid,
    attributes               jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attributes) = 'object'),
    classification           text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    effective_classification text NOT NULL DEFAULT 'internal'
                                 CHECK (effective_classification IN ('public', 'internal', 'confidential', 'restricted')),
    domain                   text CHECK (domain ~ '^[a-z][a-z0-9_]{0,62}$'),
    -- Markings: own, and effective = own + every marking of upstream data (lineage).
    markings                 text[] NOT NULL DEFAULT '{}' CHECK (cardinality(markings) <= 32
                                 AND array_to_string(markings, ',') ~ '^([a-z0-9_-]{1,64}(,[a-z0-9_-]{1,64})*)?$'),
    effective_markings       text[] NOT NULL DEFAULT '{}'
                                 CHECK (array_to_string(effective_markings, ',') ~ '^([a-z0-9_-]{1,64}(,[a-z0-9_-]{1,64})*)?$'),
    certification            text NOT NULL DEFAULT 'draft' CHECK (certification IN ('draft', 'certified', 'deprecated')),
    certification_note       text CHECK (length(certification_note) <= 2000),
    certified_by             text,
    certified_at             timestamptz,
    status                   text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deprecated', 'removed')),
    version                  integer NOT NULL DEFAULT 1 CHECK (version > 0),
    content_sha256           text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    discovered_from          uuid,
    created_by               text NOT NULL,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    search_tsv               tsvector GENERATED ALWAYS AS (
                                 to_tsvector('simple', coalesce(name, '') || ' ' || replace(replace(qualified_name, '.', ' '), '/', ' ')
                                     || ' ' || coalesce(description, ''))) STORED,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, qualified_name),
    FOREIGN KEY (tenant_id, parent_id) REFERENCES axiom.catalog_assets (tenant_id, id),
    FOREIGN KEY (tenant_id, source_id) REFERENCES axiom.catalog_sources (tenant_id, id),
    FOREIGN KEY (tenant_id, discovered_from) REFERENCES axiom.catalog_sources (tenant_id, id),
    CHECK (parent_id IS NULL OR parent_id <> id),
    CHECK (certification <> 'certified' OR (certified_by IS NOT NULL AND certified_at IS NOT NULL))
);
CREATE INDEX catalog_assets_parent_idx ON axiom.catalog_assets (tenant_id, parent_id);
CREATE INDEX catalog_assets_type_idx ON axiom.catalog_assets (tenant_id, asset_type);
CREATE INDEX catalog_assets_source_idx ON axiom.catalog_assets (tenant_id, discovered_from);
CREATE INDEX catalog_assets_search_idx ON axiom.catalog_assets USING gin (search_tsv);

-- Immutable version history (one row per real change, with a canonical snapshot and its hash).
CREATE TABLE axiom.catalog_asset_versions (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    asset_id       uuid NOT NULL,
    version        integer NOT NULL CHECK (version > 0),
    snapshot       jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    change_kind    text NOT NULL CHECK (change_kind IN ('created', 'updated', 'discovered', 'removed')),
    changed_by     text NOT NULL,
    changed_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id, version),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id)
);
CREATE TRIGGER catalog_asset_versions_append_only BEFORE UPDATE OR DELETE ON axiom.catalog_asset_versions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

CREATE TABLE axiom.catalog_owners (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    asset_id     uuid NOT NULL,
    principal_id text NOT NULL CHECK (length(principal_id) BETWEEN 1 AND 256),
    role         text NOT NULL CHECK (role IN ('technical_owner', 'business_owner', 'steward')),
    assigned_by  text NOT NULL,
    assigned_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id, principal_id, role),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id) ON DELETE CASCADE
);
-- At most one technical owner (the hands-on operator used by owner-only policy conditions).
CREATE UNIQUE INDEX catalog_one_technical_owner ON axiom.catalog_owners (tenant_id, asset_id) WHERE role = 'technical_owner';

CREATE TABLE axiom.catalog_tag_policies (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    key            text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]{0,62}$'),
    description    text CHECK (length(description) <= 2000),
    allowed_values text[] NOT NULL DEFAULT '{}' CHECK (cardinality(allowed_values) <= 256),
    assign_roles   text[] NOT NULL CHECK (cardinality(assign_roles) BETWEEN 1 AND 64),
    created_by     text NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key)
);

CREATE TABLE axiom.catalog_asset_tags (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    asset_id    uuid NOT NULL,
    key         text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]{0,62}$'),
    value       text NOT NULL DEFAULT '' CHECK (length(value) <= 128),
    assigned_by text NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id, key, value),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX catalog_asset_tags_key_idx ON axiom.catalog_asset_tags (tenant_id, key, value);

-- Tenant-defined sensitivity labels (built-ins such as pii/pci live in code).
CREATE TABLE axiom.catalog_labels (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    name        text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,39}$'),
    level       text NOT NULL CHECK (level IN ('public', 'internal', 'confidential', 'restricted')),
    description text CHECK (length(description) <= 2000),
    created_by  text NOT NULL,
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE axiom.catalog_asset_labels (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id           uuid NOT NULL DEFAULT axiom.new_id(),
    asset_id     uuid NOT NULL,
    label        text NOT NULL CHECK (label ~ '^[a-z][a-z0-9_]{0,39}$'),
    level        text NOT NULL CHECK (level IN ('public', 'internal', 'confidential', 'restricted')),
    source       text NOT NULL CHECK (source IN ('manual', 'discovered', 'propagated')),
    origin_asset uuid,
    propagate    boolean NOT NULL DEFAULT false,
    assigned_by  text NOT NULL,
    assigned_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, origin_asset) REFERENCES axiom.catalog_assets (tenant_id, id) ON DELETE CASCADE,
    CHECK ((source = 'propagated') = (origin_asset IS NOT NULL)),
    CHECK (source <> 'propagated' OR NOT propagate)
);
CREATE UNIQUE INDEX catalog_asset_labels_direct ON axiom.catalog_asset_labels (tenant_id, asset_id, label) WHERE source <> 'propagated';
CREATE UNIQUE INDEX catalog_asset_labels_propagated ON axiom.catalog_asset_labels (tenant_id, asset_id, label) WHERE source = 'propagated';

CREATE TABLE axiom.catalog_glossaries (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    description text CHECK (length(description) <= 8000),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE axiom.catalog_glossary_categories (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    glossary_id uuid NOT NULL,
    parent_id   uuid,
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    depth       integer NOT NULL CHECK (depth BETWEEN 1 AND 5),
    created_by  text NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, glossary_id) REFERENCES axiom.catalog_glossaries (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, parent_id) REFERENCES axiom.catalog_glossary_categories (tenant_id, id) ON DELETE CASCADE,
    CHECK ((parent_id IS NULL) = (depth = 1))
);
CREATE UNIQUE INDEX catalog_category_name ON axiom.catalog_glossary_categories (tenant_id, glossary_id, coalesce(parent_id, glossary_id), name);

CREATE TABLE axiom.catalog_glossary_terms (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    glossary_id uuid NOT NULL,
    category_id uuid,
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    definition  text NOT NULL CHECK (length(definition) BETWEEN 1 AND 8000),
    status      text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved', 'deprecated')),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, glossary_id, name),
    FOREIGN KEY (tenant_id, glossary_id) REFERENCES axiom.catalog_glossaries (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, category_id) REFERENCES axiom.catalog_glossary_categories (tenant_id, id) ON DELETE SET NULL (category_id)
);

CREATE TABLE axiom.catalog_term_relations (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    source_term uuid NOT NULL,
    relation    text NOT NULL CHECK (relation IN ('synonym', 'antonym', 'related', 'is_a', 'has_a', 'preferred_term', 'replaced_by',
                    'see_also', 'translation', 'valid_value', 'classifies')),
    target_term uuid NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, source_term, relation, target_term),
    FOREIGN KEY (tenant_id, source_term) REFERENCES axiom.catalog_glossary_terms (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_term) REFERENCES axiom.catalog_glossary_terms (tenant_id, id) ON DELETE CASCADE,
    CHECK (source_term <> target_term)
);

CREATE TABLE axiom.catalog_term_assets (
    tenant_id uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    term_id   uuid NOT NULL,
    asset_id  uuid NOT NULL,
    linked_by text NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, term_id, asset_id),
    FOREIGN KEY (tenant_id, term_id) REFERENCES axiom.catalog_glossary_terms (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX catalog_term_assets_asset_idx ON axiom.catalog_term_assets (tenant_id, asset_id);

CREATE TABLE axiom.catalog_lineage_edges (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    source_asset   uuid NOT NULL,
    target_asset   uuid NOT NULL,
    level          text NOT NULL CHECK (level IN ('table', 'column')),
    process_asset  uuid,
    transformation text CHECK (length(transformation) <= 4000),
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, source_asset, target_asset, level),
    FOREIGN KEY (tenant_id, source_asset) REFERENCES axiom.catalog_assets (tenant_id, id),
    FOREIGN KEY (tenant_id, target_asset) REFERENCES axiom.catalog_assets (tenant_id, id),
    FOREIGN KEY (tenant_id, process_asset) REFERENCES axiom.catalog_assets (tenant_id, id),
    CHECK (source_asset <> target_asset)
);
CREATE INDEX catalog_lineage_source_idx ON axiom.catalog_lineage_edges (tenant_id, source_asset);
CREATE INDEX catalog_lineage_target_idx ON axiom.catalog_lineage_edges (tenant_id, target_asset);

CREATE TABLE axiom.catalog_quality_rules (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id         uuid NOT NULL DEFAULT axiom.new_id(),
    asset_id   uuid NOT NULL,
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    kind       text NOT NULL CHECK (kind IN ('not_null', 'unique', 'range', 'freshness', 'row_count', 'pattern')),
    params     jsonb NOT NULL CHECK (jsonb_typeof(params) = 'object'),
    severity   text NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    enabled    boolean NOT NULL DEFAULT true,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, asset_id, name),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id)
);

CREATE TABLE axiom.catalog_quality_results (
    tenant_id uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id        uuid NOT NULL DEFAULT axiom.new_id(),
    rule_id   uuid NOT NULL,
    status    text NOT NULL CHECK (status IN ('pass', 'fail', 'error')),
    observed  jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(observed) = 'object'),
    run_at    timestamptz NOT NULL DEFAULT now(),
    run_by    text NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES axiom.catalog_quality_rules (tenant_id, id)
);
CREATE INDEX catalog_quality_results_rule_idx ON axiom.catalog_quality_results (tenant_id, rule_id, run_at DESC);
CREATE TRIGGER catalog_quality_results_append_only BEFORE UPDATE OR DELETE ON axiom.catalog_quality_results
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

CREATE TABLE axiom.catalog_access_requests (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    asset_id      uuid NOT NULL,
    requester     text NOT NULL CHECK (length(requester) BETWEEN 1 AND 256),
    access        text NOT NULL DEFAULT 'read' CHECK (access IN ('read')),
    reason        text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'cancelled')),
    decided_by    text,
    decided_at    timestamptz,
    decision_note text CHECK (length(decision_note) <= 2000),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id),
    CHECK (decided_by IS NULL OR decided_by <> requester),
    CHECK ((status IN ('approved', 'denied')) = (decided_by IS NOT NULL AND decided_at IS NOT NULL))
);
-- One open request per requester and asset.
CREATE UNIQUE INDEX catalog_one_pending_request ON axiom.catalog_access_requests (tenant_id, asset_id, requester) WHERE status = 'pending';

CREATE TABLE axiom.catalog_access_grants (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id         uuid NOT NULL DEFAULT axiom.new_id(),
    request_id uuid NOT NULL,
    asset_id   uuid NOT NULL,
    grantee    text NOT NULL,
    access     text NOT NULL CHECK (access IN ('read')),
    granted_by text NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, request_id),
    FOREIGN KEY (tenant_id, request_id) REFERENCES axiom.catalog_access_requests (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES axiom.catalog_assets (tenant_id, id),
    CHECK (granted_by <> grantee),
    CHECK (expires_at > granted_at AND expires_at <= granted_at + interval '90 days')
);

-- Principal binding and state machine for access requests (defence in depth behind the API):
-- the requester and the decider are the principal bound to the transaction, a request can only
-- move pending -> approved | denied | cancelled, only the requester cancels, and nobody decides
-- their own request. Grants are issued by the bound principal for an approved request only.
CREATE FUNCTION axiom.catalog_access_request_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_principal text := (SELECT principal_id FROM axiom.current_principal() LIMIT 1);
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'access requests need a principal bound to the transaction' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.requester IS DISTINCT FROM v_principal OR NEW.status <> 'pending' OR NEW.decided_by IS NOT NULL THEN
            RAISE EXCEPTION 'a request is created pending, by its requester' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'access requests cannot be deleted' USING ERRCODE = '42501';
    END IF;
    IF OLD.status <> 'pending' THEN
        RAISE EXCEPTION 'request is %, not pending', OLD.status USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id OR NEW.asset_id IS DISTINCT FROM OLD.asset_id
        OR NEW.requester IS DISTINCT FROM OLD.requester OR NEW.access IS DISTINCT FROM OLD.access OR NEW.reason IS DISTINCT FROM OLD.reason
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'request content is immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.status = 'cancelled' THEN
        IF v_principal IS DISTINCT FROM OLD.requester OR NEW.decided_by IS NOT NULL THEN
            RAISE EXCEPTION 'only the requester cancels a request' USING ERRCODE = '42501';
        END IF;
    ELSIF NEW.status IN ('approved', 'denied') THEN
        IF NEW.decided_by IS DISTINCT FROM v_principal OR v_principal = OLD.requester THEN
            RAISE EXCEPTION 'a request is decided by the bound principal, never by its requester' USING ERRCODE = '42501';
        END IF;
    ELSE
        RAISE EXCEPTION 'invalid transition to %', NEW.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER catalog_access_requests_guard BEFORE INSERT OR UPDATE OR DELETE ON axiom.catalog_access_requests
    FOR EACH ROW EXECUTE FUNCTION axiom.catalog_access_request_guard();

CREATE FUNCTION axiom.catalog_access_grant_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_principal text := (SELECT principal_id FROM axiom.current_principal() LIMIT 1);
    r record;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'grants need a principal bound to the transaction' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        SELECT status, requester, decided_by, asset_id, access INTO r FROM axiom.catalog_access_requests
            WHERE tenant_id = NEW.tenant_id AND id = NEW.request_id;
        IF NOT FOUND OR r.status <> 'approved' OR r.decided_by IS DISTINCT FROM v_principal OR NEW.granted_by IS DISTINCT FROM v_principal
            OR NEW.grantee IS DISTINCT FROM r.requester OR NEW.asset_id IS DISTINCT FROM r.asset_id OR NEW.access IS DISTINCT FROM r.access THEN
            RAISE EXCEPTION 'a grant must match an approved request decided by the bound principal' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'grants cannot be deleted; revoke them' USING ERRCODE = '42501';
    END IF;
    -- Only revocation is allowed after issue.
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR (to_jsonb(NEW) - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at') THEN
        RAISE EXCEPTION 'grants are immutable except for a single revocation' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER catalog_access_grants_guard BEFORE INSERT OR UPDATE OR DELETE ON axiom.catalog_access_grants
    FOR EACH ROW EXECUTE FUNCTION axiom.catalog_access_grant_guard();

-- Discovery receipts: one row per consumed event (idempotency for at-least-once delivery).
CREATE TABLE axiom.catalog_discovery_events (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    event_id        uuid NOT NULL,
    source_id       uuid NOT NULL,
    snapshot_id     text NOT NULL CHECK (length(snapshot_id) BETWEEN 1 AND 128),
    payload_sha256  text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    assets_created  integer NOT NULL CHECK (assets_created >= 0),
    assets_updated  integer NOT NULL CHECK (assets_updated >= 0),
    assets_removed  integer NOT NULL CHECK (assets_removed >= 0),
    consumed_by     text NOT NULL,
    consumed_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, source_id) REFERENCES axiom.catalog_sources (tenant_id, id)
);
CREATE TRIGGER catalog_discovery_events_append_only BEFORE UPDATE OR DELETE ON axiom.catalog_discovery_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.catalog_sources', 'axiom.catalog_assets', 'axiom.catalog_asset_versions', 'axiom.catalog_owners',
    'axiom.catalog_tag_policies', 'axiom.catalog_asset_tags', 'axiom.catalog_labels', 'axiom.catalog_asset_labels',
    'axiom.catalog_glossaries', 'axiom.catalog_glossary_categories', 'axiom.catalog_glossary_terms', 'axiom.catalog_term_relations',
    'axiom.catalog_term_assets', 'axiom.catalog_lineage_edges', 'axiom.catalog_quality_rules', 'axiom.catalog_quality_results',
    'axiom.catalog_access_requests', 'axiom.catalog_access_grants', 'axiom.catalog_discovery_events'
]::regclass[]) AS t;

-- Assets, sources, rules, requests and grants are never hard-deleted by the runtime (soft
-- removal / revocation keeps history auditable); append-only tables get SELECT + INSERT only.
GRANT SELECT, INSERT, UPDATE ON axiom.catalog_sources, axiom.catalog_assets, axiom.catalog_quality_rules,
    axiom.catalog_access_requests, axiom.catalog_access_grants, axiom.catalog_tag_policies, axiom.catalog_labels,
    axiom.catalog_glossaries, axiom.catalog_glossary_categories, axiom.catalog_glossary_terms TO axiom_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON axiom.catalog_owners, axiom.catalog_asset_tags, axiom.catalog_asset_labels,
    axiom.catalog_term_relations, axiom.catalog_term_assets, axiom.catalog_lineage_edges TO axiom_runtime;
GRANT SELECT, INSERT ON axiom.catalog_asset_versions, axiom.catalog_quality_results, axiom.catalog_discovery_events TO axiom_runtime;
