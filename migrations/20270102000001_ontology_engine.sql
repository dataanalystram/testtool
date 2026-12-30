-- M1 ontology engine storage (PostgreSQL implementation of a storage-independent model).
--
-- The business ontology DEFINITION is a versioned, technology-neutral JSON document validated in
-- Rust (crates/ontology). PostgreSQL stores it, enforces draft/published immutability, and holds
-- the instances: entities (stable ids, source-system ids, provenance, temporal validity,
-- classification, markings) and relationships (typed links with an assertion level:
-- fact | inferred | predicted, confidence and evidence references). Builds on the M0 tables.

CREATE TABLE axiom.ontology_versions (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    version           integer NOT NULL CHECK (version > 0),
    status            text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'superseded')),
    definition        jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
    definition_sha256 text NOT NULL CHECK (definition_sha256 ~ '^[0-9a-f]{64}$'),
    based_on          integer,
    created_by        text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    published_by      text,
    published_at      timestamptz,
    PRIMARY KEY (tenant_id, version)
);
CREATE UNIQUE INDEX ontology_one_published ON axiom.ontology_versions (tenant_id) WHERE status = 'published';

-- Published definitions are immutable; the only permitted change is published -> superseded.
CREATE FUNCTION axiom.ontology_version_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status <> 'draft' THEN
            RAISE EXCEPTION 'published ontology versions cannot be deleted' USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.status = 'superseded' THEN
        RAISE EXCEPTION 'superseded ontology versions are immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'published' AND (NEW.status <> 'superseded' OR NEW.definition IS DISTINCT FROM OLD.definition
        OR NEW.definition_sha256 IS DISTINCT FROM OLD.definition_sha256 OR NEW.published_by IS DISTINCT FROM OLD.published_by) THEN
        RAISE EXCEPTION 'published ontology versions are immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.version IS DISTINCT FROM OLD.version THEN
        RAISE EXCEPTION 'ontology version identity is immutable' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER ontology_versions_guard BEFORE UPDATE OR DELETE ON axiom.ontology_versions
    FOR EACH ROW EXECUTE FUNCTION axiom.ontology_version_guard();

-- Source evidence: what a source system said, when, and its content hash (no bulk payloads).
CREATE TABLE axiom.evidence (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    source_system  text NOT NULL CHECK (source_system ~ '^[a-z][a-z0-9_]{1,40}$'),
    source_object  text NOT NULL CHECK (length(source_object) BETWEEN 1 AND 120),
    source_id      text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 256),
    excerpt        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(excerpt) = 'object'),
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    classification text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    markings       text[] NOT NULL DEFAULT '{}',
    synthetic      boolean NOT NULL DEFAULT false,
    captured_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE axiom.entities
    ADD COLUMN markings         text[] NOT NULL DEFAULT '{}',
    ADD COLUMN provenance       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(provenance) = 'object'),
    ADD COLUMN ontology_version integer,
    ADD COLUMN synthetic        boolean NOT NULL DEFAULT false,
    ADD COLUMN updated_at       timestamptz NOT NULL DEFAULT now();

-- Every source-system identity of an entity (one stable Axiom id, many source ids).
CREATE TABLE axiom.entity_sources (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    entity_id     uuid NOT NULL,
    source_system text NOT NULL CHECK (source_system ~ '^[a-z][a-z0-9_]{1,40}$'),
    source_object text NOT NULL,
    source_id     text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 256),
    evidence_id   uuid,
    PRIMARY KEY (tenant_id, source_system, source_object, source_id),
    FOREIGN KEY (tenant_id, entity_id) REFERENCES axiom.entities (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES axiom.evidence (tenant_id, id)
);
CREATE INDEX entity_sources_entity_idx ON axiom.entity_sources (tenant_id, entity_id);

ALTER TABLE axiom.relationship_types DROP CONSTRAINT relationship_types_cardinality_check;
ALTER TABLE axiom.relationship_types ADD CONSTRAINT relationship_types_cardinality_check
    CHECK (cardinality IN ('one_to_one', 'one_to_many', 'many_to_one', 'many_to_many'));

ALTER TABLE axiom.relationships
    ADD COLUMN assertion    text NOT NULL DEFAULT 'fact' CHECK (assertion IN ('fact', 'inferred', 'predicted')),
    ADD COLUMN confidence   numeric(4, 3) CHECK (confidence BETWEEN 0 AND 1),
    ADD COLUMN provenance   jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(provenance) = 'object'),
    ADD COLUMN evidence_ids uuid[] NOT NULL DEFAULT '{}',
    ADD COLUMN valid_from   timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN valid_to     timestamptz,
    ADD COLUMN synthetic    boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT relationships_assertion_confidence CHECK (assertion = 'fact' OR confidence IS NOT NULL);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY['axiom.ontology_versions', 'axiom.evidence', 'axiom.entity_sources']::regclass[]) AS t;
GRANT SELECT, INSERT, UPDATE, DELETE ON axiom.ontology_versions, axiom.entity_sources TO axiom_runtime;
GRANT SELECT, INSERT ON axiom.evidence TO axiom_runtime;
