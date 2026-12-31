-- M1 ontology engine, part 2 (block C): entity history, append-only business events and
-- relationship validity. All new tables are tenant tables: RLS enabled + forced via
-- axiom.apply_tenant_rls, tenant-composite foreign keys, runtime gets SELECT/INSERT only.

-- 1. Entity history: the previous row of an entity each time its version changes. Recorded
--    period [recorded_from, recorded_to) is transaction time (when Axiom held that version);
--    valid_from / valid_to are the business validity the row carried.
CREATE TABLE axiom.entity_history (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    entity_id      uuid NOT NULL,
    version        integer NOT NULL,
    object_type_id uuid NOT NULL,
    owner_id       text,
    classification text NOT NULL,
    markings       text[] NOT NULL,
    properties     jsonb NOT NULL,
    provenance     jsonb NOT NULL,
    valid_from     timestamptz NOT NULL,
    valid_to       timestamptz,
    synthetic      boolean NOT NULL,
    recorded_from  timestamptz NOT NULL,
    recorded_to    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, entity_id, version),
    CHECK (recorded_to >= recorded_from),
    FOREIGN KEY (tenant_id, entity_id) REFERENCES axiom.entities (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, object_type_id) REFERENCES axiom.object_types (tenant_id, id)
);
CREATE INDEX entity_history_recorded_idx ON axiom.entity_history (tenant_id, entity_id, recorded_from, recorded_to);
CREATE TRIGGER entity_history_append_only BEFORE UPDATE ON axiom.entity_history
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

-- SECURITY INVOKER: runs as the writer, so RLS applies to the history insert as well.
CREATE FUNCTION axiom.entity_history_capture() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.version IS DISTINCT FROM OLD.version THEN
        INSERT INTO axiom.entity_history (tenant_id, entity_id, version, object_type_id, owner_id, classification, markings,
                                          properties, provenance, valid_from, valid_to, synthetic, recorded_from, recorded_to)
        VALUES (OLD.tenant_id, OLD.id, OLD.version, OLD.object_type_id, OLD.owner_id, OLD.classification, OLD.markings,
                OLD.properties, OLD.provenance, OLD.valid_from, OLD.valid_to, OLD.synthetic, OLD.updated_at,
                greatest(OLD.updated_at, now()));
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER entities_history_capture AFTER UPDATE ON axiom.entities
    FOR EACH ROW EXECUTE FUNCTION axiom.entity_history_capture();

-- 2. Business events: append-only facts about one entity. Ingest is idempotent on
--    (source_system, event_type, source_id).
CREATE TABLE axiom.business_events (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                uuid NOT NULL DEFAULT axiom.new_id(),
    event_type        text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_]{0,62}$'),
    subject_entity_id uuid NOT NULL,
    occurred_at       timestamptz NOT NULL,
    recorded_at       timestamptz NOT NULL DEFAULT now(),
    payload           jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object' AND pg_column_size(payload) <= 65536),
    provenance        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(provenance) = 'object'),
    source_system     text NOT NULL CHECK (source_system ~ '^[a-z][a-z0-9_]{1,40}$'),
    source_id         text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 256),
    evidence_id       uuid,
    ontology_version  integer,
    synthetic         boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, source_system, event_type, source_id),
    -- Retention decision (review #12): events are retained facts, so an entity that events
    -- reference cannot be deleted (RESTRICT; the store maps the violation to 409 Conflict).
    -- Retire such an entity by closing its validity (valid_to) instead.
    FOREIGN KEY (tenant_id, subject_entity_id) REFERENCES axiom.entities (tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES axiom.evidence (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX business_events_subject_idx ON axiom.business_events (tenant_id, subject_entity_id, occurred_at, id);
CREATE TRIGGER business_events_append_only BEFORE UPDATE ON axiom.business_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

-- 3. Relationships: one CURRENT instance per (type, source, target); closed instances
--    (valid_to set) are kept as history. Validity interval must be well-formed.
DO $$
DECLARE c text;
BEGIN
    SELECT con.conname INTO c
    FROM pg_constraint con
    WHERE con.conrelid = 'axiom.relationships'::regclass AND con.contype = 'u'
      AND (SELECT array_agg(a.attname::text ORDER BY a.attname)
           FROM unnest(con.conkey) k JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k)
          = ARRAY['relationship_type_id', 'source_entity_id', 'target_entity_id', 'tenant_id'];
    IF c IS NOT NULL THEN
        EXECUTE format('ALTER TABLE axiom.relationships DROP CONSTRAINT %I', c);
    END IF;
END
$$;
CREATE UNIQUE INDEX relationships_one_current ON axiom.relationships (tenant_id, relationship_type_id, source_entity_id, target_entity_id)
    WHERE valid_to IS NULL;
ALTER TABLE axiom.relationships ADD CONSTRAINT relationships_validity CHECK (valid_to IS NULL OR valid_to > valid_from);
CREATE INDEX relationships_source_valid_idx ON axiom.relationships (tenant_id, source_entity_id, valid_from);
CREATE INDEX relationships_target_valid_idx ON axiom.relationships (tenant_id, target_entity_id, valid_from);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY['axiom.entity_history', 'axiom.business_events']::regclass[]) AS t;
GRANT SELECT, INSERT ON axiom.entity_history, axiom.business_events TO axiom_runtime;

-- 4. Reverse lookups for evidence (an evidence item is shown only when something citing it is
--    visible to the caller).
CREATE INDEX entity_sources_evidence_idx ON axiom.entity_sources (tenant_id, evidence_id) WHERE evidence_id IS NOT NULL;
CREATE INDEX entities_provenance_evidence_idx ON axiom.entities (tenant_id, (provenance->>'evidence_id')) WHERE provenance ? 'evidence_id';
CREATE INDEX business_events_evidence_idx ON axiom.business_events (tenant_id, evidence_id) WHERE evidence_id IS NOT NULL;
CREATE INDEX relationships_evidence_idx ON axiom.relationships USING gin (evidence_ids);
