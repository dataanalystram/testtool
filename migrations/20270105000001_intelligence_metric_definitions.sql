-- M4 intelligence (block F): per-tenant metric definitions.
-- Every save is a new immutable version (name, version); only the certification columns may
-- change afterwards, once, by someone other than the author (separation of duties, enforced
-- here as well as in the application). Tenant table: RLS enabled + forced via
-- axiom.apply_tenant_rls; the runtime role gets SELECT / INSERT / UPDATE (no DELETE).

CREATE TABLE axiom.metric_definitions (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id               uuid NOT NULL DEFAULT axiom.new_id(),
    name             text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    version          integer NOT NULL CHECK (version >= 1),
    spec             jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object' AND pg_column_size(spec) <= 131072),
    source_yaml      text NOT NULL CHECK (length(source_yaml) BETWEEN 1 AND 65536),
    spec_sha256      text NOT NULL CHECK (spec_sha256 ~ '^[0-9a-f]{64}$'),
    ontology_version integer,
    created_by       text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at       timestamptz NOT NULL DEFAULT now(),
    certified        boolean NOT NULL DEFAULT false,
    certified_by     text,
    certified_at     timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name, version),
    CHECK ((certified AND certified_by IS NOT NULL AND certified_at IS NOT NULL)
           OR (NOT certified AND certified_by IS NULL AND certified_at IS NULL)),
    -- Separation of duties: the author never certifies their own definition.
    CHECK (certified_by IS NULL OR certified_by <> created_by)
);
CREATE INDEX metric_definitions_name_idx ON axiom.metric_definitions (tenant_id, name, version DESC);

-- Definition columns are immutable; certification is one-way (false -> true).
CREATE FUNCTION axiom.metric_definitions_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id OR NEW.name IS DISTINCT FROM OLD.name
       OR NEW.version IS DISTINCT FROM OLD.version OR NEW.spec IS DISTINCT FROM OLD.spec OR NEW.source_yaml IS DISTINCT FROM OLD.source_yaml
       OR NEW.spec_sha256 IS DISTINCT FROM OLD.spec_sha256 OR NEW.ontology_version IS DISTINCT FROM OLD.ontology_version
       OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'metric definition versions are immutable; save a new version' USING ERRCODE = '42501';
    END IF;
    IF OLD.certified AND (NOT NEW.certified OR NEW.certified_by IS DISTINCT FROM OLD.certified_by
                          OR NEW.certified_at IS DISTINCT FROM OLD.certified_at) THEN
        RAISE EXCEPTION 'certification is final for a metric definition version' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER metric_definitions_immutable BEFORE UPDATE ON axiom.metric_definitions
    FOR EACH ROW EXECUTE FUNCTION axiom.metric_definitions_guard();
CREATE TRIGGER metric_definitions_no_delete BEFORE DELETE ON axiom.metric_definitions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER metric_definitions_no_truncate BEFORE TRUNCATE ON axiom.metric_definitions
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

SELECT axiom.apply_tenant_rls('axiom.metric_definitions');
GRANT SELECT, INSERT, UPDATE ON axiom.metric_definitions TO axiom_runtime;
