-- M0 tenancy foundation. Runs as axiom_migrator (owner, NOT superuser, NOT BYPASSRLS).
-- Lessons applied:
--   * tenant context is bound PER TRANSACTION via set_config(..., is_local => true) inside a
--     function; session-level SET leaks across pooled connections (PgBouncer transaction mode).
--   * every tenant table: RLS ENABLE + FORCE, a permissive tenant policy for the runtime role
--     and a RESTRICTIVE guard for everyone (a future permissive policy cannot widen access).
--   * tenant-composite primary/foreign keys so a row can never reference another tenant's row.

-- Current tenant, or NULL when no context is bound (=> policies match zero rows).
CREATE FUNCTION axiom.current_tenant() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    SET search_path = pg_catalog
AS $$ SELECT nullif(current_setting('axiom.tenant_id', true), '')::uuid $$;

CREATE TABLE axiom.tenants (
    id               uuid PRIMARY KEY,
    slug             text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name     text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarding')),
    deployment_model text NOT NULL DEFAULT 'saas' CHECK (deployment_model IN ('saas', 'dedicated', 'byoc')),
    created_at       timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE axiom.tenants IS 'Tenant registry. Visible to the runtime role only for the bound tenant.';

ALTER TABLE axiom.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE axiom.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON axiom.tenants AS PERMISSIVE FOR ALL TO axiom_app, axiom_migrator
    USING (id = axiom.current_tenant()) WITH CHECK (id = axiom.current_tenant());
CREATE POLICY tenant_guard ON axiom.tenants AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (id = axiom.current_tenant()) WITH CHECK (id = axiom.current_tenant());
GRANT SELECT ON axiom.tenants TO axiom_app;

-- Bind the tenant for the CURRENT TRANSACTION ONLY. Fails closed: unknown or non-active
-- tenants raise, so a forged/stale tenant id cannot open a context.
CREATE FUNCTION axiom.set_tenant(p_tenant uuid) RETURNS void
    LANGUAGE plpgsql VOLATILE
    SET search_path = pg_catalog
AS $$
DECLARE
    v_status text;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant id must not be null' USING ERRCODE = '22004';
    END IF;
    PERFORM set_config('axiom.tenant_id', p_tenant::text, true);
    SELECT status INTO v_status FROM axiom.tenants WHERE id = p_tenant;
    IF v_status IS NULL THEN
        PERFORM set_config('axiom.tenant_id', '', true);
        RAISE EXCEPTION 'unknown tenant' USING ERRCODE = '42501';
    ELSIF v_status <> 'active' THEN
        PERFORM set_config('axiom.tenant_id', '', true);
        RAISE EXCEPTION 'tenant is not active' USING ERRCODE = '42501';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION axiom.set_tenant(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.set_tenant(uuid) TO axiom_app;

-- Control-plane provisioning. SECURITY DEFINER so the provisioner role needs no table grants;
-- it binds the new tenant's own context before inserting, so RLS still applies.
CREATE FUNCTION axiom.provision_tenant(p_id uuid, p_slug text, p_display_name text, p_deployment_model text DEFAULT 'saas')
    RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog
AS $$
BEGIN
    PERFORM set_config('axiom.tenant_id', p_id::text, true);
    INSERT INTO axiom.tenants (id, slug, display_name, deployment_model) VALUES (p_id, p_slug, p_display_name, p_deployment_model);
    PERFORM set_config('axiom.tenant_id', '', true);
    RETURN p_id;
END
$$;
REVOKE ALL ON FUNCTION axiom.provision_tenant(uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.provision_tenant(uuid, text, text, text) TO axiom_provisioner;

-- Uniform RLS for tenant tables. Migration-only helper (no EXECUTE for runtime roles).
CREATE FUNCTION axiom.apply_tenant_rls(p_table regclass) RETURNS void
    LANGUAGE plpgsql
    SET search_path = pg_catalog
AS $$
BEGIN
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', p_table);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', p_table);
    EXECUTE format('CREATE POLICY tenant_isolation ON %s AS PERMISSIVE FOR ALL TO axiom_app, axiom_migrator '
                   'USING (tenant_id = axiom.current_tenant()) WITH CHECK (tenant_id = axiom.current_tenant())', p_table);
    EXECUTE format('CREATE POLICY tenant_guard ON %s AS RESTRICTIVE FOR ALL TO axiom_app, axiom_migrator, axiom_provisioner '
                   'USING (tenant_id = axiom.current_tenant()) WITH CHECK (tenant_id = axiom.current_tenant())', p_table);
END
$$;
REVOKE ALL ON FUNCTION axiom.apply_tenant_rls(regclass) FROM PUBLIC;

-- Generic append-only guard.
CREATE FUNCTION axiom.reject_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'table %.% is append-only: % rejected', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END
$$;
