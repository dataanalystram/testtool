-- M0 tenancy foundation. Runs as axiom_migrator (owner, NOT superuser, NOT BYPASSRLS).
-- Compatible with PostgreSQL 17 and 18 (18 is the target; uuidv7() is used when available).
--
-- Tenant context design (lessons from the 28 Dec 2026 shared-database attack test, where an
-- attacker able to run SQL switched tenant by setting a session variable):
--   * Policies NEVER read a client-settable GUC. axiom.current_tenant() looks up the tenant
--     bound to the CURRENT TOP-LEVEL TRANSACTION ID in axiom.tenant_bindings.
--   * Only axiom.bind_tenant(token) (SECURITY DEFINER) can insert a binding, and only for a
--     token HMAC-signed with a key the runtime role cannot read, unexpired (<= 5 min), with a
--     single-use nonce, for an active tenant, and at most one tenant per transaction.
--   * The binding dies with the transaction (it is keyed by xid), so nothing leaks across
--     pooled connections or PgBouncer transaction pooling.
--   * Every tenant table: RLS ENABLE + FORCE, a permissive tenant policy for the runtime role
--     and a RESTRICTIVE guard (a future permissive policy cannot widen access).
--   * Tenant-composite primary/foreign keys so a row can never reference another tenant's row.

-- Time-ordered ids on PG18 (uuidv7), random v4 ids on PG17.
DO $$
BEGIN
    IF current_setting('server_version_num')::int >= 180000 THEN
        EXECUTE 'CREATE FUNCTION axiom.new_id() RETURNS uuid LANGUAGE sql VOLATILE AS ''SELECT uuidv7()''';
    ELSE
        EXECUTE 'CREATE FUNCTION axiom.new_id() RETURNS uuid LANGUAGE sql VOLATILE AS ''SELECT gen_random_uuid()''';
    END IF;
END
$$;

-- Signing keys for tenant-binding tokens. Readable only by the owner (via SECURITY DEFINER).
CREATE TABLE axiom.binding_keys (
    key_id     text PRIMARY KEY CHECK (key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    secret     bytea NOT NULL CHECK (octet_length(secret) >= 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz
);

-- Active bindings, keyed by top-level transaction id. UNLOGGED: bindings are only meaningful
-- for in-flight transactions, which do not survive a crash anyway.
CREATE UNLOGGED TABLE axiom.tenant_bindings (
    xact       bigint PRIMARY KEY,
    tenant_id  uuid NOT NULL,
    nonce      text NOT NULL UNIQUE,
    bound_at   timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX tenant_bindings_expiry_idx ON axiom.tenant_bindings (expires_at);

-- Owner-only tables still get RLS so the catalog conformance test holds uniformly.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['axiom.binding_keys', 'axiom.tenant_bindings'] LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY owner_only ON %s AS PERMISSIVE FOR ALL TO axiom_migrator USING (true) WITH CHECK (true)', t);
        EXECUTE format('CREATE POLICY owner_guard ON %s AS RESTRICTIVE FOR ALL TO PUBLIC USING (current_user = ''axiom_migrator'') WITH CHECK (current_user = ''axiom_migrator'')', t);
    END LOOP;
END
$$;

-- The tenant bound to this transaction, or NULL (=> every tenant policy matches zero rows).
-- Client-settable GUCs are deliberately NOT consulted.
CREATE FUNCTION axiom.current_tenant() RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER PARALLEL RESTRICTED
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT b.tenant_id FROM axiom.tenant_bindings b
    WHERE b.xact = pg_current_xact_id_if_assigned()::text::bigint
$$;
REVOKE ALL ON FUNCTION axiom.current_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.current_tenant() TO axiom_runtime, axiom_provisioner;

CREATE TABLE axiom.tenants (
    id               uuid PRIMARY KEY,
    slug             text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name     text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarding')),
    deployment_model text NOT NULL DEFAULT 'pooled' CHECK (deployment_model IN ('pooled', 'silo', 'byoc')),
    created_at       timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE axiom.tenants IS 'Tenant registry. Visible to the runtime role only for the bound tenant.';

ALTER TABLE axiom.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE axiom.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON axiom.tenants AS PERMISSIVE FOR ALL TO axiom_runtime, axiom_migrator
    USING (id = (SELECT axiom.current_tenant())) WITH CHECK (id = (SELECT axiom.current_tenant()));
CREATE POLICY tenant_guard ON axiom.tenants AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (id = (SELECT axiom.current_tenant())) WITH CHECK (id = (SELECT axiom.current_tenant()));
GRANT SELECT ON axiom.tenants TO axiom_runtime;

-- Install / rotate a binding key (operator path; the runtime role cannot call it).
CREATE FUNCTION axiom.install_binding_key(p_key_id text, p_secret bytea) RETURNS void
    LANGUAGE sql VOLATILE
    SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO axiom.binding_keys (key_id, secret) VALUES (p_key_id, p_secret)
    ON CONFLICT (key_id) DO UPDATE SET secret = EXCLUDED.secret, retired_at = NULL
$$;
REVOKE ALL ON FUNCTION axiom.install_binding_key(text, bytea) FROM PUBLIC;

-- Bind this transaction to a tenant. Token format (produced by axiom-tenancy):
--   v1.<tenant uuid>.<expiry unix seconds>.<nonce hex>.<key id>.<hex HMAC-SHA256>
-- signed over 'v1|<tenant>|<expiry>|<nonce>|<key id>'.
CREATE FUNCTION axiom.bind_tenant(p_token text) RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_parts  text[] := string_to_array(p_token, '.');
    v_tenant uuid;
    v_exp    timestamptz;
    v_secret bytea;
    v_mac    text;
    v_xact   bigint;
    v_status text;
    v_bound  uuid;
BEGIN
    -- coalesce(): a NULL comparison must never let a malformed token fall through.
    IF p_token IS NULL OR length(p_token) > 512 OR coalesce(array_length(v_parts, 1), 0) <> 6
       OR coalesce(v_parts[1], '') <> 'v1' OR coalesce(v_parts[4], '') !~ '^[0-9a-f]{32,64}$'
       OR coalesce(v_parts[5], '') !~ '^[A-Za-z0-9_-]{1,64}$' OR coalesce(v_parts[6], '') !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'tenant binding rejected: malformed token' USING ERRCODE = '42501';
    END IF;
    BEGIN
        v_tenant := v_parts[2]::uuid;
        v_exp := to_timestamp(v_parts[3]::bigint);
    EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'tenant binding rejected: malformed token' USING ERRCODE = '42501';
    END;
    IF v_tenant IS NULL OR v_exp IS NULL OR v_exp <= clock_timestamp() OR v_exp > clock_timestamp() + interval '5 minutes' THEN
        RAISE EXCEPTION 'tenant binding rejected: expired or over-long token' USING ERRCODE = '42501';
    END IF;
    SELECT secret INTO v_secret FROM axiom.binding_keys WHERE key_id = v_parts[5] AND retired_at IS NULL;
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'tenant binding rejected: unknown key' USING ERRCODE = '42501';
    END IF;
    v_mac := encode(extensions.hmac(convert_to(array_to_string(v_parts[1:5], '|'), 'UTF8'), v_secret, 'sha256'), 'hex');
    -- Compare digests of the MACs, not the MACs, so comparison time leaks nothing useful.
    IF extensions.digest(v_mac, 'sha256') <> extensions.digest(v_parts[6], 'sha256') THEN
        RAISE EXCEPTION 'tenant binding rejected: bad signature' USING ERRCODE = '42501';
    END IF;

    v_xact := pg_current_xact_id()::text::bigint;
    SELECT tenant_id INTO v_bound FROM axiom.tenant_bindings WHERE xact = v_xact;
    IF v_bound IS NOT NULL THEN
        RAISE EXCEPTION 'tenant binding rejected: transaction already bound' USING ERRCODE = '42501';
    END IF;
    BEGIN
        INSERT INTO axiom.tenant_bindings (xact, tenant_id, nonce, expires_at) VALUES (v_xact, v_tenant, v_parts[4], v_exp);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'tenant binding rejected: token replayed' USING ERRCODE = '42501';
    END;
    -- Tenant must exist and be active (visible now that the binding exists).
    SELECT status INTO v_status FROM axiom.tenants WHERE id = v_tenant;
    IF v_status IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION 'tenant binding rejected: unknown or inactive tenant' USING ERRCODE = '42501';
    END IF;
    RETURN v_tenant;
END
$$;
REVOKE ALL ON FUNCTION axiom.bind_tenant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.bind_tenant(text) TO axiom_runtime;

-- Housekeeping: drop bindings whose token window has passed (nonces stay until then, which is
-- what makes replay detection effective for the token lifetime).
CREATE FUNCTION axiom.prune_tenant_bindings() RETURNS bigint
    LANGUAGE sql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    WITH d AS (DELETE FROM axiom.tenant_bindings WHERE expires_at < now() - interval '1 minute' RETURNING 1)
    SELECT count(*) FROM d
$$;
REVOKE ALL ON FUNCTION axiom.prune_tenant_bindings() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.prune_tenant_bindings() TO axiom_relay;

-- Control-plane provisioning: binds the new tenant for this transaction itself.
CREATE FUNCTION axiom.provision_tenant(p_id uuid, p_slug text, p_display_name text, p_deployment_model text DEFAULT 'pooled')
    RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO axiom.tenant_bindings (xact, tenant_id, nonce, expires_at)
        VALUES (pg_current_xact_id()::text::bigint, p_id, 'provision-' || replace(p_id::text, '-', ''), now() + interval '1 minute');
    INSERT INTO axiom.tenants (id, slug, display_name, deployment_model) VALUES (p_id, p_slug, p_display_name, p_deployment_model);
    RETURN p_id;
END
$$;
REVOKE ALL ON FUNCTION axiom.provision_tenant(uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.provision_tenant(uuid, text, text, text) TO axiom_provisioner;

-- Uniform RLS for tenant tables. Migration-only helper (no EXECUTE for runtime roles).
CREATE FUNCTION axiom.apply_tenant_rls(p_table regclass) RETURNS void
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', p_table);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', p_table);
    EXECUTE format('CREATE POLICY tenant_isolation ON %s AS PERMISSIVE FOR ALL TO axiom_runtime, axiom_migrator '
                   'USING (tenant_id = (SELECT axiom.current_tenant())) WITH CHECK (tenant_id = (SELECT axiom.current_tenant()))', p_table);
    EXECUTE format('CREATE POLICY tenant_guard ON %s AS RESTRICTIVE FOR ALL TO axiom_runtime, axiom_migrator, axiom_provisioner '
                   'USING (tenant_id = (SELECT axiom.current_tenant())) WITH CHECK (tenant_id = (SELECT axiom.current_tenant()))', p_table);
END
$$;
REVOKE ALL ON FUNCTION axiom.apply_tenant_rls(regclass) FROM PUBLIC;

-- Generic append-only guard.
CREATE FUNCTION axiom.reject_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'table %.% is append-only: % rejected', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END
$$;
