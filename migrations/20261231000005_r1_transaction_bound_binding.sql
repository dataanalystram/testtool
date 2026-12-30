-- M0.1 / R1: tenant-binding tokens are bound to ONE transaction id and ONE security scope.
--
-- Problem (R1, found in M0 review): bind_tenant() recorded the token nonce in
-- axiom.tenant_bindings INSIDE the business transaction. A rollback (full, or to a savepoint
-- taken before the bind, or a killed backend) removed the nonce row, so the same token could
-- bind again in a later transaction until it expired (<= 5 min): replay-after-rollback.
--
-- Fix chosen (ADR-007, smallest privilege; evaluated against dblink autonomous writes and a
-- separately committed pre-bind consume step):
--   * Token v2 carries the full 64-bit id of the transaction it may bind (pg_current_xact_id()).
--     Transaction ids are never reused, so once that transaction ends - commit, rollback, or a
--     killed backend - the token can never bind anywhere again. No write has to survive the
--     rollback, so no autonomous transaction, dblink credential, or new privileged role exists.
--   * The pre-bind consume-step design was rejected: under PgBouncer transaction pooling the
--     consume transaction and the business transaction may run on different server sessions.
--   * dblink was rejected: it needs a stored login credential for a second role and a
--     password-authenticated loopback connection from inside the database.
--   * Token v2 is also bound to the deployment and security context: deployment id + isolation
--     mode (from axiom.deployment_identity), current_database() and session_user.
--   * Explicit lifetimes: the TOKEN must be unexpired (<= 5 min, default 60 s) at bind time;
--     the BINDING then lasts until the transaction ends or max_binding_seconds after binding
--     (default 300 s), whichever is first. After the cap, axiom.current_tenant() returns NULL and
--     every tenant policy matches zero rows (fail closed) even inside a still-open transaction.

CREATE TABLE axiom.deployment_identity (
    singleton           boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    deployment_id       text NOT NULL CHECK (deployment_id ~ '^[a-z0-9_-]{1,63}$'),
    isolation           text NOT NULL CHECK (isolation IN ('pooled', 'silo', 'byoc')),
    max_binding_seconds integer NOT NULL DEFAULT 300 CHECK (max_binding_seconds BETWEEN 1 AND 3600),
    configured_at       timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE axiom.deployment_identity IS 'Which deployment/isolation mode this database serves; binding tokens must name it.';

ALTER TABLE axiom.deployment_identity ENABLE ROW LEVEL SECURITY;
ALTER TABLE axiom.deployment_identity FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON axiom.deployment_identity AS PERMISSIVE FOR ALL TO axiom_migrator USING (true) WITH CHECK (true);
CREATE POLICY owner_guard ON axiom.deployment_identity AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (current_user = 'axiom_migrator') WITH CHECK (current_user = 'axiom_migrator');

ALTER TABLE axiom.tenant_bindings ADD COLUMN backend_pid integer NOT NULL DEFAULT pg_backend_pid();

-- Operator path (owner / admin only; no runtime role can execute it).
CREATE FUNCTION axiom.configure_deployment(p_deployment_id text, p_isolation text, p_max_binding_seconds integer DEFAULT 300)
    RETURNS void
    LANGUAGE sql VOLATILE
    SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO axiom.deployment_identity (singleton, deployment_id, isolation, max_binding_seconds)
    VALUES (true, p_deployment_id, p_isolation, p_max_binding_seconds)
    ON CONFLICT (singleton) DO UPDATE
        SET deployment_id = EXCLUDED.deployment_id, isolation = EXCLUDED.isolation,
            max_binding_seconds = EXCLUDED.max_binding_seconds, configured_at = now()
$$;
REVOKE ALL ON FUNCTION axiom.configure_deployment(text, text, integer) FROM PUBLIC;

-- Key rotation: retire a key (its tokens stop binding immediately). Owner / admin only.
CREATE FUNCTION axiom.retire_binding_key(p_key_id text) RETURNS void
    LANGUAGE sql VOLATILE
    SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE axiom.binding_keys SET retired_at = now() WHERE key_id = p_key_id AND retired_at IS NULL
$$;
REVOKE ALL ON FUNCTION axiom.retire_binding_key(text) FROM PUBLIC;

-- The binding is honoured only while its lifetime cap has not passed (fail closed).
CREATE OR REPLACE FUNCTION axiom.current_tenant() RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER PARALLEL RESTRICTED
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT b.tenant_id FROM axiom.tenant_bindings b
    WHERE b.xact = pg_current_xact_id_if_assigned()::text::bigint
      AND b.expires_at > statement_timestamp()
$$;

-- Token v2: v2.<tenant>.<exp>.<nonce>.<xact>.<deployment>.<isolation>.<database>.<role>.<key id>.<hmac>
-- signed (HMAC-SHA256) over the first ten fields joined by '|'. v1 tokens are no longer accepted.
CREATE OR REPLACE FUNCTION axiom.bind_tenant(p_token text) RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_parts   text[] := string_to_array(p_token, '.');
    v_tenant  uuid;
    v_exp     timestamptz;
    v_txtok   bigint;
    v_secret  bytea;
    v_mac     text;
    v_xact    bigint;
    v_status  text;
    v_bound   uuid;
    v_dep     record;
BEGIN
    -- coalesce(): a NULL comparison must never let a malformed token fall through.
    IF p_token IS NULL OR length(p_token) > 768 OR coalesce(array_length(v_parts, 1), 0) <> 11
       OR coalesce(v_parts[1], '') <> 'v2'
       OR coalesce(v_parts[4], '') !~ '^[0-9a-f]{32,64}$'
       OR coalesce(v_parts[5], '') !~ '^[0-9]{1,19}$'
       OR coalesce(v_parts[6], '') !~ '^[a-z0-9_-]{1,63}$'
       OR coalesce(v_parts[7], '') !~ '^(pooled|silo|byoc)$'
       OR coalesce(v_parts[8], '') !~ '^[a-z0-9_-]{1,63}$'
       OR coalesce(v_parts[9], '') !~ '^[a-z0-9_-]{1,63}$'
       OR coalesce(v_parts[10], '') !~ '^[A-Za-z0-9_-]{1,64}$'
       OR coalesce(v_parts[11], '') !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'tenant binding rejected: malformed token' USING ERRCODE = '42501';
    END IF;
    BEGIN
        v_tenant := v_parts[2]::uuid;
        v_exp := to_timestamp(v_parts[3]::bigint);
        v_txtok := v_parts[5]::bigint;
    EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'tenant binding rejected: malformed token' USING ERRCODE = '42501';
    END;
    IF v_tenant IS NULL OR v_exp IS NULL OR v_exp <= clock_timestamp() OR v_exp > clock_timestamp() + interval '5 minutes' THEN
        RAISE EXCEPTION 'tenant binding rejected: expired or over-long token' USING ERRCODE = '42501';
    END IF;
    SELECT secret INTO v_secret FROM axiom.binding_keys WHERE key_id = v_parts[10] AND retired_at IS NULL;
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'tenant binding rejected: unknown key' USING ERRCODE = '42501';
    END IF;
    v_mac := encode(extensions.hmac(convert_to(array_to_string(v_parts[1:10], '|'), 'UTF8'), v_secret, 'sha256'), 'hex');
    -- Compare digests of the MACs, not the MACs, so comparison time leaks nothing useful.
    IF extensions.digest(v_mac, 'sha256') <> extensions.digest(v_parts[11], 'sha256') THEN
        RAISE EXCEPTION 'tenant binding rejected: bad signature' USING ERRCODE = '42501';
    END IF;

    -- Security scope: this deployment, this isolation mode, this database, this login.
    SELECT deployment_id, isolation, max_binding_seconds INTO v_dep FROM axiom.deployment_identity WHERE singleton;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant binding rejected: deployment identity not configured' USING ERRCODE = '42501';
    END IF;
    IF v_parts[6] <> v_dep.deployment_id OR v_parts[7] <> v_dep.isolation THEN
        RAISE EXCEPTION 'tenant binding rejected: token scoped to another deployment' USING ERRCODE = '42501';
    END IF;
    IF v_parts[8] <> current_database()::text THEN
        RAISE EXCEPTION 'tenant binding rejected: token scoped to another database' USING ERRCODE = '42501';
    END IF;
    IF v_parts[9] <> session_user::text THEN
        RAISE EXCEPTION 'tenant binding rejected: token scoped to another database role' USING ERRCODE = '42501';
    END IF;

    -- Transaction binding: the token names exactly this transaction (ids are never reused).
    v_xact := pg_current_xact_id()::text::bigint;
    IF v_txtok <> v_xact THEN
        RAISE EXCEPTION 'tenant binding rejected: token bound to another transaction' USING ERRCODE = '42501';
    END IF;
    SELECT tenant_id INTO v_bound FROM axiom.tenant_bindings WHERE xact = v_xact;
    IF v_bound IS NOT NULL THEN
        RAISE EXCEPTION 'tenant binding rejected: transaction already bound' USING ERRCODE = '42501';
    END IF;
    BEGIN
        INSERT INTO axiom.tenant_bindings (xact, tenant_id, nonce, expires_at)
        VALUES (v_xact, v_tenant, v_parts[4], clock_timestamp() + make_interval(secs => v_dep.max_binding_seconds));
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

-- Bindings are pruned once their lifetime cap has passed.
CREATE OR REPLACE FUNCTION axiom.prune_tenant_bindings() RETURNS bigint
    LANGUAGE sql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    WITH d AS (DELETE FROM axiom.tenant_bindings WHERE expires_at < now() - interval '1 minute' RETURNING 1)
    SELECT count(*) FROM d
$$;
