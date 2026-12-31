-- M0.2 (block A): the single-use permit ledger and the authorization approval store move from
-- per-process memory to PostgreSQL, so every API instance (and delayed jobs) shares them.
--
--   * axiom.permit_redemptions: one row per redeemed permit id (PRIMARY KEY permit_id => a permit
--     can be consumed once across all instances). Written only by axiom.consume_permit()
--     (SECURITY DEFINER) inside the business transaction, so consumption commits or rolls back
--     with the operation it authorised. The principal is checked against the transaction's
--     bound principal (axiom.bind_principal). Append-only.
--   * axiom.authz_approvals: human approvals for approval-gated operations. Written only by
--     axiom.record_authz_approval(): approver = bound principal (human, MFA, capability
--     'authz.approve'), never the requester, never a parameter. Revoked only through
--     axiom.revoke_authz_approval(). Rows are never deleted.
--   * Both are tenant tables: RLS enabled + forced (axiom.apply_tenant_rls); the runtime role has
--     SELECT only.

CREATE TABLE axiom.permit_redemptions (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    permit_id     uuid NOT NULL,
    principal_id  text NOT NULL CHECK (length(principal_id) BETWEEN 1 AND 256),
    verb          text NOT NULL CHECK (verb ~ '^[a-z_]{1,32}$'),
    resource_type text NOT NULL CHECK (length(resource_type) BETWEEN 1 AND 128),
    resource_id   text CHECK (resource_id IS NULL OR length(resource_id) <= 256),
    expires_at    timestamptz NOT NULL,
    redeemed_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (permit_id)
);
CREATE INDEX permit_redemptions_tenant_idx ON axiom.permit_redemptions (tenant_id, redeemed_at);

CREATE TABLE axiom.authz_approvals (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    approval_ref  text NOT NULL CHECK (approval_ref ~ '^apr_[0-9a-f]{32}$'),
    requester_id  text NOT NULL CHECK (length(requester_id) BETWEEN 1 AND 256),
    resource_type text NOT NULL CHECK (length(resource_type) BETWEEN 1 AND 128),
    resource_id   text CHECK (resource_id IS NULL OR length(resource_id) <= 256),
    verb          text NOT NULL CHECK (verb ~ '^[a-z_]{1,32}$'),
    approver_id   text NOT NULL,
    approver_kind text NOT NULL CHECK (approver_kind = 'human'),
    approver_mfa  boolean NOT NULL CHECK (approver_mfa),
    approved_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    revoked_by    text,
    PRIMARY KEY (tenant_id, approval_ref),
    CHECK (approver_id <> requester_id),
    CHECK (expires_at > approved_at AND expires_at <= approved_at + interval '24 hours'),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY['axiom.permit_redemptions', 'axiom.authz_approvals']::regclass[]) AS t;
GRANT SELECT ON axiom.permit_redemptions, axiom.authz_approvals TO axiom_runtime;

CREATE TRIGGER permit_redemptions_append_only BEFORE UPDATE OR DELETE ON axiom.permit_redemptions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER permit_redemptions_no_truncate BEFORE TRUNCATE ON axiom.permit_redemptions
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER authz_approvals_no_delete BEFORE DELETE ON axiom.authz_approvals
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER authz_approvals_no_truncate BEFORE TRUNCATE ON axiom.authz_approvals
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- Consume a permit inside the current tenant-bound transaction. Returns false when the permit
-- was already consumed (by any instance); raises 42501 when the caller is not the permit's
-- principal or the permit is expired / malformed.
CREATE FUNCTION axiom.consume_permit(
    p_permit_id uuid, p_principal text, p_verb text, p_resource_type text, p_resource_id text, p_expires_at timestamptz)
    RETURNS boolean
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'permit redemption requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'permit redemption requires an authenticated principal' USING ERRCODE = '42501';
    END IF;
    IF p_principal IS NULL OR v_p.principal_id <> p_principal THEN
        RAISE EXCEPTION 'permit is bound to another principal' USING ERRCODE = '42501';
    END IF;
    IF p_permit_id IS NULL OR p_verb IS NULL OR p_resource_type IS NULL OR p_expires_at IS NULL THEN
        RAISE EXCEPTION 'malformed permit' USING ERRCODE = '42501';
    END IF;
    IF p_expires_at <= clock_timestamp() OR p_expires_at > clock_timestamp() + interval '1 hour' THEN
        RAISE EXCEPTION 'permit expired or over-long' USING ERRCODE = '42501';
    END IF;
    BEGIN
        INSERT INTO axiom.permit_redemptions (tenant_id, permit_id, principal_id, verb, resource_type, resource_id, expires_at)
        VALUES (v_tenant, p_permit_id, p_principal, p_verb, p_resource_type, p_resource_id, p_expires_at);
    EXCEPTION WHEN unique_violation THEN
        RETURN false;
    END;
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION axiom.consume_permit(uuid, text, text, text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.consume_permit(uuid, text, text, text, text, timestamptz) TO axiom_runtime;

-- Record an approval. The approver is the transaction's bound principal: an MFA human holding
-- the 'authz.approve' capability (granted by the API only after an Approve permit was redeemed).
CREATE FUNCTION axiom.record_authz_approval(
    p_requester text, p_resource_type text, p_resource_id text, p_verb text, p_ttl_seconds integer)
    RETURNS text
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_ref    text;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'approval requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approval requires an authenticated principal' USING ERRCODE = '42501';
    END IF;
    IF v_p.principal_kind <> 'human' OR NOT v_p.principal_mfa OR NOT ('authz.approve' = ANY (v_p.principal_caps)) THEN
        RAISE EXCEPTION 'approval requires an MFA-authenticated human with the authz.approve capability' USING ERRCODE = '42501';
    END IF;
    IF p_requester IS NULL OR p_requester = v_p.principal_id THEN
        RAISE EXCEPTION 'a requester cannot approve their own request' USING ERRCODE = '42501';
    END IF;
    IF p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 86400 THEN
        RAISE EXCEPTION 'approval lifetime must be between 1 second and 24 hours' USING ERRCODE = '22023';
    END IF;
    v_ref := 'apr_' || replace(axiom.new_id()::text, '-', '');
    INSERT INTO axiom.authz_approvals (tenant_id, approval_ref, requester_id, resource_type, resource_id, verb,
                                       approver_id, approver_kind, approver_mfa, approved_at, expires_at)
    VALUES (v_tenant, v_ref, p_requester, p_resource_type, p_resource_id, p_verb,
            v_p.principal_id, 'human', true, clock_timestamp(), clock_timestamp() + make_interval(secs => p_ttl_seconds));
    RETURN v_ref;
END
$$;
REVOKE ALL ON FUNCTION axiom.record_authz_approval(text, text, text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.record_authz_approval(text, text, text, text, integer) TO axiom_runtime;

-- Revoke an approval (the approver, or any MFA human holding 'authz.approve'). Idempotent:
-- returns false when no such unrevoked approval is visible in this tenant.
CREATE FUNCTION axiom.revoke_authz_approval(p_ref text) RETURNS boolean
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_n      integer;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'revocation requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind <> 'human' THEN
        RAISE EXCEPTION 'revocation requires an authenticated human principal' USING ERRCODE = '42501';
    END IF;
    UPDATE axiom.authz_approvals
       SET revoked_at = clock_timestamp(), revoked_by = v_p.principal_id
     WHERE tenant_id = v_tenant AND approval_ref = p_ref AND revoked_at IS NULL
       AND (approver_id = v_p.principal_id OR (v_p.principal_mfa AND 'authz.approve' = ANY (v_p.principal_caps)));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n > 0;
END
$$;
REVOKE ALL ON FUNCTION axiom.revoke_authz_approval(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.revoke_authz_approval(text) TO axiom_runtime;
