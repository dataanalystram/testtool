-- M0.1 audit & policy protection: bind the AUTHENTICATED PRINCIPAL to the transaction, and make
-- policy approvals / acknowledgements derive their identity from that binding.
--
-- Before: axiom_runtime could INSERT into policy_documents / policy_acknowledgements with any
-- approved_by / principal_id text, so SQL injection or a buggy caller could forge an approval or
-- acknowledge on someone else's behalf.
-- After:
--   * axiom.bind_principal(token) (SECURITY DEFINER) attaches the principal to the transaction's
--     tenant binding. The token is HMAC-signed with the tenant-binding key (which the runtime role
--     cannot read), names this transaction id and the bound tenant, and carries the principal id,
--     kind, MFA flag and the capabilities the API's authorisation decision granted.
--   * Direct INSERT on policy_documents / policy_acknowledgements is revoked from axiom_runtime.
--   * axiom.approve_policy_document() requires a bound human principal with MFA and the
--     'policy.approve' capability; approved_by is the bound principal, never a parameter.
--   * axiom.acknowledge_policy() records the bound human principal only.

ALTER TABLE axiom.tenant_bindings
    ADD COLUMN principal_id text,
    ADD COLUMN principal_kind text CHECK (principal_kind IN ('human', 'service', 'agent', 'workload', 'system')),
    ADD COLUMN principal_mfa boolean,
    ADD COLUMN principal_caps text[];

-- Principal token: p1.<xact>.<tenant>.<principal id, hex>.<kind>.<mfa 0|1>.<caps, hex>.<exp>.<key id>.<hmac>
-- HMAC-SHA256 over the first nine fields joined by '|'. caps (hex-decoded): comma-separated [a-z0-9_.-] or empty.
CREATE FUNCTION axiom.bind_principal(p_token text) RETURNS text
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_parts   text[] := string_to_array(p_token, '.');
    v_xact    bigint;
    v_tenant  uuid;
    v_exp     timestamptz;
    v_secret  bytea;
    v_mac     text;
    v_pid     text;
    v_caps    text;
    v_bound   record;
BEGIN
    IF p_token IS NULL OR length(p_token) > 1200 OR coalesce(array_length(v_parts, 1), 0) <> 10
       OR coalesce(v_parts[1], '') <> 'p1'
       OR coalesce(v_parts[2], '') !~ '^[0-9]{1,19}$'
       OR coalesce(v_parts[4], '') !~ '^[0-9a-f]+$' OR length(v_parts[4]) % 2 <> 0 OR length(v_parts[4]) > 512
       OR coalesce(v_parts[5], '') !~ '^(human|service|agent|workload|system)$'
       OR coalesce(v_parts[6], '') !~ '^[01]$'
       OR coalesce(v_parts[7], 'x!') !~ '^[0-9a-f]*$' OR length(v_parts[7]) % 2 <> 0 OR length(v_parts[7]) > 512
       OR coalesce(v_parts[8], '') !~ '^[0-9]{1,12}$'
       OR coalesce(v_parts[9], '') !~ '^[A-Za-z0-9_-]{1,64}$'
       OR coalesce(v_parts[10], '') !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'principal binding rejected: malformed token' USING ERRCODE = '42501';
    END IF;
    BEGIN
        v_xact := v_parts[2]::bigint;
        v_tenant := v_parts[3]::uuid;
        v_exp := to_timestamp(v_parts[8]::bigint);
        v_pid := convert_from(decode(v_parts[4], 'hex'), 'UTF8');
        v_caps := convert_from(decode(v_parts[7], 'hex'), 'UTF8');
    EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'principal binding rejected: malformed token' USING ERRCODE = '42501';
    END;
    IF v_caps !~ '^[a-z0-9_,.-]*$' OR length(v_caps) > 256 THEN
        RAISE EXCEPTION 'principal binding rejected: malformed token' USING ERRCODE = '42501';
    END IF;
    IF v_exp <= clock_timestamp() OR v_exp > clock_timestamp() + interval '5 minutes' THEN
        RAISE EXCEPTION 'principal binding rejected: expired or over-long token' USING ERRCODE = '42501';
    END IF;
    SELECT secret INTO v_secret FROM axiom.binding_keys WHERE key_id = v_parts[9] AND retired_at IS NULL;
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'principal binding rejected: unknown key' USING ERRCODE = '42501';
    END IF;
    v_mac := encode(extensions.hmac(convert_to(array_to_string(v_parts[1:9], '|'), 'UTF8'), v_secret, 'sha256'), 'hex');
    IF extensions.digest(v_mac, 'sha256') <> extensions.digest(v_parts[10], 'sha256') THEN
        RAISE EXCEPTION 'principal binding rejected: bad signature' USING ERRCODE = '42501';
    END IF;
    IF v_xact <> pg_current_xact_id()::text::bigint THEN
        RAISE EXCEPTION 'principal binding rejected: token bound to another transaction' USING ERRCODE = '42501';
    END IF;
    SELECT tenant_id, principal_id, expires_at INTO v_bound FROM axiom.tenant_bindings WHERE xact = v_xact;
    IF NOT FOUND OR v_bound.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'principal binding rejected: transaction has no tenant binding' USING ERRCODE = '42501';
    END IF;
    IF v_bound.tenant_id <> v_tenant THEN
        RAISE EXCEPTION 'principal binding rejected: token names another tenant' USING ERRCODE = '42501';
    END IF;
    IF v_bound.principal_id IS NOT NULL THEN
        RAISE EXCEPTION 'principal binding rejected: principal already bound' USING ERRCODE = '42501';
    END IF;
    UPDATE axiom.tenant_bindings
       SET principal_id = v_pid, principal_kind = v_parts[5], principal_mfa = (v_parts[6] = '1'),
           principal_caps = CASE WHEN v_caps = '' THEN ARRAY[]::text[] ELSE string_to_array(v_caps, ',') END
     WHERE xact = v_xact;
    RETURN v_pid;
END
$$;
REVOKE ALL ON FUNCTION axiom.bind_principal(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.bind_principal(text) TO axiom_runtime;

-- The principal bound to this transaction (no rows when none, or when the binding expired).
CREATE FUNCTION axiom.current_principal()
    RETURNS TABLE (principal_id text, principal_kind text, principal_mfa boolean, principal_caps text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT b.principal_id, b.principal_kind, b.principal_mfa, b.principal_caps FROM axiom.tenant_bindings b
    WHERE b.xact = pg_current_xact_id_if_assigned()::text::bigint
      AND b.expires_at > statement_timestamp()
      AND b.principal_id IS NOT NULL
$$;
REVOKE ALL ON FUNCTION axiom.current_principal() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.current_principal() TO axiom_runtime;

REVOKE INSERT ON axiom.policy_documents, axiom.policy_acknowledgements FROM axiom_runtime;

ALTER TABLE axiom.policy_documents
    ADD COLUMN approver_kind text,
    ADD COLUMN approver_mfa boolean;

CREATE FUNCTION axiom.approve_policy_document(
    p_policy_key text, p_version text, p_title text, p_content_sha256 text, p_source_ref text,
    p_effective_from date, p_effective_to date DEFAULT NULL)
    RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_id     uuid;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'policy approval requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'policy approval requires an authenticated principal' USING ERRCODE = '42501';
    END IF;
    IF v_p.principal_kind <> 'human' OR NOT v_p.principal_mfa OR NOT ('policy.approve' = ANY (v_p.principal_caps)) THEN
        RAISE EXCEPTION 'policy approval requires an MFA-authenticated human with the policy.approve capability' USING ERRCODE = '42501';
    END IF;
    INSERT INTO axiom.policy_documents (tenant_id, policy_key, version, title, content_sha256, source_ref,
                                        approved_by, approved_at, approval_ref, effective_from, effective_to,
                                        approver_kind, approver_mfa)
    VALUES (v_tenant, p_policy_key, p_version, p_title, p_content_sha256, p_source_ref,
            v_p.principal_id, now(), 'pa_' || replace(axiom.new_id()::text, '-', ''), p_effective_from, p_effective_to,
            'human', true)
    RETURNING id INTO v_id;
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION axiom.approve_policy_document(text, text, text, text, text, date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.approve_policy_document(text, text, text, text, text, date, date) TO axiom_runtime;

CREATE FUNCTION axiom.acknowledge_policy(p_policy_document_id uuid) RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_id     uuid;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'acknowledgement requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind <> 'human' THEN
        RAISE EXCEPTION 'acknowledgement requires an authenticated human principal' USING ERRCODE = '42501';
    END IF;
    INSERT INTO axiom.policy_acknowledgements (tenant_id, policy_document_id, principal_id)
    VALUES (v_tenant, p_policy_document_id, v_p.principal_id)
    RETURNING id INTO v_id;
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION axiom.acknowledge_policy(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.acknowledge_policy(uuid) TO axiom_runtime;
