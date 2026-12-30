-- Append-only, hash-chained audit log (directive §6.7) and policy approval records (§7).
--
-- Protection layers:
--   1. axiom_runtime has SELECT only; writes go through axiom.append_audit() (SECURITY DEFINER),
--      which takes the tenant from the bound context, never from a parameter.
--   2. BEFORE UPDATE/DELETE/TRUNCATE triggers reject mutation even by the owner.
--   3. Per-tenant SHA-256 hash chain: hash_n = sha256(hash_{n-1} || canonical(row_n)).
--      Any edit, deletion or reordering that bypasses (2) is detected by verification.
--   4. (Deployment) export to an external WORM sink via the AuditSink trait.
-- Audit rows carry references and state HASHES, never business payloads or secrets.

CREATE TABLE axiom.audit_events (
    tenant_id         uuid NOT NULL REFERENCES axiom.tenants (id),
    seq               bigint NOT NULL CHECK (seq > 0),
    event_id          uuid NOT NULL,
    occurred_at       timestamptz NOT NULL,
    actor_id          text NOT NULL CHECK (length(actor_id) <= 256),
    actor_type        text NOT NULL CHECK (actor_type IN ('human', 'service', 'agent', 'workload', 'system')),
    resource_type     text NOT NULL CHECK (length(resource_type) <= 128),
    resource_id       text CHECK (length(resource_id) <= 256),
    action            text NOT NULL CHECK (length(action) <= 128),
    decision          text NOT NULL CHECK (decision IN ('allow', 'deny', 'not_applicable')),
    decision_policy   text CHECK (length(decision_policy) <= 256),
    correlation_id    text NOT NULL CHECK (length(correlation_id) <= 128),
    prev_state_hash   text CHECK (prev_state_hash ~ '^[0-9a-f]{64}$'),
    result_state_hash text CHECK (result_state_hash ~ '^[0-9a-f]{64}$'),
    approval_ref      text CHECK (length(approval_ref) <= 256),
    outcome           text NOT NULL CHECK (outcome IN ('success', 'failure', 'error', 'denied')),
    evidence_ref      text CHECK (length(evidence_ref) <= 512),
    prev_hash         bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash              bytea NOT NULL CHECK (octet_length(hash) = 32),
    PRIMARY KEY (tenant_id, seq),
    UNIQUE (tenant_id, event_id)
);
COMMENT ON TABLE axiom.audit_events IS 'Append-only audit log; per-tenant SHA-256 hash chain. No payloads.';

CREATE TABLE axiom.audit_chain_heads (
    tenant_id uuid PRIMARY KEY REFERENCES axiom.tenants (id),
    last_seq  bigint NOT NULL,
    last_hash bytea NOT NULL
);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY['axiom.audit_events', 'axiom.audit_chain_heads']::regclass[]) AS t;
GRANT SELECT ON axiom.audit_events TO axiom_runtime;

CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON axiom.audit_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON axiom.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- Genesis hash of a tenant's chain.
CREATE FUNCTION axiom.audit_genesis(p_tenant uuid) RETURNS bytea
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog, pg_temp
AS $$ SELECT sha256(convert_to('axiom-audit-genesis:' || p_tenant::text, 'UTF8')) $$;

-- Canonical, unambiguous serialisation: each field is "<byte-length>:<value>" or "-" for NULL,
-- joined by "|". Reproduced independently by crates/audit (Rust) for verification.
CREATE FUNCTION axiom.audit_field(v text) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog, pg_temp
AS $$ SELECT CASE WHEN v IS NULL THEN '-' ELSE octet_length(v)::text || ':' || v END $$;

CREATE FUNCTION axiom.audit_canonical(e axiom.audit_events) RETURNS text
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT concat_ws('|',
        axiom.audit_field(e.tenant_id::text),
        axiom.audit_field(e.seq::text),
        axiom.audit_field(e.event_id::text),
        axiom.audit_field(to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')),
        axiom.audit_field(e.actor_id),
        axiom.audit_field(e.actor_type),
        axiom.audit_field(e.resource_type),
        axiom.audit_field(e.resource_id),
        axiom.audit_field(e.action),
        axiom.audit_field(e.decision),
        axiom.audit_field(e.decision_policy),
        axiom.audit_field(e.correlation_id),
        axiom.audit_field(e.prev_state_hash),
        axiom.audit_field(e.result_state_hash),
        axiom.audit_field(e.approval_ref),
        axiom.audit_field(e.outcome),
        axiom.audit_field(e.evidence_ref))
$$;

CREATE FUNCTION axiom.append_audit(
    p_event_id uuid, p_actor_id text, p_actor_type text, p_resource_type text, p_resource_id text,
    p_action text, p_decision text, p_decision_policy text, p_correlation_id text,
    p_prev_state_hash text, p_result_state_hash text, p_approval_ref text, p_outcome text, p_evidence_ref text)
    RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_seq    bigint;
    v_prev   bytea;
    v_row    axiom.audit_events;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'audit requires a bound tenant context' USING ERRCODE = '42501';
    END IF;
    INSERT INTO axiom.audit_chain_heads (tenant_id, last_seq, last_hash)
        VALUES (v_tenant, 0, axiom.audit_genesis(v_tenant)) ON CONFLICT (tenant_id) DO NOTHING;
    -- Row lock serialises appends per tenant (no lost/forked chain links under concurrency).
    SELECT last_seq, last_hash INTO v_seq, v_prev FROM axiom.audit_chain_heads WHERE tenant_id = v_tenant FOR UPDATE;

    v_row := ROW(v_tenant, v_seq + 1, p_event_id, date_trunc('microseconds', clock_timestamp()),
                 p_actor_id, p_actor_type, p_resource_type, p_resource_id, p_action, p_decision,
                 p_decision_policy, p_correlation_id, p_prev_state_hash, p_result_state_hash,
                 p_approval_ref, p_outcome, p_evidence_ref, v_prev, '\x'::bytea)::axiom.audit_events;
    v_row.hash := sha256(v_prev || convert_to(axiom.audit_canonical(v_row), 'UTF8'));

    INSERT INTO axiom.audit_events SELECT (v_row).*;
    UPDATE axiom.audit_chain_heads SET last_seq = v_row.seq, last_hash = v_row.hash WHERE tenant_id = v_tenant;
    RETURN v_row.seq;
END
$$;
REVOKE ALL ON FUNCTION axiom.append_audit(uuid, text, text, text, text, text, text, text, text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.append_audit(uuid, text, text, text, text, text, text, text, text, text, text, text, text, text) TO axiom_runtime;

-- Verify the bound tenant's chain (SECURITY INVOKER: sees only what RLS allows).
CREATE FUNCTION axiom.verify_audit_chain() RETURNS TABLE (ok boolean, checked bigint, first_bad_seq bigint)
    LANGUAGE plpgsql STABLE
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant   uuid := axiom.current_tenant();
    v_prev     bytea;
    v_expected bigint := 1;
    r          axiom.audit_events;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'verification requires a bound tenant context' USING ERRCODE = '42501';
    END IF;
    v_prev := axiom.audit_genesis(v_tenant);
    checked := 0;
    FOR r IN SELECT * FROM axiom.audit_events WHERE tenant_id = v_tenant ORDER BY seq LOOP
        IF r.seq <> v_expected OR r.prev_hash <> v_prev
           OR r.hash <> sha256(v_prev || convert_to(axiom.audit_canonical(r), 'UTF8')) THEN
            ok := false; first_bad_seq := r.seq; RETURN NEXT; RETURN;
        END IF;
        v_prev := r.hash;
        v_expected := v_expected + 1;
        checked := checked + 1;
    END LOOP;
    ok := true; first_bad_seq := NULL; RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION axiom.verify_audit_chain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.verify_audit_chain() TO axiom_runtime;

-- Policy documents, approvals and acknowledgements with effective dates (§7).
CREATE TABLE axiom.policy_documents (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    policy_key     text NOT NULL CHECK (policy_key ~ '^[a-z0-9][a-z0-9-]{1,80}$'),
    version        text NOT NULL,
    title          text NOT NULL,
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    source_ref     text NOT NULL,
    approved_by    text NOT NULL,
    approved_at    timestamptz NOT NULL,
    approval_ref   text NOT NULL,
    effective_from date NOT NULL,
    effective_to   date,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, policy_key, version),
    CHECK (effective_to IS NULL OR effective_to > effective_from)
);

CREATE TABLE axiom.policy_acknowledgements (
    tenant_id          uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                 uuid NOT NULL DEFAULT axiom.new_id(),
    policy_document_id uuid NOT NULL,
    principal_id       text NOT NULL,
    acknowledged_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, policy_document_id, principal_id),
    FOREIGN KEY (tenant_id, policy_document_id) REFERENCES axiom.policy_documents (tenant_id, id)
);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY['axiom.policy_documents', 'axiom.policy_acknowledgements']::regclass[]) AS t;
GRANT SELECT, INSERT ON axiom.policy_documents, axiom.policy_acknowledgements TO axiom_runtime;
CREATE TRIGGER policy_documents_append_only BEFORE UPDATE OR DELETE ON axiom.policy_documents
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER policy_acks_append_only BEFORE UPDATE OR DELETE ON axiom.policy_acknowledgements
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
