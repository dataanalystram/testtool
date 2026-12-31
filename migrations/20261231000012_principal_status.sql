-- M0.4 (block A): durable principal status (disabled / offboarded) and subject-scoped revocation.
--
-- 1. axiom.principal_status_events: per-tenant, append-only history of a principal's status
--    (active | disabled | offboarded). The CURRENT status of (tenant, subject) is its newest row;
--    no row means active. Written ONLY by axiom.set_principal_status() (SECURITY DEFINER): the
--    writer is the transaction's bound principal, an MFA human holding the capability
--    'principals.administer' (granted by the API only after an Administer permit on the
--    `principal` resource was redeemed). A principal cannot change its own status.
--    Consumers: axiom.principal_inactive() (M7 runs of a disabled/offboarded owner FAIL, M5 agent
--    sessions acting for one refuse) and axiom.principal_status_changes_since() (every API
--    instance refuses the principal's tokens within one poll interval).
-- 2. axiom.subject_revocation_marks: realm-level, one row per (issuer, subject) holding the newest
--    logout `issued_at` ever recorded for that subject. Maintained by a trigger on
--    axiom.session_revocations, NEVER expires (unlike the revocation rows, whose TTL is the token
--    lifetime), so a consumer that compares against its own timestamp (M7 owner attestation) stays
--    invalidated until it is re-established after the revocation (fixes M7 follow-up F1).
--    Read through axiom.subject_revoked_since(subject, since).
--
-- Fail-safe direction: recording a status other than active, or a revocation, only removes access.

CREATE TABLE axiom.principal_status_events (
    seq          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    subject      text NOT NULL CHECK (length(subject) BETWEEN 1 AND 256),
    status       text NOT NULL CHECK (status IN ('active', 'disabled', 'offboarded')),
    reason       text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    recorded_by  text NOT NULL CHECK (length(recorded_by) BETWEEN 1 AND 256),
    recorded_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (recorded_by <> subject)
);
CREATE INDEX principal_status_events_subject ON axiom.principal_status_events (tenant_id, subject, seq DESC);

SELECT axiom.apply_tenant_rls('axiom.principal_status_events'::regclass);
GRANT SELECT ON axiom.principal_status_events TO axiom_runtime;
CREATE TRIGGER principal_status_events_append_only BEFORE UPDATE OR DELETE ON axiom.principal_status_events
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER principal_status_events_no_truncate BEFORE TRUNCATE ON axiom.principal_status_events
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- Record a status change for p_subject in the bound tenant. Returns the event's seq.
-- 42501: no bound tenant/principal, not an MFA human with 'principals.administer', or self-change.
CREATE FUNCTION axiom.set_principal_status(p_subject text, p_status text, p_reason text)
    RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_seq    bigint;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'principal status change requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind IS DISTINCT FROM 'human' OR v_p.principal_mfa IS NOT TRUE
       OR NOT ('principals.administer' = ANY (coalesce(v_p.principal_caps, '{}'))) THEN
        RAISE EXCEPTION 'principal status change requires an MFA-authenticated human with the principals.administer capability'
            USING ERRCODE = '42501';
    END IF;
    IF p_subject IS NULL OR p_subject = v_p.principal_id THEN
        RAISE EXCEPTION 'a principal cannot change its own status' USING ERRCODE = '42501';
    END IF;
    IF p_status IS NULL OR p_status NOT IN ('active', 'disabled', 'offboarded') THEN
        RAISE EXCEPTION 'invalid principal status' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 OR length(p_reason) > 2000 THEN
        RAISE EXCEPTION 'reason must be 1..2000 characters' USING ERRCODE = '22023';
    END IF;
    INSERT INTO axiom.principal_status_events (tenant_id, subject, status, reason, recorded_by)
    VALUES (v_tenant, p_subject, p_status, p_reason, v_p.principal_id)
    RETURNING seq INTO v_seq;
    RETURN v_seq;
END
$$;
REVOKE ALL ON FUNCTION axiom.set_principal_status(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.set_principal_status(text, text, text) TO axiom_runtime;

-- Whether p_subject is disabled or offboarded in the bound tenant (newest row not 'active').
-- Without a bound tenant it answers true (fail closed).
CREATE FUNCTION axiom.principal_inactive(p_subject text)
    RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE
        WHEN axiom.current_tenant() IS NULL THEN true
        ELSE coalesce((
            SELECT e.status <> 'active' FROM axiom.principal_status_events e
            WHERE e.tenant_id = axiom.current_tenant() AND e.subject = p_subject
            ORDER BY e.seq DESC LIMIT 1), false)
    END
$$;
REVOKE ALL ON FUNCTION axiom.principal_inactive(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.principal_inactive(text) TO axiom_runtime;

-- Realm-level feed of status changes (tenant, subject, status only; no reason or actor) for the
-- API instances' in-process refusal set. The tenant table's RLS hides other tenants even from the
-- owner, so a trigger mirrors each event here; owner-locked like axiom.session_revocations.
CREATE TABLE axiom.principal_status_feed (
    seq        bigint PRIMARY KEY,
    tenant_id  uuid NOT NULL,
    subject    text NOT NULL,
    status     text NOT NULL CHECK (status IN ('active', 'disabled', 'offboarded'))
);
ALTER TABLE axiom.principal_status_feed ENABLE ROW LEVEL SECURITY;
ALTER TABLE axiom.principal_status_feed FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON axiom.principal_status_feed AS PERMISSIVE FOR ALL TO axiom_migrator USING (true) WITH CHECK (true);
CREATE POLICY owner_guard ON axiom.principal_status_feed AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (current_user = 'axiom_migrator') WITH CHECK (current_user = 'axiom_migrator');

CREATE FUNCTION axiom.mirror_principal_status() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO axiom.principal_status_feed (seq, tenant_id, subject, status) VALUES (NEW.seq, NEW.tenant_id, NEW.subject, NEW.status);
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION axiom.mirror_principal_status() FROM PUBLIC;
CREATE TRIGGER principal_status_events_mirror AFTER INSERT ON axiom.principal_status_events
    FOR EACH ROW EXECUTE FUNCTION axiom.mirror_principal_status();

-- Status changes with seq > p_after across tenants, oldest first (bounded page).
CREATE FUNCTION axiom.principal_status_changes_since(p_after bigint)
    RETURNS TABLE (seq bigint, tenant_id uuid, subject text, status text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT f.seq, f.tenant_id, f.subject, f.status
    FROM axiom.principal_status_feed f
    WHERE f.seq > coalesce(p_after, 0)
    ORDER BY f.seq
    LIMIT 10000
$$;
REVOKE ALL ON FUNCTION axiom.principal_status_changes_since(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.principal_status_changes_since(bigint) TO axiom_runtime;

-- Durable per-subject revocation marks (realm-level; owner-locked like session_revocations).
CREATE TABLE axiom.subject_revocation_marks (
    issuer           text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
    subject          text NOT NULL CHECK (length(subject) BETWEEN 1 AND 256),
    last_issued_at   timestamptz NOT NULL,
    updated_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer, subject)
);
ALTER TABLE axiom.subject_revocation_marks ENABLE ROW LEVEL SECURITY;
ALTER TABLE axiom.subject_revocation_marks FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON axiom.subject_revocation_marks AS PERMISSIVE FOR ALL TO axiom_migrator USING (true) WITH CHECK (true);
CREATE POLICY owner_guard ON axiom.subject_revocation_marks AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (current_user = 'axiom_migrator') WITH CHECK (current_user = 'axiom_migrator');

CREATE FUNCTION axiom.mark_subject_revocation() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.subject IS NOT NULL THEN
        INSERT INTO axiom.subject_revocation_marks (issuer, subject, last_issued_at)
        VALUES (NEW.issuer, NEW.subject, NEW.issued_at)
        ON CONFLICT (issuer, subject) DO UPDATE
            SET last_issued_at = greatest(axiom.subject_revocation_marks.last_issued_at, EXCLUDED.last_issued_at),
                updated_at = clock_timestamp();
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION axiom.mark_subject_revocation() FROM PUBLIC;
CREATE TRIGGER session_revocations_mark_subject AFTER INSERT ON axiom.session_revocations
    FOR EACH ROW EXECUTE FUNCTION axiom.mark_subject_revocation();

-- Backfill from revocations recorded before this migration.
INSERT INTO axiom.subject_revocation_marks (issuer, subject, last_issued_at)
SELECT issuer, subject, max(issued_at) FROM axiom.session_revocations WHERE subject IS NOT NULL GROUP BY issuer, subject
ON CONFLICT (issuer, subject) DO NOTHING;

-- Whether any logout for p_subject (any issuer) was issued at or after p_since. Not bounded by the
-- revocation TTL. A NULL argument answers true (fail closed).
CREATE FUNCTION axiom.subject_revoked_since(p_subject text, p_since timestamptz)
    RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE
        WHEN p_subject IS NULL OR p_since IS NULL THEN true
        ELSE EXISTS (SELECT 1 FROM axiom.subject_revocation_marks m WHERE m.subject = p_subject AND m.last_issued_at >= p_since)
    END
$$;
REVOKE ALL ON FUNCTION axiom.subject_revoked_since(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.subject_revoked_since(text, timestamptz) TO axiom_runtime;
