-- M0.2 (block A): identity-provider session revocations shared by every API instance.
--
-- Keycloak back-channel logout reaches ONE API instance; that instance records the revocation
-- here and every instance polls axiom.session_revocations_since() (crates/api, RevocationHub), so
-- a logged-out session is refused everywhere within one poll interval.
--
-- The table is realm-level, not tenant data (a logout token carries no tenant), so it is
-- OWNER-LOCKED (only axiom_migrator passes the restrictive guard) and the runtime role reaches it
-- only through the two SECURITY DEFINER functions below. Recording a revocation can only remove
-- access (fail-safe direction); entries carry an expiry and are ignored after it.

CREATE TABLE axiom.session_revocations (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer      text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
    session_id  text CHECK (session_id IS NULL OR length(session_id) BETWEEN 1 AND 256),
    subject     text CHECK (subject IS NULL OR length(subject) BETWEEN 1 AND 256),
    token_id    text NOT NULL CHECK (length(token_id) BETWEEN 1 AND 256),
    issued_at   timestamptz NOT NULL,
    revoked_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at  timestamptz NOT NULL,
    CHECK (session_id IS NOT NULL OR subject IS NOT NULL),
    CHECK (expires_at > revoked_at AND expires_at <= revoked_at + interval '2 days'),
    UNIQUE (issuer, token_id)
);
ALTER TABLE axiom.session_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE axiom.session_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON axiom.session_revocations AS PERMISSIVE FOR ALL TO axiom_migrator USING (true) WITH CHECK (true);
CREATE POLICY owner_guard ON axiom.session_revocations AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (current_user = 'axiom_migrator') WITH CHECK (current_user = 'axiom_migrator');

-- Returns the new row id, or NULL when this logout token (issuer, token_id) was already recorded.
CREATE FUNCTION axiom.record_session_revocation(
    p_issuer text, p_session_id text, p_subject text, p_token_id text, p_issued_at timestamptz, p_ttl_seconds integer)
    RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_id bigint;
BEGIN
    IF p_ttl_seconds IS NULL OR p_ttl_seconds < 60 OR p_ttl_seconds > 172800 THEN
        RAISE EXCEPTION 'revocation lifetime must be between 60 seconds and 2 days' USING ERRCODE = '22023';
    END IF;
    INSERT INTO axiom.session_revocations (issuer, session_id, subject, token_id, issued_at, expires_at)
    VALUES (p_issuer, p_session_id, p_subject, p_token_id, p_issued_at, clock_timestamp() + make_interval(secs => p_ttl_seconds))
    ON CONFLICT (issuer, token_id) DO NOTHING
    RETURNING id INTO v_id;
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION axiom.record_session_revocation(text, text, text, text, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.record_session_revocation(text, text, text, text, timestamptz, integer) TO axiom_runtime;

-- Unexpired revocations with id > p_after, oldest first (bounded page).
CREATE FUNCTION axiom.session_revocations_since(p_after bigint)
    RETURNS TABLE (id bigint, issuer text, session_id text, subject text, issued_at timestamptz, expires_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT r.id, r.issuer, r.session_id, r.subject, r.issued_at, r.expires_at
    FROM axiom.session_revocations r
    WHERE r.id > coalesce(p_after, 0) AND r.expires_at > clock_timestamp()
    ORDER BY r.id
    LIMIT 10000
$$;
REVOKE ALL ON FUNCTION axiom.session_revocations_since(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.session_revocations_since(bigint) TO axiom_runtime;
