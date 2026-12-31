-- M0.3 (block A): durable agent policy profiles.
--
-- The central policy decides every agent call against the agent's AgentProfile (tools, actions,
-- classification ceiling, execution mode, kill switch). Until now the profiles lived only in each
-- API process (re-seeded after a restart). They move here so every instance, and every restart,
-- sees the same profile, and the kill switch survives a restart.
--
--   * axiom.agent_policy_profiles: the current profile per (tenant, agent). Never deleted (retire
--     an agent by suspending it). Written ONLY by the SECURITY DEFINER functions below.
--   * axiom.agent_policy_profile_history: every version, append-only (who, when, what changed).
--   * Writers are taken from the transaction's bound principal (axiom.current_principal), never
--     from a parameter:
--       - put (create/replace a profile, resume a suspended agent): an MFA human holding the
--         capability 'policy.agent_profiles' (granted by the API only after an Administer permit on
--         the agent was redeemed); optimistic concurrency on the version.
--       - suspend (kill switch): any bound principal holding 'policy.agent_profiles' or
--         'policy.agent_suspend' (fail-safe direction: suspension only removes access).
--   * Tenant tables: RLS enabled + forced (axiom.apply_tenant_rls); the runtime role has SELECT.

CREATE TABLE axiom.agent_policy_profiles (
    tenant_id          uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    agent_id           text NOT NULL CHECK (agent_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    version            bigint NOT NULL CHECK (version >= 1),
    allowed_tools      text[] NOT NULL DEFAULT '{}' CHECK (cardinality(allowed_tools) <= 256),
    allowed_actions    jsonb NOT NULL CHECK (jsonb_typeof(allowed_actions) = 'array' AND jsonb_array_length(allowed_actions) <= 1024),
    max_classification text NOT NULL CHECK (max_classification IN ('public', 'internal', 'confidential', 'restricted')),
    mode               text NOT NULL CHECK (mode IN ('read_only', 'dry_run', 'approval_required', 'delegated')),
    suspended          boolean NOT NULL DEFAULT false,
    updated_by         text NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 256),
    updated_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id)
);

CREATE TABLE axiom.agent_policy_profile_history (
    tenant_id          uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    agent_id           text NOT NULL,
    version            bigint NOT NULL CHECK (version >= 1),
    change             text NOT NULL CHECK (change IN ('create', 'replace', 'suspend', 'resume')),
    allowed_tools      text[] NOT NULL,
    allowed_actions    jsonb NOT NULL,
    max_classification text NOT NULL,
    mode               text NOT NULL,
    suspended          boolean NOT NULL,
    changed_by         text NOT NULL,
    changed_by_kind    text NOT NULL,
    changed_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, version),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES axiom.agent_policy_profiles (tenant_id, agent_id) ON DELETE RESTRICT
);

SELECT axiom.apply_tenant_rls(t)
FROM unnest(ARRAY['axiom.agent_policy_profiles', 'axiom.agent_policy_profile_history']::regclass[]) AS t;
GRANT SELECT ON axiom.agent_policy_profiles, axiom.agent_policy_profile_history TO axiom_runtime;

CREATE TRIGGER agent_policy_profiles_no_delete BEFORE DELETE ON axiom.agent_policy_profiles
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_policy_profiles_no_truncate BEFORE TRUNCATE ON axiom.agent_policy_profiles
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_policy_profile_history_append_only BEFORE UPDATE OR DELETE ON axiom.agent_policy_profile_history
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER agent_policy_profile_history_no_truncate BEFORE TRUNCATE ON axiom.agent_policy_profile_history
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- Validate a profile's tools and actions (raises 22023 on any malformed entry).
CREATE FUNCTION axiom.validate_agent_profile(p_tools text[], p_actions jsonb) RETURNS void
    LANGUAGE plpgsql IMMUTABLE
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_t text;
    v_a jsonb;
BEGIN
    IF p_tools IS NULL OR cardinality(p_tools) > 256 THEN
        RAISE EXCEPTION 'allowed_tools missing or too long' USING ERRCODE = '22023';
    END IF;
    FOREACH v_t IN ARRAY p_tools LOOP
        IF v_t IS NULL OR v_t !~ '^[a-z][a-z0-9_.-]{0,63}$' THEN
            RAISE EXCEPTION 'invalid tool name' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    IF p_actions IS NULL OR jsonb_typeof(p_actions) <> 'array' OR jsonb_array_length(p_actions) > 1024 THEN
        RAISE EXCEPTION 'allowed_actions must be an array of at most 1024 entries' USING ERRCODE = '22023';
    END IF;
    FOR v_a IN SELECT * FROM jsonb_array_elements(p_actions) LOOP
        IF jsonb_typeof(v_a) <> 'array' OR jsonb_array_length(v_a) <> 2
           OR jsonb_typeof(v_a -> 0) <> 'string' OR jsonb_typeof(v_a -> 1) <> 'string'
           OR (v_a ->> 0) !~ '^([a-z][a-z0-9_]{0,63}|tool:[a-z][a-z0-9_.-]{0,63})$'
           OR (v_a ->> 1) NOT IN ('read', 'list', 'create', 'update', 'delete', 'export', 'execute', 'approve', 'administer', 'expand_access') THEN
            RAISE EXCEPTION 'invalid allowed action entry' USING ERRCODE = '22023';
        END IF;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION axiom.validate_agent_profile(text[], jsonb) FROM PUBLIC;

-- Create (p_expected_version NULL) or replace (p_expected_version = current version) a profile.
-- A replace keeps the suspension state; resuming is axiom.set_agent_suspended(.., false).
-- Returns the new version. 40001 on a version conflict; 42501 when the caller is not allowed.
CREATE FUNCTION axiom.put_agent_profile(
    p_agent_id text, p_tools text[], p_actions jsonb, p_max_classification text, p_mode text, p_expected_version bigint)
    RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_cur    axiom.agent_policy_profiles%ROWTYPE;
    v_ver    bigint;
    v_tools  text[];
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'agent profile change requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR v_p.principal_kind <> 'human' OR NOT v_p.principal_mfa
       OR NOT ('policy.agent_profiles' = ANY (v_p.principal_caps)) THEN
        RAISE EXCEPTION 'agent profile change requires an MFA-authenticated human with the policy.agent_profiles capability'
            USING ERRCODE = '42501';
    END IF;
    IF p_agent_id IS NULL OR p_agent_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION 'invalid agent id' USING ERRCODE = '22023';
    END IF;
    PERFORM axiom.validate_agent_profile(p_tools, p_actions);
    SELECT array_agg(DISTINCT t ORDER BY t) INTO v_tools FROM unnest(p_tools) AS t;
    v_tools := coalesce(v_tools, '{}');
    SELECT * INTO v_cur FROM axiom.agent_policy_profiles WHERE tenant_id = v_tenant AND agent_id = p_agent_id FOR UPDATE;
    IF FOUND THEN
        IF p_expected_version IS NULL OR p_expected_version <> v_cur.version THEN
            RAISE EXCEPTION 'agent profile version conflict' USING ERRCODE = '40001';
        END IF;
        v_ver := v_cur.version + 1;
        UPDATE axiom.agent_policy_profiles
           SET version = v_ver, allowed_tools = v_tools, allowed_actions = p_actions, max_classification = p_max_classification,
               mode = p_mode, updated_by = v_p.principal_id, updated_at = clock_timestamp()
         WHERE tenant_id = v_tenant AND agent_id = p_agent_id;
        INSERT INTO axiom.agent_policy_profile_history (tenant_id, agent_id, version, change, allowed_tools, allowed_actions,
                                                        max_classification, mode, suspended, changed_by, changed_by_kind)
        VALUES (v_tenant, p_agent_id, v_ver, 'replace', v_tools, p_actions, p_max_classification, p_mode, v_cur.suspended,
                v_p.principal_id, v_p.principal_kind);
    ELSE
        IF p_expected_version IS NOT NULL THEN
            RAISE EXCEPTION 'agent profile version conflict' USING ERRCODE = '40001';
        END IF;
        v_ver := 1;
        INSERT INTO axiom.agent_policy_profiles (tenant_id, agent_id, version, allowed_tools, allowed_actions, max_classification,
                                                 mode, suspended, updated_by)
        VALUES (v_tenant, p_agent_id, v_ver, v_tools, p_actions, p_max_classification, p_mode, false, v_p.principal_id);
        INSERT INTO axiom.agent_policy_profile_history (tenant_id, agent_id, version, change, allowed_tools, allowed_actions,
                                                        max_classification, mode, suspended, changed_by, changed_by_kind)
        VALUES (v_tenant, p_agent_id, v_ver, 'create', v_tools, p_actions, p_max_classification, p_mode, false,
                v_p.principal_id, v_p.principal_kind);
    END IF;
    RETURN v_ver;
END
$$;
REVOKE ALL ON FUNCTION axiom.put_agent_profile(text, text[], jsonb, text, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.put_agent_profile(text, text[], jsonb, text, text, bigint) TO axiom_runtime;

-- Kill switch (p_suspended = true) and resume (false). Suspending needs 'policy.agent_profiles' or
-- 'policy.agent_suspend' (any principal kind: an automated detector may pull the switch); resuming
-- needs an MFA human with 'policy.agent_profiles'. Idempotent: returns the current version
-- unchanged when the state already matches. P0002 when the agent has no profile.
CREATE FUNCTION axiom.set_agent_suspended(p_agent_id text, p_suspended boolean) RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_cur    axiom.agent_policy_profiles%ROWTYPE;
    v_ver    bigint;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'agent suspension requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    IF p_suspended IS NULL THEN
        RAISE EXCEPTION 'suspended flag required' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'agent suspension requires an authenticated principal' USING ERRCODE = '42501';
    END IF;
    IF p_suspended AND NOT ('policy.agent_profiles' = ANY (v_p.principal_caps) OR 'policy.agent_suspend' = ANY (v_p.principal_caps)) THEN
        RAISE EXCEPTION 'suspending an agent requires the policy.agent_profiles or policy.agent_suspend capability' USING ERRCODE = '42501';
    END IF;
    IF NOT p_suspended AND (v_p.principal_kind <> 'human' OR NOT v_p.principal_mfa OR NOT ('policy.agent_profiles' = ANY (v_p.principal_caps))) THEN
        RAISE EXCEPTION 'resuming an agent requires an MFA-authenticated human with the policy.agent_profiles capability' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_cur FROM axiom.agent_policy_profiles WHERE tenant_id = v_tenant AND agent_id = p_agent_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no profile for this agent' USING ERRCODE = 'P0002';
    END IF;
    IF v_cur.suspended = p_suspended THEN
        RETURN v_cur.version;
    END IF;
    v_ver := v_cur.version + 1;
    UPDATE axiom.agent_policy_profiles
       SET version = v_ver, suspended = p_suspended, updated_by = v_p.principal_id, updated_at = clock_timestamp()
     WHERE tenant_id = v_tenant AND agent_id = p_agent_id;
    INSERT INTO axiom.agent_policy_profile_history (tenant_id, agent_id, version, change, allowed_tools, allowed_actions,
                                                    max_classification, mode, suspended, changed_by, changed_by_kind)
    VALUES (v_tenant, p_agent_id, v_ver, CASE WHEN p_suspended THEN 'suspend' ELSE 'resume' END, v_cur.allowed_tools,
            v_cur.allowed_actions, v_cur.max_classification, v_cur.mode, p_suspended, v_p.principal_id, v_p.principal_kind);
    RETURN v_ver;
END
$$;
REVOKE ALL ON FUNCTION axiom.set_agent_suspended(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.set_agent_suspended(text, boolean) TO axiom_runtime;
