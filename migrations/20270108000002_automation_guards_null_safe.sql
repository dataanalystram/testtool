-- M0.4 (security hardening by WS-A, same class as the M5 review minor 1): the automation guards
-- ended with `IF NOT v_ok THEN RAISE`, which lets a NULL v_ok through. Same functions, NULL-safe
-- final check `IF v_ok IS NOT TRUE`. Triggers keep pointing at these functions; no other change.

CREATE OR REPLACE FUNCTION axiom.automation_version_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p  record;
    v_ok boolean := false;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'workflow versions change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'draft' OR NEW.certified_by IS NOT NULL OR v_p.principal_kind <> 'human'
           OR NEW.created_by <> v_p.principal_id THEN
            RAISE EXCEPTION 'a workflow version starts as a draft created by the bound human' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.workflow_id <> OLD.workflow_id OR NEW.version <> OLD.version OR NEW.created_by <> OLD.created_by
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'workflow version identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status <> 'draft' AND (NEW.definition <> OLD.definition OR NEW.definition_sha256 <> OLD.definition_sha256
       OR NEW.owner_snapshot <> OLD.owner_snapshot OR NEW.classification <> OLD.classification OR NEW.markings <> OLD.markings
       OR NEW.executor_agent <> OLD.executor_agent) THEN
        RAISE EXCEPTION 'a submitted workflow version is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'draft' AND NEW.status = 'draft' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.created_by AND NEW.certified_by IS NULL;
    ELSIF OLD.status = 'draft' AND NEW.status = 'submitted' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.created_by AND NEW.certified_by IS NULL;
    ELSIF OLD.status = 'submitted' AND NEW.status = 'draft' THEN
        -- returned to the author by a reviewer
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.created_by AND NEW.certified_by IS NULL;
    ELSIF OLD.status = 'submitted' AND NEW.status = 'published' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.created_by
                AND NEW.certified_by = v_p.principal_id AND NEW.certified_at IS NOT NULL
                AND 'automation.certify' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]));
    ELSIF OLD.status = 'published' AND NEW.status IN ('superseded', 'retired') THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND NEW.certified_by = OLD.certified_by;
    END IF;
    -- NULL-safe: a NULL among the compared fields refuses.
    IF v_ok IS NOT TRUE THEN
        RAISE EXCEPTION 'workflow version transition % -> % refused for this principal', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION axiom.automation_approval_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p  record;
    v_ok boolean := false;
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'automation approvals change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' OR NEW.decided_by IS NOT NULL OR cardinality(NEW.excluded) = 0 THEN
            RAISE EXCEPTION 'an approval starts pending and names its excluded principals' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.run_id <> OLD.run_id OR NEW.step_name <> OLD.step_name OR NEW.excluded <> OLD.excluded
       OR NEW.classification <> OLD.classification OR NEW.markings <> OLD.markings OR NEW.summary <> OLD.summary THEN
        RAISE EXCEPTION 'approval identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected') THEN
        -- A different, MFA-authenticated human; never the owner or the initiator (no self-approval).
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND NOT (v_p.principal_id = ANY (OLD.excluded))
                AND NEW.decided_by = v_p.principal_id AND NEW.decided_at IS NOT NULL
                AND 'automation.approve' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]));
    ELSIF OLD.status = 'pending' AND NEW.status = 'expired' THEN
        -- Only the system (the worker) lets an approval expire.
        v_ok := NEW.decided_by IS NULL AND v_p.principal_kind IN ('agent', 'service');
    ELSIF OLD.status = 'pending' AND NEW.status = 'cancelled' THEN
        -- The system, the workflow owner, the run's human starter, or an MFA automation
        -- administrator (cancelling the run).
        v_ok := NEW.decided_by IS NULL AND (
            v_p.principal_kind IN ('agent', 'service')
            OR (v_p.principal_kind = 'human' AND EXISTS (
                    SELECT 1 FROM axiom.automation_runs r
                    JOIN axiom.automation_workflows w ON w.tenant_id = r.tenant_id AND w.workflow_id = r.workflow_id
                    WHERE r.tenant_id = OLD.tenant_id AND r.id = OLD.run_id
                      AND v_p.principal_id IN (r.started_by, w.owner_id)))
            OR (v_p.principal_kind = 'human' AND v_p.principal_mfa
                AND 'automation.administer' = ANY (coalesce(v_p.principal_caps, ARRAY[]::text[]))));
    END IF;
    -- NULL-safe: a NULL among the compared fields refuses.
    IF v_ok IS NOT TRUE THEN
        RAISE EXCEPTION 'automation approval % -> % refused for this principal', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
