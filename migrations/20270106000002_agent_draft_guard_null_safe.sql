-- M0.4 (security follow-up to M5 review, minor 1; recorded by WS-A): agent_draft_guard ended with
-- `IF NOT v_ok THEN RAISE`, which lets a NULL v_ok (any NULL among the compared fields, such as a
-- NULL principal_mfa) through. Same function, NULL-safe final check `IF v_ok IS NOT TRUE`.
-- The trigger keeps pointing at this function; no other change.

CREATE OR REPLACE FUNCTION axiom.agent_draft_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_p      record;
    v_ok     boolean := false;
    v_frozen boolean;
    c_class  constant text[] := ARRAY['public', 'internal', 'confidential', 'restricted'];
    c_risk   constant text[] := ARRAY['low', 'medium', 'high'];
BEGIN
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'agent drafts change only with a bound principal' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending_approval' OR NEW.version <> 1 OR NEW.decided_by IS NOT NULL OR NEW.approval_ref IS NOT NULL THEN
            RAISE EXCEPTION 'a draft starts pending approval' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.run_id <> OLD.run_id OR NEW.agent_id <> OLD.agent_id OR NEW.requested_by <> OLD.requested_by
       OR NEW.action_type <> OLD.action_type OR NEW.proposal_index <> OLD.proposal_index OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'draft identity is immutable' USING ERRCODE = '42501';
    END IF;
    -- What a reviewer saw (and an approval covers) is frozen outside a requester edit.
    v_frozen := NEW.parameters = OLD.parameters AND NEW.diff = OLD.diff AND NEW.touched = OLD.touched
                AND NEW.rationale = OLD.rationale AND NEW.classification = OLD.classification
                AND NEW.markings = OLD.markings AND NEW.risk_class = OLD.risk_class;
    IF OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status = 'pending_approval' THEN
        -- A requester edit resets every approval field and never lowers the draft's labels
        -- (classification, markings, risk class): repointing a draft cannot hide it from the
        -- labels it already carried.
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.requested_by AND NEW.version = OLD.version + 1
                AND NEW.decided_by IS NULL AND NEW.decided_at IS NULL AND NEW.approval_ref IS NULL AND NEW.approved_version IS NULL
                AND array_position(c_class, NEW.classification) >= array_position(c_class, OLD.classification)
                AND NEW.markings @> OLD.markings
                AND array_position(c_risk, NEW.risk_class) >= array_position(c_risk, OLD.risk_class);
    ELSIF OLD.status = 'pending_approval' AND NEW.status IN ('approved', 'changes_requested')
       OR OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status = 'rejected' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.requested_by
                AND NEW.decided_by = v_p.principal_id AND NEW.version = OLD.version AND v_frozen
                AND (NEW.status <> 'approved' OR (
                    NEW.approval_ref IS NOT NULL AND NEW.approved_version = OLD.version
                    -- the reference must be a live durable approval by THIS principal for exactly
                    -- this agent, Execute, this draft
                    AND EXISTS (SELECT 1 FROM axiom.authz_approvals a
                                WHERE a.tenant_id = OLD.tenant_id AND a.approval_ref = NEW.approval_ref
                                  AND a.requester_id = OLD.agent_id AND a.resource_type = 'ontology_action'
                                  AND a.resource_id = OLD.id::text AND a.verb = 'execute'
                                  AND a.approver_id = v_p.principal_id AND a.revoked_at IS NULL
                                  AND a.expires_at > clock_timestamp())));
    ELSIF OLD.status IN ('pending_approval', 'changes_requested') AND NEW.status = 'cancelled' THEN
        v_ok := v_p.principal_kind = 'human' AND v_p.principal_id = OLD.requested_by AND v_frozen;
    ELSIF OLD.status = 'approved' AND NEW.status IN ('executed', 'failed') THEN
        v_ok := v_p.principal_kind IN ('agent', 'service') AND NEW.approval_ref = OLD.approval_ref
                AND NEW.approved_version = OLD.approved_version AND NEW.version = OLD.version AND v_frozen;
    ELSIF OLD.status = 'executed' AND NEW.status = 'compensated' THEN
        -- The worker, or an MFA human who is NOT the requester.
        v_ok := (v_p.principal_kind IN ('agent', 'service')
                 OR (v_p.principal_kind = 'human' AND v_p.principal_mfa AND v_p.principal_id <> OLD.requested_by))
                AND v_frozen AND NEW.approval_ref = OLD.approval_ref AND NEW.version = OLD.version;
    END IF;
    -- NULL-safe: a NULL in any compared field (e.g. principal_mfa) must refuse, not pass.
    IF v_ok IS NOT TRUE THEN
        RAISE EXCEPTION 'agent draft transition % -> % refused for this principal', OLD.status, NEW.status USING ERRCODE = '42501';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END
$$;
