-- M0.3 (block A): retention for the single-use permit ledger (axiom.permit_redemptions).
--
-- A redemption row only matters until its permit expires: an expired permit is refused before the
-- ledger is consulted (crates/authorization redeem/revalidate checks expires_at), so a row older
-- than its expiry can no longer prevent a replay. Rows are kept for a retention period (default 30
-- days, floor 1 day) as evidence, then purged per tenant by axiom.purge_permit_redemptions().
--
--   * The append-only guard stays for UPDATE and TRUNCATE. DELETE is allowed only for rows whose
--     permit expired more than 1 day ago (trigger below), whoever deletes: an unexpired or
--     recently expired redemption can never be removed, so purging cannot re-enable a replay.
--   * The runtime role still has no DELETE privilege; it purges only through the SECURITY DEFINER
--     function, inside a tenant-bound transaction (RLS: own tenant only), with the bound principal
--     holding the capability 'authz.permit_purge'.
--   * Schedule (docs security/DURABLE_AUTHZ_STATE.md): daily per tenant (03:15 UTC), retention 30 days.

DROP TRIGGER permit_redemptions_append_only ON axiom.permit_redemptions;
CREATE TRIGGER permit_redemptions_no_update BEFORE UPDATE ON axiom.permit_redemptions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();

CREATE FUNCTION axiom.permit_redemption_delete_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF OLD.expires_at >= clock_timestamp() - interval '1 day' THEN
        RAISE EXCEPTION 'permit redemption % is within its retention floor', OLD.permit_id USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION axiom.permit_redemption_delete_guard() FROM PUBLIC;
CREATE TRIGGER permit_redemptions_retention_guard BEFORE DELETE ON axiom.permit_redemptions
    FOR EACH ROW EXECUTE FUNCTION axiom.permit_redemption_delete_guard();

-- Delete this tenant's redemptions whose permit expired more than p_retain_seconds ago
-- (1 day .. 400 days). Returns the number of rows deleted.
CREATE FUNCTION axiom.purge_permit_redemptions(p_retain_seconds integer) RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_tenant uuid := axiom.current_tenant();
    v_p      record;
    v_n      bigint;
BEGIN
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'permit purge requires a bound tenant' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_p FROM axiom.current_principal();
    IF NOT FOUND OR NOT ('authz.permit_purge' = ANY (v_p.principal_caps)) THEN
        RAISE EXCEPTION 'permit purge requires a principal with the authz.permit_purge capability' USING ERRCODE = '42501';
    END IF;
    IF p_retain_seconds IS NULL OR p_retain_seconds < 86400 OR p_retain_seconds > 34560000 THEN
        RAISE EXCEPTION 'permit retention must be between 1 day and 400 days' USING ERRCODE = '22023';
    END IF;
    DELETE FROM axiom.permit_redemptions
     WHERE tenant_id = v_tenant AND expires_at < clock_timestamp() - make_interval(secs => p_retain_seconds);
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n;
END
$$;
REVOKE ALL ON FUNCTION axiom.purge_permit_redemptions(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION axiom.purge_permit_redemptions(integer) TO axiom_runtime;
