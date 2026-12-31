-- M6 outcomes (block H): outcome definitions, outcome contracts (approval with separation of
-- duties and MFA), KPI observations, recommendations, actions taken, the value realisation
-- ledger and per-user Home feed state.
--
-- Every table: tenant_id + RLS enabled and forced through axiom.apply_tenant_rls; tenant-
-- composite foreign keys; authors are the principal bound to the transaction (checked here,
-- not only in the application); no DELETE / TRUNCATE; definitions, observations,
-- recommendations and actions are insert-only; contracts change only by one approval; ledger
-- entries change only by one certification and are immutable afterwards (corrections are new
-- reversal entries).

-- Author column of an inserted row must be the bound principal. TG_ARGV[0] names the column.
CREATE FUNCTION axiom.outcomes_author_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_principal text := (SELECT principal_id FROM axiom.current_principal() LIMIT 1);
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION '% rows need a principal bound to the transaction', TG_TABLE_NAME USING ERRCODE = '42501';
    END IF;
    IF (to_jsonb(NEW) ->> TG_ARGV[0]) IS DISTINCT FROM v_principal THEN
        RAISE EXCEPTION '%.% must be the bound principal', TG_TABLE_NAME, TG_ARGV[0] USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

-- 1. Outcome definitions: immutable versions.
CREATE TABLE axiom.outcome_definitions (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    name           text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    version        integer NOT NULL CHECK (version >= 1),
    spec           jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object' AND pg_column_size(spec) <= 131072),
    spec_sha256    text NOT NULL CHECK (spec_sha256 ~ '^[0-9a-f]{64}$'),
    markings       text[] NOT NULL DEFAULT '{}' CHECK (cardinality(markings) <= 16),
    metric_name    text NOT NULL,
    metric_version integer NOT NULL,
    created_by     text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name, version),
    FOREIGN KEY (tenant_id, metric_name, metric_version) REFERENCES axiom.metric_definitions (tenant_id, name, version)
);
CREATE TRIGGER outcome_definitions_author BEFORE INSERT ON axiom.outcome_definitions
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('created_by');
CREATE TRIGGER outcome_definitions_immutable BEFORE UPDATE OR DELETE ON axiom.outcome_definitions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER outcome_definitions_no_truncate BEFORE TRUNCATE ON axiom.outcome_definitions
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 2. Outcome contracts: immutable versions; one approval, by a bound principal with MFA who is
--    not the author.
CREATE TABLE axiom.outcome_contracts (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id              uuid NOT NULL DEFAULT axiom.new_id(),
    name            text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    version         integer NOT NULL CHECK (version >= 1),
    spec            jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object' AND pg_column_size(spec) <= 65536),
    spec_sha256     text NOT NULL CHECK (spec_sha256 ~ '^[0-9a-f]{64}$'),
    outcome_name    text NOT NULL,
    outcome_version integer NOT NULL,
    created_by      text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at      timestamptz NOT NULL DEFAULT now(),
    approved        boolean NOT NULL DEFAULT false,
    approved_by     text,
    approved_at     timestamptz,
    approved_mfa    boolean,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name, version),
    FOREIGN KEY (tenant_id, outcome_name, outcome_version) REFERENCES axiom.outcome_definitions (tenant_id, name, version),
    CHECK ((approved AND approved_by IS NOT NULL AND approved_at IS NOT NULL AND approved_mfa)
           OR (NOT approved AND approved_by IS NULL AND approved_at IS NULL AND approved_mfa IS NULL)),
    CHECK (approved_by IS NULL OR approved_by <> created_by)
);

CREATE FUNCTION axiom.outcome_contracts_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_principal text;
    v_mfa boolean;
BEGIN
    SELECT principal_id, principal_mfa INTO v_principal, v_mfa FROM axiom.current_principal() LIMIT 1;
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'outcome contracts need a principal bound to the transaction' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.created_by IS DISTINCT FROM v_principal OR NEW.approved THEN
            RAISE EXCEPTION 'a contract version is created unapproved, by the bound principal' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'outcome contracts cannot be deleted' USING ERRCODE = '42501';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['approved', 'approved_by', 'approved_at', 'approved_mfa'])
        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['approved', 'approved_by', 'approved_at', 'approved_mfa']) THEN
        RAISE EXCEPTION 'contract versions are immutable; save a new version' USING ERRCODE = '42501';
    END IF;
    IF OLD.approved OR NOT NEW.approved THEN
        RAISE EXCEPTION 'approval is a single one-way step' USING ERRCODE = '42501';
    END IF;
    IF NEW.approved_by IS DISTINCT FROM v_principal OR v_principal = OLD.created_by OR v_mfa IS NOT TRUE OR NEW.approved_mfa IS NOT TRUE THEN
        RAISE EXCEPTION 'a contract is approved by the bound principal, with MFA, never by its author' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER outcome_contracts_guard BEFORE INSERT OR UPDATE OR DELETE ON axiom.outcome_contracts
    FOR EACH ROW EXECUTE FUNCTION axiom.outcome_contracts_guard();
CREATE TRIGGER outcome_contracts_no_truncate BEFORE TRUNCATE ON axiom.outcome_contracts
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 3. KPI observations: append-only; time is the database's (no back-dated history).
CREATE TABLE axiom.outcome_observations (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id              uuid NOT NULL DEFAULT axiom.new_id(),
    outcome_name    text NOT NULL,
    outcome_version integer NOT NULL,
    series          text NOT NULL CHECK (series IN ('kpi', 'control')),
    value           numeric(38, 6) NOT NULL,
    label           text NOT NULL CHECK (label IN ('FACT', 'DERIVED', 'INFERRED', 'PREDICTED')),
    complete        boolean NOT NULL,
    -- The value was an exact JSON integer in the M4 result (never binary floating point).
    exact           boolean NOT NULL DEFAULT false,
    observed_at     timestamptz NOT NULL DEFAULT now(),
    metric_name     text NOT NULL,
    metric_version  integer NOT NULL,
    metric_sha256   text NOT NULL CHECK (metric_sha256 ~ '^[0-9a-f]{64}$'),
    markings        text[] NOT NULL DEFAULT '{}' CHECK (cardinality(markings) <= 64),
    clearance       text NOT NULL CHECK (clearance IN ('public', 'internal', 'confidential', 'restricted')),
    evidence        uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(evidence) <= 256),
    measured_by     text NOT NULL CHECK (length(measured_by) BETWEEN 1 AND 256),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, outcome_name, outcome_version) REFERENCES axiom.outcome_definitions (tenant_id, name, version),
    FOREIGN KEY (tenant_id, metric_name, metric_version) REFERENCES axiom.metric_definitions (tenant_id, name, version)
);
CREATE INDEX outcome_observations_outcome_idx ON axiom.outcome_observations (tenant_id, outcome_name, observed_at);

CREATE FUNCTION axiom.outcome_observations_time() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    NEW.observed_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER outcome_observations_author BEFORE INSERT ON axiom.outcome_observations
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('measured_by');
CREATE TRIGGER outcome_observations_time BEFORE INSERT ON axiom.outcome_observations
    FOR EACH ROW EXECUTE FUNCTION axiom.outcome_observations_time();
CREATE TRIGGER outcome_observations_append_only BEFORE UPDATE OR DELETE ON axiom.outcome_observations
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER outcome_observations_no_truncate BEFORE TRUNCATE ON axiom.outcome_observations
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 4. Recommendations (insight -> proposed action for an outcome): append-only.
CREATE TABLE axiom.outcome_recommendations (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    outcome_name  text NOT NULL CHECK (outcome_name ~ '^[a-z][a-z0-9_]{0,62}$'),
    insight_id    text NOT NULL CHECK (insight_id ~ '^ins_[0-9a-f]{32}$'),
    action_type   text NOT NULL CHECK (action_type ~ '^[a-z][a-z0-9_]{0,62}$'),
    rationale     text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 2000),
    insight_label text NOT NULL CHECK (insight_label IN ('FACT', 'DERIVED', 'INFERRED', 'PREDICTED')),
    markings      text[] NOT NULL DEFAULT '{}' CHECK (cardinality(markings) <= 64),
    clearance     text NOT NULL CHECK (clearance IN ('public', 'internal', 'confidential', 'restricted')),
    created_by    text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX outcome_recommendations_outcome_idx ON axiom.outcome_recommendations (tenant_id, outcome_name);
CREATE TRIGGER outcome_recommendations_author BEFORE INSERT ON axiom.outcome_recommendations
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('created_by');
CREATE TRIGGER outcome_recommendations_append_only BEFORE UPDATE OR DELETE ON axiom.outcome_recommendations
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER outcome_recommendations_no_truncate BEFORE TRUNCATE ON axiom.outcome_recommendations
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 5. Actions taken (axiom.action_taken/v1 from agents, automation or people): append-only,
--    idempotent on (event_id) and (idempotency_key). `outcome_name` / `recommendation_id` are
--    references the producer may not be able to see, so they carry no foreign key (an FK would
--    be an existence oracle).
CREATE TABLE axiom.outcome_actions (
    tenant_id         uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                uuid NOT NULL DEFAULT axiom.new_id(),
    event_id          uuid NOT NULL,
    idempotency_key   text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    event             jsonb NOT NULL CHECK (jsonb_typeof(event) = 'object' AND pg_column_size(event) <= 65536),
    action_type       text NOT NULL CHECK (action_type ~ '^[a-z][a-z0-9_]{0,62}$'),
    source            text NOT NULL CHECK (source IN ('agent', 'automation', 'human')),
    status            text NOT NULL CHECK (status IN ('completed', 'failed', 'cancelled')),
    occurred_at       timestamptz NOT NULL,
    outcome_name      text CHECK (outcome_name ~ '^[a-z][a-z0-9_]{0,62}$'),
    recommendation_id uuid,
    markings          text[] NOT NULL DEFAULT '{}' CHECK (cardinality(markings) <= 16),
    clearance         text NOT NULL CHECK (clearance IN ('public', 'internal', 'confidential', 'restricted')),
    reported_by       text NOT NULL CHECK (length(reported_by) BETWEEN 1 AND 256),
    recorded_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, event_id),
    UNIQUE (tenant_id, idempotency_key),
    -- Back-dating bound (MAX_REPORTING_LAG_SECONDS = 7 days) against the server-set recorded_at.
    CHECK (occurred_at <= recorded_at + interval '5 minutes'),
    CHECK (occurred_at >= recorded_at - interval '7 days')
);
CREATE INDEX outcome_actions_outcome_idx ON axiom.outcome_actions (tenant_id, outcome_name, occurred_at);
CREATE FUNCTION axiom.outcome_actions_time() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    NEW.recorded_at := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER outcome_actions_author BEFORE INSERT ON axiom.outcome_actions
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('reported_by');
-- recorded_at is the server's time, whatever the INSERT supplies (runs before the CHECKs).
CREATE TRIGGER outcome_actions_time BEFORE INSERT ON axiom.outcome_actions
    FOR EACH ROW EXECUTE FUNCTION axiom.outcome_actions_time();
CREATE TRIGGER outcome_actions_append_only BEFORE UPDATE OR DELETE ON axiom.outcome_actions
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER outcome_actions_no_truncate BEFORE TRUNCATE ON axiom.outcome_actions
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 6. Value realisation ledger.
CREATE TABLE axiom.value_ledger (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id               uuid NOT NULL DEFAULT axiom.new_id(),
    seq              bigint GENERATED ALWAYS AS IDENTITY,
    kind             text NOT NULL CHECK (kind IN ('contracted', 'estimated', 'reversal')),
    outcome_name     text NOT NULL,
    outcome_version  integer NOT NULL,
    contract_name    text,
    contract_version integer,
    currency         text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    amount           numeric(38, 6) NOT NULL,
    label            text NOT NULL CHECK (label IN ('FACT', 'DERIVED', 'INFERRED', 'PREDICTED')),
    basis            jsonb NOT NULL CHECK (jsonb_typeof(basis) = 'object' AND pg_column_size(basis) <= 262144),
    evidence         uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(evidence) <= 512),
    markings         text[] NOT NULL DEFAULT '{}' CHECK (cardinality(markings) <= 64),
    clearance        text NOT NULL CHECK (clearance IN ('public', 'internal', 'confidential', 'restricted')),
    reverses         uuid,
    -- Idempotency: `slot` names what an entry bills or estimates (set by the guard trigger:
    -- `contracted:<contract>@<version>` = one billing period, `estimated:<outcome>@<version>` =
    -- one measurement window); `slot_seq` is the number of earlier entries in the slot, all of
    -- which must be reversed. The partial unique index below therefore admits at most one live
    -- (non-reversed) entry per slot, also under concurrent inserts.
    slot             text CHECK (slot IS NULL OR length(slot) BETWEEN 1 AND 300),
    slot_seq         integer CHECK (slot_seq IS NULL OR slot_seq >= 0),
    -- Client idempotency key of the POST that recorded the entry (unique per author).
    idempotency_key  text CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 200),
    created_by       text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at       timestamptz NOT NULL DEFAULT now(),
    certified        boolean NOT NULL DEFAULT false,
    certified_by     text,
    certified_at     timestamptz,
    certified_mfa    boolean,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, seq),
    -- An entry is reversed at most once.
    UNIQUE (tenant_id, reverses),
    UNIQUE (tenant_id, created_by, idempotency_key),
    FOREIGN KEY (tenant_id, outcome_name, outcome_version) REFERENCES axiom.outcome_definitions (tenant_id, name, version),
    FOREIGN KEY (tenant_id, contract_name, contract_version) REFERENCES axiom.outcome_contracts (tenant_id, name, version),
    FOREIGN KEY (tenant_id, reverses) REFERENCES axiom.value_ledger (tenant_id, id),
    CHECK ((kind = 'contracted') = (contract_name IS NOT NULL AND contract_version IS NOT NULL) OR kind = 'reversal'),
    CHECK ((kind = 'reversal') = (reverses IS NOT NULL)),
    CHECK (kind = 'reversal' OR amount > 0),
    CHECK (kind <> 'estimated' OR label IN ('INFERRED', 'PREDICTED')),
    CHECK ((certified AND certified_by IS NOT NULL AND certified_at IS NOT NULL AND certified_mfa)
           OR (NOT certified AND certified_by IS NULL AND certified_at IS NULL AND certified_mfa IS NULL)),
    CHECK (certified_by IS NULL OR certified_by <> created_by),
    CHECK ((kind = 'reversal') = (slot IS NULL AND slot_seq IS NULL))
);
CREATE INDEX value_ledger_outcome_idx ON axiom.value_ledger (tenant_id, outcome_name, seq);
CREATE UNIQUE INDEX value_ledger_one_live_per_slot ON axiom.value_ledger (tenant_id, slot, slot_seq) WHERE slot IS NOT NULL;

CREATE FUNCTION axiom.value_ledger_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_principal text;
    v_mfa boolean;
    r record;
    v_count integer;
BEGIN
    SELECT principal_id, principal_mfa INTO v_principal, v_mfa FROM axiom.current_principal() LIMIT 1;
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'ledger entries need a principal bound to the transaction' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.created_by IS DISTINCT FROM v_principal OR NEW.certified THEN
            RAISE EXCEPTION 'a ledger entry is appended uncertified, by the bound principal' USING ERRCODE = '42501';
        END IF;
        IF NEW.kind = 'contracted' AND NOT EXISTS (
            SELECT 1 FROM axiom.outcome_contracts c
            WHERE c.tenant_id = NEW.tenant_id AND c.name = NEW.contract_name AND c.version = NEW.contract_version AND c.approved
              AND c.outcome_name = NEW.outcome_name AND c.outcome_version = NEW.outcome_version) THEN
            RAISE EXCEPTION 'contracted entries need an approved contract for this outcome version' USING ERRCODE = '42501';
        END IF;
        IF NEW.kind = 'reversal' THEN
            NEW.slot := NULL;
            NEW.slot_seq := NULL;
            SELECT kind, amount, currency, label, markings, clearance, outcome_name, outcome_version, created_by, certified INTO r
                FROM axiom.value_ledger WHERE tenant_id = NEW.tenant_id AND id = NEW.reverses;
            IF NOT FOUND OR r.kind = 'reversal' OR NEW.amount <> -r.amount OR NEW.currency <> r.currency OR NEW.label <> r.label
               OR NEW.markings IS DISTINCT FROM r.markings OR NEW.clearance <> r.clearance
               OR NEW.outcome_name <> r.outcome_name OR NEW.outcome_version <> r.outcome_version THEN
                RAISE EXCEPTION 'a reversal is the exact negation of one non-reversal entry' USING ERRCODE = '42501';
            END IF;
            -- Separation of duties: never the entry's author; a certified entry needs MFA.
            IF v_principal = r.created_by OR (r.certified AND v_mfa IS NOT TRUE) THEN
                RAISE EXCEPTION 'a reversal is appended by someone other than the author, with MFA for a certified entry'
                    USING ERRCODE = '42501';
            END IF;
        ELSE
            NEW.slot := CASE NEW.kind
                WHEN 'contracted' THEN 'contracted:' || NEW.contract_name || '@' || NEW.contract_version
                ELSE 'estimated:' || NEW.outcome_name || '@' || NEW.outcome_version
            END;
            -- Serialise writers of one slot inside the tenant, then count earlier entries.
            PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || '/' || NEW.slot, 0));
            IF EXISTS (
                SELECT 1 FROM axiom.value_ledger e
                WHERE e.tenant_id = NEW.tenant_id AND e.slot = NEW.slot
                  AND NOT EXISTS (SELECT 1 FROM axiom.value_ledger x WHERE x.tenant_id = e.tenant_id AND x.reverses = e.id)) THEN
                RAISE EXCEPTION 'an entry for % is already recorded and not reversed', NEW.slot USING ERRCODE = '23505';
            END IF;
            SELECT count(*) INTO v_count FROM axiom.value_ledger WHERE tenant_id = NEW.tenant_id AND slot = NEW.slot;
            NEW.slot_seq := v_count;
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'ledger entries cannot be deleted; append a reversal' USING ERRCODE = '42501';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['certified', 'certified_by', 'certified_at', 'certified_mfa'])
        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['certified', 'certified_by', 'certified_at', 'certified_mfa']) THEN
        RAISE EXCEPTION 'ledger entries are append-only; append a reversal' USING ERRCODE = '42501';
    END IF;
    IF OLD.certified OR NOT NEW.certified THEN
        RAISE EXCEPTION 'a certified ledger entry is immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.certified_by IS DISTINCT FROM v_principal OR v_principal = OLD.created_by OR v_mfa IS NOT TRUE OR NEW.certified_mfa IS NOT TRUE THEN
        RAISE EXCEPTION 'an entry is certified by the bound principal, with MFA, never by its author' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER value_ledger_guard BEFORE INSERT OR UPDATE OR DELETE ON axiom.value_ledger
    FOR EACH ROW EXECUTE FUNCTION axiom.value_ledger_guard();
CREATE TRIGGER value_ledger_no_truncate BEFORE TRUNCATE ON axiom.value_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 7. Per-user Home feed state (done / reminded). Rows are readable and writable only by the
--    principal they belong to (restrictive policy on top of tenant isolation).
CREATE TABLE axiom.feed_item_states (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    principal_id text NOT NULL CHECK (length(principal_id) BETWEEN 1 AND 256),
    item_id      text NOT NULL CHECK (item_id ~ '^(ins|out)_[0-9a-f]{32}$'),
    status       text NOT NULL CHECK (status IN ('done', 'reminded')),
    remind_at    timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, principal_id, item_id),
    CHECK ((status = 'reminded') = (remind_at IS NOT NULL))
);
CREATE TRIGGER feed_item_states_owner BEFORE INSERT OR UPDATE ON axiom.feed_item_states
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('principal_id');
CREATE TRIGGER feed_item_states_no_delete BEFORE DELETE ON axiom.feed_item_states
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER feed_item_states_no_truncate BEFORE TRUNCATE ON axiom.feed_item_states
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.outcome_definitions', 'axiom.outcome_contracts', 'axiom.outcome_observations', 'axiom.outcome_recommendations',
    'axiom.outcome_actions', 'axiom.value_ledger', 'axiom.feed_item_states'
]::regclass[]) AS t;

CREATE POLICY feed_item_states_own ON axiom.feed_item_states AS RESTRICTIVE FOR ALL TO axiom_runtime
    USING (principal_id = (SELECT principal_id FROM axiom.current_principal() LIMIT 1))
    WITH CHECK (principal_id = (SELECT principal_id FROM axiom.current_principal() LIMIT 1));

GRANT SELECT, INSERT ON axiom.outcome_definitions, axiom.outcome_observations, axiom.outcome_recommendations, axiom.outcome_actions
    TO axiom_runtime;
GRANT SELECT, INSERT ON axiom.outcome_contracts, axiom.value_ledger TO axiom_runtime;
GRANT UPDATE (approved, approved_by, approved_at, approved_mfa) ON axiom.outcome_contracts TO axiom_runtime;
GRANT UPDATE (certified, certified_by, certified_at, certified_mfa) ON axiom.value_ledger TO axiom_runtime;
GRANT SELECT, INSERT, UPDATE ON axiom.feed_item_states TO axiom_runtime;
