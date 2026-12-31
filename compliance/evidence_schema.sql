-- Axiom — compliance evidence model (PostgreSQL 16+; validated on PostgreSQL 18)
-- Status: DRAFT 2026-12-30. Readiness tooling only: storing evidence here does not make any
-- control compliant. Control results can only be internal test outcomes; there is deliberately
-- no 'compliant' / 'certified' value anywhere in this schema.
--
-- Design rules
--   * Every table is organisation-scoped (org_id) and protected by FORCE ROW LEVEL SECURITY
--     using the transaction setting app.org_id (SET LOCAL app.org_id = '<uuid>').
--   * Evidence-like tables are append-only (UPDATE/DELETE rejected by trigger and not granted).
--     Corrections are new rows that reference the row they supersede.
--   * Evidence carries sha256 of the artefact and environment_kind emulator|real|local.
--   * Emulator evidence can never be linked to a control whose min_evidence_env is 'real'
--     (authn/authz/IAM, tenant isolation beyond PostgreSQL, key custody, network, residency).

BEGIN;

CREATE SCHEMA IF NOT EXISTS compliance;
SET LOCAL search_path = compliance, public;

-- ------------------------------------------------------------------ types
CREATE TYPE compliance.environment_kind AS ENUM ('emulator', 'local', 'real');
CREATE TYPE compliance.control_result   AS ENUM ('not_tested', 'internal_test_passed', 'internal_test_failed', 'not_applicable');
CREATE TYPE compliance.run_status       AS ENUM ('passed', 'failed', 'error', 'skipped');
CREATE TYPE compliance.policy_status    AS ENUM ('draft', 'approved', 'retired');
CREATE TYPE compliance.ai_act_class     AS ENUM ('undetermined', 'minimal_risk', 'limited_risk_transparency', 'high_risk', 'prohibited_screened_out');
CREATE TYPE compliance.ai_role          AS ENUM ('provider', 'downstream_provider', 'deployer');

-- Rank used to compare evidence environment with a control's minimum.
CREATE FUNCTION compliance.env_rank(e compliance.environment_kind) RETURNS int
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE e WHEN 'emulator' THEN 1 WHEN 'local' THEN 2 WHEN 'real' THEN 3 END
$$;

-- ------------------------------------------------------------------ helpers
CREATE FUNCTION compliance.current_org() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.org_id', true), '')::uuid
$$;

CREATE FUNCTION compliance.forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'table %.% is append-only (% rejected)', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$;

-- ------------------------------------------------------------------ organisations
CREATE TABLE compliance.organizations (
  org_id      uuid PRIMARY KEY,
  name        text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('provider', 'customer')),
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------------ frameworks & controls
CREATE TABLE compliance.frameworks (
  framework_code text PRIMARY KEY,              -- e.g. 'soc2', 'iso27001', 'aiuc1'
  name           text NOT NULL,
  version        text NOT NULL,                 -- e.g. 'TSC 2017 (PoF 2022)', '2022', 'Q4-2026'
  source_url     text,
  reviewed_on    date NOT NULL
);

CREATE TABLE compliance.controls (
  org_id            uuid NOT NULL REFERENCES compliance.organizations(org_id),
  control_id        text NOT NULL CHECK (control_id ~ '^AX-[A-Z]+-[0-9]{3}$'),
  domain            text NOT NULL,
  title             text NOT NULL,
  requirement       text NOT NULL,              -- paraphrased; never verbatim standard text
  applicability     text,
  owner_role        text NOT NULL,
  policy_codes      text[] NOT NULL DEFAULT '{}',
  test_procedure    text,
  review_frequency  text,
  min_evidence_env  compliance.environment_kind NOT NULL DEFAULT 'local',
  result            compliance.control_result NOT NULL DEFAULT 'not_tested',
  result_run_id     uuid,                       -- set only together with a non-'not_tested' result
  gaps              text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, control_id),
  CHECK ((result IN ('not_tested', 'not_applicable')) = (result_run_id IS NULL))
);

CREATE TABLE compliance.control_framework_mappings (
  org_id          uuid NOT NULL,
  control_id      text NOT NULL,
  framework_code  text NOT NULL REFERENCES compliance.frameworks(framework_code),
  reference       text NOT NULL,                -- clause/criterion id only, e.g. 'CC6.1', 'A.8.24', 'E016'
  note            text,
  PRIMARY KEY (org_id, control_id, framework_code, reference),
  FOREIGN KEY (org_id, control_id) REFERENCES compliance.controls(org_id, control_id)
);

-- ------------------------------------------------------------------ test runs & evidence (append-only)
CREATE TABLE compliance.test_runs (
  org_id               uuid NOT NULL REFERENCES compliance.organizations(org_id),
  run_id               uuid NOT NULL DEFAULT gen_random_uuid(),
  test_id              text NOT NULL,           -- e.g. 'CS-TEN-001', 'RC-006'
  suite                text NOT NULL,           -- e.g. 'tests/cloud-security'
  environment_profile  text NOT NULL,           -- e.g. 'local-gcp', 'staging-gcp', 'byoc-aws'
  provider             text CHECK (provider IN ('gcp', 'aws', 'azure', 'none')),
  environment_kind     compliance.environment_kind NOT NULL,
  emulator_image       text,
  emulator_digest      text CHECK (emulator_digest IS NULL OR emulator_digest ~ '^sha256:[0-9a-f]{64}$'),
  commit_sha           text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  started_at           timestamptz NOT NULL,
  finished_at          timestamptz NOT NULL,
  expected             text NOT NULL,
  actual               text NOT NULL,
  status               compliance.run_status NOT NULL,
  limitations          text,
  ci_run_url           text,
  recorded_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, run_id),
  CHECK (finished_at >= started_at),
  CHECK (environment_kind <> 'emulator' OR (emulator_image IS NOT NULL AND emulator_digest IS NOT NULL))
);

CREATE TABLE compliance.evidence_items (
  org_id            uuid NOT NULL REFERENCES compliance.organizations(org_id),
  evidence_id       uuid NOT NULL DEFAULT gen_random_uuid(),
  kind              text NOT NULL CHECK (kind IN (
                      'test_result', 'security_scan', 'access_review', 'offboarding', 'deployment_approval',
                      'backup_verification', 'recovery_exercise', 'incident_record', 'ai_evaluation',
                      'infrastructure_config', 'policy_approval', 'policy_acknowledgement', 'supplier_assessment',
                      'pen_test_report', 'training_record', 'other')),
  title             text NOT NULL,
  run_id            uuid,
  artefact_uri      text NOT NULL,              -- object-store URI in the immutable evidence bucket
  sha256            text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes        bigint CHECK (size_bytes IS NULL OR size_bytes >= 0),
  environment_kind  compliance.environment_kind NOT NULL,
  collected_at      timestamptz NOT NULL,
  collector         text NOT NULL,              -- pipeline or person role, never a secret
  retain_until      date,
  supersedes        uuid,                       -- correction of an earlier item (same org)
  metadata          jsonb NOT NULL DEFAULT '{}'::jsonb,
  recorded_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, evidence_id),
  UNIQUE (org_id, sha256, artefact_uri),
  FOREIGN KEY (org_id, run_id) REFERENCES compliance.test_runs(org_id, run_id),
  FOREIGN KEY (org_id, supersedes) REFERENCES compliance.evidence_items(org_id, evidence_id)
);

CREATE TABLE compliance.evidence_control_links (
  org_id       uuid NOT NULL,
  evidence_id  uuid NOT NULL,
  control_id   text NOT NULL,
  linked_at    timestamptz NOT NULL DEFAULT now(),
  linked_by    text NOT NULL,
  PRIMARY KEY (org_id, evidence_id, control_id),
  FOREIGN KEY (org_id, evidence_id) REFERENCES compliance.evidence_items(org_id, evidence_id),
  FOREIGN KEY (org_id, control_id) REFERENCES compliance.controls(org_id, control_id)
);

-- Emulator (or local) evidence must not be linked to controls that require real-cloud evidence.
CREATE FUNCTION compliance.check_evidence_env() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE ev compliance.environment_kind; need compliance.environment_kind;
BEGIN
  SELECT environment_kind INTO ev FROM compliance.evidence_items
   WHERE org_id = NEW.org_id AND evidence_id = NEW.evidence_id;
  SELECT min_evidence_env INTO need FROM compliance.controls
   WHERE org_id = NEW.org_id AND control_id = NEW.control_id;
  IF compliance.env_rank(ev) < compliance.env_rank(need) THEN
    RAISE EXCEPTION 'evidence % (%) cannot support control % which requires % evidence',
      NEW.evidence_id, ev, NEW.control_id, need USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER evidence_env_guard BEFORE INSERT ON compliance.evidence_control_links
  FOR EACH ROW EXECUTE FUNCTION compliance.check_evidence_env();

-- A control result other than not_tested/not_applicable must point at a run whose environment
-- meets the control minimum, and whose status agrees with the result.
CREATE FUNCTION compliance.check_control_result() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE r record;
BEGIN
  IF NEW.result_run_id IS NULL THEN RETURN NEW; END IF;
  SELECT environment_kind, status INTO r FROM compliance.test_runs
   WHERE org_id = NEW.org_id AND run_id = NEW.result_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'result_run_id % not found for org', NEW.result_run_id USING ERRCODE = 'foreign_key_violation';
  END IF;
  IF compliance.env_rank(r.environment_kind) < compliance.env_rank(NEW.min_evidence_env) THEN
    RAISE EXCEPTION 'control % requires % evidence; run is %', NEW.control_id, NEW.min_evidence_env, r.environment_kind
      USING ERRCODE = 'check_violation';
  END IF;
  IF (NEW.result = 'internal_test_passed' AND r.status <> 'passed')
     OR (NEW.result = 'internal_test_failed' AND r.status NOT IN ('failed', 'error')) THEN
    RAISE EXCEPTION 'control result % disagrees with run status %', NEW.result, r.status USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;
CREATE TRIGGER control_result_guard BEFORE INSERT OR UPDATE ON compliance.controls
  FOR EACH ROW EXECUTE FUNCTION compliance.check_control_result();

-- ------------------------------------------------------------------ people
CREATE TABLE compliance.people (
  org_id        uuid NOT NULL REFERENCES compliance.organizations(org_id),
  person_id     uuid NOT NULL DEFAULT gen_random_uuid(),
  display_name  text NOT NULL,
  work_email    text NOT NULL,
  person_type   text NOT NULL CHECK (person_type IN ('employee', 'contractor', 'service_account_owner')),
  started_on    date NOT NULL,
  ended_on      date,
  PRIMARY KEY (org_id, person_id),
  UNIQUE (org_id, work_email),
  CHECK (ended_on IS NULL OR ended_on >= started_on)
);

-- ------------------------------------------------------------------ policies
CREATE TABLE compliance.policies (
  org_id       uuid NOT NULL REFERENCES compliance.organizations(org_id),
  policy_code  text NOT NULL CHECK (policy_code ~ '^POL-[A-Z]+$'),
  title        text NOT NULL,
  owner_role   text NOT NULL,
  PRIMARY KEY (org_id, policy_code)
);

CREATE TABLE compliance.policy_versions (
  org_id          uuid NOT NULL,
  version_id      uuid NOT NULL DEFAULT gen_random_uuid(),
  policy_code     text NOT NULL,
  version         text NOT NULL CHECK (version ~ '^[0-9]+\.[0-9]+$'),
  status          compliance.policy_status NOT NULL DEFAULT 'draft',
  repo_path       text NOT NULL,                -- e.g. compliance/policies/POL-ISP.md
  commit_sha      text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  content_sha256  text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  effective_from  date,
  effective_to    date,
  next_review_on  date,
  created_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, version_id),
  UNIQUE (org_id, policy_code, version),
  FOREIGN KEY (org_id, policy_code) REFERENCES compliance.policies(org_id, policy_code),
  CHECK (status <> 'approved' OR effective_from IS NOT NULL),
  CHECK (effective_to IS NULL OR effective_from IS NULL OR effective_to >= effective_from)
);

CREATE TABLE compliance.policy_approvals (
  org_id         uuid NOT NULL,
  approval_id    uuid NOT NULL DEFAULT gen_random_uuid(),
  version_id     uuid NOT NULL,
  approver_id    uuid NOT NULL,
  approver_role  text NOT NULL,
  decision       text NOT NULL CHECK (decision IN ('approved', 'rejected')),
  decided_at     timestamptz NOT NULL DEFAULT now(),
  comment        text,
  PRIMARY KEY (org_id, approval_id),
  FOREIGN KEY (org_id, version_id) REFERENCES compliance.policy_versions(org_id, version_id),
  FOREIGN KEY (org_id, approver_id) REFERENCES compliance.people(org_id, person_id)
);

-- A version may become 'approved' only after an 'approved' decision exists.
CREATE FUNCTION compliance.check_policy_approval() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status = 'approved' AND NOT EXISTS (
       SELECT 1 FROM compliance.policy_approvals a
        WHERE a.org_id = NEW.org_id AND a.version_id = NEW.version_id AND a.decision = 'approved') THEN
    RAISE EXCEPTION 'policy version % has no approval record', NEW.version_id USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER policy_approval_guard BEFORE INSERT OR UPDATE ON compliance.policy_versions
  FOR EACH ROW EXECUTE FUNCTION compliance.check_policy_approval();

CREATE TABLE compliance.policy_acknowledgements (
  org_id           uuid NOT NULL,
  ack_id           uuid NOT NULL DEFAULT gen_random_uuid(),
  version_id       uuid NOT NULL,
  person_id        uuid NOT NULL,
  acknowledged_at  timestamptz NOT NULL DEFAULT now(),
  method           text NOT NULL CHECK (method IN ('portal_click', 'e_signature', 'onboarding_flow')),
  PRIMARY KEY (org_id, ack_id),
  UNIQUE (org_id, version_id, person_id),
  FOREIGN KEY (org_id, version_id) REFERENCES compliance.policy_versions(org_id, version_id),
  FOREIGN KEY (org_id, person_id) REFERENCES compliance.people(org_id, person_id)
);

-- ------------------------------------------------------------------ access reviews & offboarding (append-only)
CREATE TABLE compliance.access_reviews (
  org_id         uuid NOT NULL REFERENCES compliance.organizations(org_id),
  review_id      uuid NOT NULL DEFAULT gen_random_uuid(),
  system_name    text NOT NULL,                 -- e.g. 'keycloak-prod', 'gcp-org', 'github'
  period_start   date NOT NULL,
  period_end     date NOT NULL,
  reviewer_id    uuid NOT NULL,
  completed_at   timestamptz NOT NULL,
  evidence_id    uuid,
  PRIMARY KEY (org_id, review_id),
  FOREIGN KEY (org_id, reviewer_id) REFERENCES compliance.people(org_id, person_id),
  FOREIGN KEY (org_id, evidence_id) REFERENCES compliance.evidence_items(org_id, evidence_id),
  CHECK (period_end >= period_start)
);

CREATE TABLE compliance.access_review_items (
  org_id        uuid NOT NULL,
  review_id     uuid NOT NULL,
  item_no       int  NOT NULL,
  subject       text NOT NULL,                  -- account identifier (no secrets)
  entitlement   text NOT NULL,
  decision      text NOT NULL CHECK (decision IN ('keep', 'revoke', 'modify')),
  actioned_at   timestamptz,
  PRIMARY KEY (org_id, review_id, item_no),
  FOREIGN KEY (org_id, review_id) REFERENCES compliance.access_reviews(org_id, review_id),
  CHECK (decision = 'keep' OR actioned_at IS NOT NULL)
);

CREATE TABLE compliance.offboarding_records (
  org_id               uuid NOT NULL,
  offboarding_id       uuid NOT NULL DEFAULT gen_random_uuid(),
  person_id            uuid NOT NULL,
  last_working_day     date NOT NULL,
  idp_disabled_at      timestamptz NOT NULL,
  sessions_revoked_at  timestamptz NOT NULL,
  systems_revoked      text[] NOT NULL,
  assets_returned_at   timestamptz,
  verified_by          uuid NOT NULL,
  evidence_id          uuid,
  recorded_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, offboarding_id),
  FOREIGN KEY (org_id, person_id) REFERENCES compliance.people(org_id, person_id),
  FOREIGN KEY (org_id, verified_by) REFERENCES compliance.people(org_id, person_id),
  FOREIGN KEY (org_id, evidence_id) REFERENCES compliance.evidence_items(org_id, evidence_id)
);

-- Customer exit under the EU Data Act (notice -> transitional -> retrieval -> erasure).
CREATE TABLE compliance.customer_exits (
  org_id                 uuid NOT NULL,         -- the provider's org recording the exit
  exit_id                uuid NOT NULL DEFAULT gen_random_uuid(),
  customer_org_id        uuid NOT NULL REFERENCES compliance.organizations(org_id),
  notice_received_at     timestamptz NOT NULL,
  transitional_starts_at timestamptz NOT NULL,
  transitional_ends_at   timestamptz NOT NULL,
  retrieval_ends_at      timestamptz NOT NULL,
  export_evidence_id     uuid,
  erasure_started_at     timestamptz,
  backups_erased_at      timestamptz,
  deletion_certificate   uuid,
  PRIMARY KEY (org_id, exit_id),
  FOREIGN KEY (org_id) REFERENCES compliance.organizations(org_id),
  CHECK (transitional_starts_at <= notice_received_at + interval '2 months'),
  CHECK (transitional_ends_at   >= transitional_starts_at),
  CHECK (retrieval_ends_at      >= transitional_ends_at + interval '30 days'),
  CHECK (erasure_started_at IS NULL OR erasure_started_at >= retrieval_ends_at)
);

-- ------------------------------------------------------------------ incidents
CREATE TABLE compliance.incidents (
  org_id                   uuid NOT NULL REFERENCES compliance.organizations(org_id),
  incident_id              uuid NOT NULL DEFAULT gen_random_uuid(),
  reference                text NOT NULL,       -- e.g. INC-2027-001
  is_exercise              boolean NOT NULL DEFAULT false,
  severity                 text NOT NULL CHECK (severity IN ('sev1', 'sev2', 'sev3', 'sev4')),
  category                 text NOT NULL,
  affected_customer_orgs   uuid[] NOT NULL DEFAULT '{}',
  personal_data_breach     boolean NOT NULL DEFAULT false,
  dora_fe_affected         boolean NOT NULL DEFAULT false,
  aware_at                 timestamptz NOT NULL,
  confirmed_at             timestamptz,
  contained_at             timestamptz,
  resolved_at              timestamptz,
  customer_notified_at     timestamptz,
  dpc_notified_at          timestamptz,         -- only when the provider is controller
  summary                  text NOT NULL,       -- no sensitive payloads
  root_cause               text,
  lessons_learned          text,
  PRIMARY KEY (org_id, incident_id),
  UNIQUE (org_id, reference),
  CHECK (confirmed_at IS NULL OR confirmed_at >= aware_at)
);

CREATE TABLE compliance.incident_events (            -- append-only timeline
  org_id       uuid NOT NULL,
  incident_id  uuid NOT NULL,
  event_no     int  NOT NULL,
  occurred_at  timestamptz NOT NULL,
  event_type   text NOT NULL,                  -- detected, classified, notified_customer, notified_dpc, contained, ...
  actor_role   text NOT NULL,
  note         text,
  evidence_id  uuid,
  PRIMARY KEY (org_id, incident_id, event_no),
  FOREIGN KEY (org_id, incident_id) REFERENCES compliance.incidents(org_id, incident_id),
  FOREIGN KEY (org_id, evidence_id) REFERENCES compliance.evidence_items(org_id, evidence_id)
);

-- ------------------------------------------------------------------ risk register
CREATE TABLE compliance.risk_register (
  org_id          uuid NOT NULL REFERENCES compliance.organizations(org_id),
  risk_id         text NOT NULL CHECK (risk_id ~ '^R-[0-9]{3,}$'),
  title           text NOT NULL,
  category        text NOT NULL CHECK (category IN ('information_security', 'privacy', 'ai', 'supplier', 'resilience', 'legal', 'other')),
  description     text NOT NULL,
  likelihood      smallint NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
  impact          smallint NOT NULL CHECK (impact BETWEEN 1 AND 5),
  inherent_score  smallint GENERATED ALWAYS AS (likelihood * impact) STORED,
  treatment       text NOT NULL CHECK (treatment IN ('mitigate', 'accept', 'transfer', 'avoid')),
  residual_likelihood smallint CHECK (residual_likelihood BETWEEN 1 AND 5),
  residual_impact     smallint CHECK (residual_impact BETWEEN 1 AND 5),
  owner_role      text NOT NULL,
  status          text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'treated', 'accepted', 'closed')),
  accepted_by     uuid,
  next_review_on  date NOT NULL,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, risk_id),
  FOREIGN KEY (org_id, accepted_by) REFERENCES compliance.people(org_id, person_id),
  CHECK (status <> 'accepted' OR accepted_by IS NOT NULL)
);

CREATE TABLE compliance.risk_control_links (
  org_id      uuid NOT NULL,
  risk_id     text NOT NULL,
  control_id  text NOT NULL,
  PRIMARY KEY (org_id, risk_id, control_id),
  FOREIGN KEY (org_id, risk_id) REFERENCES compliance.risk_register(org_id, risk_id),
  FOREIGN KEY (org_id, control_id) REFERENCES compliance.controls(org_id, control_id)
);

-- ------------------------------------------------------------------ AI inventory & evaluations
CREATE TABLE compliance.ai_inventory (
  org_id                   uuid NOT NULL REFERENCES compliance.organizations(org_id),
  ai_system_id             text NOT NULL CHECK (ai_system_id ~ '^AI-[0-9]{3}$'),
  name                     text NOT NULL,
  purpose                  text NOT NULL,
  provider_role             compliance.ai_role NOT NULL,
  model_source             text NOT NULL,       -- e.g. 'third-party GPAI via Vertex AI', 'open-weight'
  model_name               text,
  model_version            text,
  processing_region        text NOT NULL,       -- e.g. 'europe-west1'
  prompt_retention_by_provider text,            -- as stated by provider; mark unverified claims
  ai_act_class             compliance.ai_act_class NOT NULL DEFAULT 'undetermined',
  art50_marking_required   boolean,
  classification_rationale text,
  counsel_confirmed_at     timestamptz,
  owner_role               text NOT NULL,
  status                   text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'in_development', 'live', 'retired')),
  PRIMARY KEY (org_id, ai_system_id)
);

CREATE TABLE compliance.ai_evaluations (
  org_id              uuid NOT NULL,
  eval_id             uuid NOT NULL DEFAULT gen_random_uuid(),
  ai_system_id        text NOT NULL,
  suite               text NOT NULL,           -- e.g. 'tests/agent-security', 'promptfoo:injection-v3'
  trigger             text NOT NULL CHECK (trigger IN ('model_change', 'prompt_change', 'workflow_change', 'tool_change',
                        'permission_change', 'retrieval_change', 'memory_change', 'connector_change',
                        'infrastructure_change', 'scheduled', 'third_party')),
  aiuc1_refs          text[] NOT NULL DEFAULT '{}',
  model_version       text NOT NULL,
  prompt_version      text NOT NULL,
  scenarios_total     int NOT NULL CHECK (scenarios_total >= 0),
  scenarios_failed    int NOT NULL CHECK (scenarios_failed >= 0),
  environment_kind    compliance.environment_kind NOT NULL,
  run_id              uuid,
  evidence_id         uuid,
  third_party_assessor text,
  run_at              timestamptz NOT NULL,
  PRIMARY KEY (org_id, eval_id),
  FOREIGN KEY (org_id, ai_system_id) REFERENCES compliance.ai_inventory(org_id, ai_system_id),
  FOREIGN KEY (org_id, run_id) REFERENCES compliance.test_runs(org_id, run_id),
  FOREIGN KEY (org_id, evidence_id) REFERENCES compliance.evidence_items(org_id, evidence_id),
  CHECK (scenarios_failed <= scenarios_total),
  CHECK (trigger <> 'third_party' OR third_party_assessor IS NOT NULL)
);

-- ------------------------------------------------------------------ subprocessors
CREATE TABLE compliance.subprocessors (
  org_id                uuid NOT NULL REFERENCES compliance.organizations(org_id),
  subprocessor_id       text NOT NULL,
  legal_name            text NOT NULL,          -- e.g. 'Google Cloud EMEA Limited'
  service               text NOT NULL,
  data_categories       text[] NOT NULL,
  processing_locations  text[] NOT NULL,
  transfer_mechanism    text,                   -- e.g. 'EU only', 'SCCs', 'EU-US DPF'
  dpa_signed_on         date,
  last_assessed_on      date,
  dora_ctpp             boolean NOT NULL DEFAULT false,
  status                text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'active', 'retired')),
  customer_notice_sent_at timestamptz,
  PRIMARY KEY (org_id, subprocessor_id)
);

-- ------------------------------------------------------------------ append-only enforcement
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['test_runs', 'evidence_items', 'evidence_control_links', 'policy_approvals',
                           'policy_acknowledgements', 'access_reviews', 'access_review_items',
                           'offboarding_records', 'incident_events', 'ai_evaluations'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON compliance.%I
                    FOR EACH ROW EXECUTE FUNCTION compliance.forbid_mutation()', t || '_append_only', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON compliance.%I
                    FOR EACH STATEMENT EXECUTE FUNCTION compliance.forbid_mutation()', t || '_no_truncate', t);
  END LOOP;
END;
$$;

-- ------------------------------------------------------------------ row-level security (org scope)
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['controls', 'control_framework_mappings', 'test_runs', 'evidence_items',
                           'evidence_control_links', 'people', 'policies', 'policy_versions', 'policy_approvals',
                           'policy_acknowledgements', 'access_reviews', 'access_review_items', 'offboarding_records',
                           'customer_exits', 'incidents', 'incident_events', 'risk_register', 'risk_control_links',
                           'ai_inventory', 'ai_evaluations', 'subprocessors'] LOOP
    EXECUTE format('ALTER TABLE compliance.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE compliance.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY org_isolation ON compliance.%I
                    USING (org_id = compliance.current_org())
                    WITH CHECK (org_id = compliance.current_org())', t);
  END LOOP;
END;
$$;

-- ------------------------------------------------------------------ application role
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'compliance_app') THEN
    CREATE ROLE compliance_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END;
$$;
GRANT USAGE ON SCHEMA compliance TO compliance_app;
GRANT SELECT ON ALL TABLES IN SCHEMA compliance TO compliance_app;
GRANT INSERT ON ALL TABLES IN SCHEMA compliance TO compliance_app;
GRANT UPDATE ON compliance.controls, compliance.policy_versions, compliance.incidents,
                compliance.risk_register, compliance.ai_inventory, compliance.subprocessors,
                compliance.customer_exits TO compliance_app;
REVOKE INSERT ON compliance.organizations, compliance.frameworks FROM compliance_app;
-- No DELETE or TRUNCATE is granted on any table.

-- ------------------------------------------------------------------ indexes
CREATE INDEX ON compliance.test_runs (org_id, test_id, started_at DESC);
CREATE INDEX ON compliance.evidence_items (org_id, kind, collected_at DESC);
CREATE INDEX ON compliance.evidence_control_links (org_id, control_id);
CREATE INDEX ON compliance.ai_evaluations (org_id, ai_system_id, run_at DESC);
CREATE INDEX ON compliance.incidents (org_id, aware_at DESC);

-- ------------------------------------------------------------------ reporting view
CREATE VIEW compliance.control_evidence_status WITH (security_invoker = true) AS
SELECT c.org_id, c.control_id, c.title, c.min_evidence_env, c.result,
       count(l.evidence_id)              AS linked_evidence,
       max(e.collected_at)               AS latest_evidence_at
  FROM compliance.controls c
  LEFT JOIN compliance.evidence_control_links l ON l.org_id = c.org_id AND l.control_id = c.control_id
  LEFT JOIN compliance.evidence_items e ON e.org_id = l.org_id AND e.evidence_id = l.evidence_id
 GROUP BY c.org_id, c.control_id, c.title, c.min_evidence_env, c.result;
GRANT SELECT ON compliance.control_evidence_status TO compliance_app;

-- ------------------------------------------------------------------ SLA views
-- (timestamptz arithmetic is not immutable, so SLA flags are views rather than generated columns)
CREATE VIEW compliance.offboarding_sla WITH (security_invoker = true) AS
SELECT o.org_id, o.offboarding_id, o.person_id, o.last_working_day, o.idp_disabled_at,
       (o.idp_disabled_at <= ((o.last_working_day + 1)::timestamp AT TIME ZONE 'UTC')) AS idp_disabled_by_next_day
  FROM compliance.offboarding_records o;

CREATE VIEW compliance.incident_notice_sla WITH (security_invoker = true) AS
SELECT i.org_id, i.incident_id, i.reference, i.aware_at, i.confirmed_at, i.customer_notified_at,
       (i.customer_notified_at - i.confirmed_at)                            AS confirm_to_notice,
       (i.customer_notified_at - i.aware_at)                                AS aware_to_notice,
       (i.customer_notified_at IS NOT NULL AND i.confirmed_at IS NOT NULL
        AND i.customer_notified_at <= i.confirmed_at + interval '24 hours') AS contractual_24h_met,
       (i.personal_data_breach AND i.dpc_notified_at IS NOT NULL
        AND i.dpc_notified_at <= i.aware_at + interval '72 hours')         AS gdpr_72h_met_when_controller
  FROM compliance.incidents i;
GRANT SELECT ON compliance.offboarding_sla, compliance.incident_notice_sla TO compliance_app;

COMMIT;
