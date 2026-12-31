\set ON_ERROR_STOP 0
INSERT INTO compliance.organizations VALUES ('11111111-1111-1111-1111-111111111111','Provider','provider'),('22222222-2222-2222-2222-222222222222','Other','customer');
INSERT INTO compliance.frameworks VALUES ('soc2','SOC 2','TSC 2017 (PoF 2022)',NULL,'2026-12-30');
SET ROLE compliance_app;
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
INSERT INTO compliance.controls(org_id,control_id,domain,title,requirement,owner_role,min_evidence_env) VALUES
 ('11111111-1111-1111-1111-111111111111','AX-TEN-007','Tenant','Two-tenant suite','x','CTO','real'),
 ('11111111-1111-1111-1111-111111111111','AX-CLD-002','Cloud','Contract tests','x','CTO','emulator');
INSERT INTO compliance.test_runs(org_id,run_id,test_id,suite,environment_profile,provider,environment_kind,emulator_image,emulator_digest,commit_sha,started_at,finished_at,expected,actual,status)
 VALUES ('11111111-1111-1111-1111-111111111111','aaaaaaaa-0000-0000-0000-000000000001','CC-OBJ-001','tests/cloud-contracts','local-aws','aws','emulator','floci/floci:2.7.0','sha256:'||repeat('a',64),repeat('b',40),now()-interval '1 min',now(),'round trip','round trip','passed');
INSERT INTO compliance.evidence_items(org_id,evidence_id,kind,title,run_id,artefact_uri,sha256,environment_kind,collected_at,collector)
 VALUES ('11111111-1111-1111-1111-111111111111','eeeeeeee-0000-0000-0000-000000000001','test_result','junit','aaaaaaaa-0000-0000-0000-000000000001','gs://ev/1.xml',repeat('c',64),'emulator',now(),'ci');
INSERT INTO compliance.evidence_control_links VALUES ('11111111-1111-1111-1111-111111111111','eeeeeeee-0000-0000-0000-000000000001','AX-CLD-002',now(),'ci');
COMMIT;
\echo '--- expect ERROR: emulator evidence -> real-only control'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
INSERT INTO compliance.evidence_control_links VALUES ('11111111-1111-1111-1111-111111111111','eeeeeeee-0000-0000-0000-000000000001','AX-TEN-007',now(),'ci'); ROLLBACK;
\echo '--- expect ERROR: control passed from emulator run'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
UPDATE compliance.controls SET result='internal_test_passed', result_run_id='aaaaaaaa-0000-0000-0000-000000000001' WHERE control_id='AX-TEN-007'; ROLLBACK;
\echo '--- expect ERROR: append-only update'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
UPDATE compliance.test_runs SET status='failed'; ROLLBACK;
\echo '--- expect ERROR: delete not granted'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
DELETE FROM compliance.evidence_items; ROLLBACK;
\echo '--- expect ERROR: bad sha256'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
INSERT INTO compliance.evidence_items(org_id,kind,title,artefact_uri,sha256,environment_kind,collected_at,collector) VALUES ('11111111-1111-1111-1111-111111111111','other','x','gs://x','abc','real',now(),'ci'); ROLLBACK;
\echo '--- expect ERROR: RLS write into other org'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
INSERT INTO compliance.controls(org_id,control_id,domain,title,requirement,owner_role) VALUES ('22222222-2222-2222-2222-222222222222','AX-GOV-001','g','t','r','o'); ROLLBACK;
\echo '--- expect 0 rows: other org cannot see'
BEGIN; SET LOCAL app.org_id='22222222-2222-2222-2222-222222222222'; SELECT count(*) AS visible FROM compliance.controls; ROLLBACK;
\echo '--- expect ERROR: policy approved without approval'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
INSERT INTO compliance.policies VALUES ('11111111-1111-1111-1111-111111111111','POL-ISP','InfoSec','CISO');
INSERT INTO compliance.policy_versions(org_id,policy_code,version,status,repo_path,commit_sha,content_sha256,effective_from) VALUES ('11111111-1111-1111-1111-111111111111','POL-ISP','1.0','approved','compliance/policies/POL-ISP.md',repeat('d',40),repeat('e',64),'2027-01-01'); ROLLBACK;
\echo '--- expect ERROR: Data Act retrieval < 30 days'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111';
INSERT INTO compliance.customer_exits(org_id,customer_org_id,notice_received_at,transitional_starts_at,transitional_ends_at,retrieval_ends_at) VALUES ('11111111-1111-1111-1111-111111111111','22222222-2222-2222-2222-222222222222','2027-01-01','2027-02-01','2027-03-01','2027-03-15'); ROLLBACK;
\echo '--- expect status row (ok)'
BEGIN; SET LOCAL app.org_id='11111111-1111-1111-1111-111111111111'; SELECT control_id, min_evidence_env, result, linked_evidence FROM compliance.control_evidence_status ORDER BY 1; ROLLBACK;
