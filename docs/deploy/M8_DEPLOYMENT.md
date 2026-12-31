# M8 deployment integration

**Status:** verified on local containers and emulators only (workflow `deploy-m8`: images,
full-stack compose smoke e2e, Helm checks, tofu wiring against floci-gcp). Nothing here has been
applied to a real cloud account or a real Kubernetes cluster. Real-cloud execution is the Stage C
release gate and stays **closed** until the owner authorises it (checklist at the end).

## What ships

| Artifact | Path | Notes |
|---|---|---|
| `axiom-server` | `crates/server/src/main.rs` | `serve` (API), `migrate` (migration role, advisory lock), `check-config` |
| `axiom-worker` | `crates/server/src/bin/axiom-worker.rs` | outbox relay (lease-based claim), daily permit-ledger purge, automation runs (lease-based job queue) |
| server / worker images | `deployment/docker/rust.Dockerfile` | multi-stage; runtime `distroless/cc-debian13:nonroot` pinned by digest (M0.5; debian12 is deprecated upstream); uid 65532; no shell |
| web image | `deployment/docker/web.Dockerfile`, `nginx.conf.template` | static build, unprivileged nginx; CSP + `frame-ancestors 'none'` + HSTS as HTTP headers; same-origin `/api/` proxy |
| full-stack compose | `deployment/compose/compose.full.yaml`, `full/` | PG18 + PgBouncer + Keycloak + server + worker + web (+ Floci GCP/AWS, floci-az, Azurite profiles) |
| Helm chart | `deployment/helm/axiom` | pooled / silo / BYOC values, NetworkPolicies, restricted pod security, ExternalSecret refs, migration hook |
| tofu -> Helm values | `infrastructure/tofu/axiom-helm-values` | provider-free module: deploy-stack outputs -> values YAML |

## Profiles and configuration

Configuration is environment-only and validated by `axiom_config::AppConfig` before anything
connects (the same rules as every other Axiom process). Staging, production and BYOC profiles
refuse: emulator endpoints and emulator env vars, plain-http endpoints, non-TLS database hosts,
dummy and static long-lived cloud credentials (AKIA keys, key files, client secrets, account keys,
SAS tokens), `AXIOM_ALLOW_INSECURE`, `AXIOM_TEST_*` variables and any binary built with the
`test-impls` feature. BYOC additionally refuses `full` telemetry and control-plane data export.
Local profiles refuse real-cloud endpoints. Exit code 2 = configuration refused.

Process settings added by M8 (`crates/server/src/settings.rs`):

| Variable | Default | Rule |
|---|---|---|
| `AXIOM_BINDING_KEY_FILE` | required | file with the hex tenant-binding key (>= 32 bytes, CSPRNG). Inline `AXIOM_BINDING_KEY` is refused |
| `AXIOM_BINDING_KEY_ID` | `k1` | key id in binding tokens |
| `AXIOM_DEPLOYMENT_ID` | required | `[a-z0-9_-]{1,63}`; part of every binding token's scope |
| `AXIOM_ISOLATION` | `pooled` (`byoc` for BYOC) | `byoc` for, and only for, BYOC profiles |
| `AXIOM_SILO_TENANT` | - | required for `silo` (one release per silo tenant) |
| `AXIOM_ADMIN_ADDR` | `127.0.0.1:9090` | `/livez`, `/readyz`, `/metrics`; never routed through ingress |
| `AXIOM_DB_MAX_CONNECTIONS` | 10 | 1-200 |
| `AXIOM_LOGOUT_AUDIENCES` | `axiom-web` | back-channel logout token audiences |
| `AXIOM_MIGRATOR_DATABASE_URL` | - | `migrate` only; TLS + non-dummy password outside local |
| `AXIOM_RELAY_DATABASE_URL`, `AXIOM_OUTBOX_QUEUE`, `AXIOM_GCP_PROJECT` | - | worker outbox relay |
| `AXIOM_WORKER_TENANTS` | empty | tenant UUIDs for the permit purge (the runtime role cannot list tenants) |
| `AXIOM_PERMIT_RETENTION_DAYS` | 30 | 1-400 (database floor 1 day) |
| `AXIOM_WORKER_AUTOMATION`, `AXIOM_AUTOMATION_POLL_SECS` | `on`, 5 | automation loop per tenant in `AXIOM_WORKER_TENANTS` |

The API server declares its profile to `axiom_api::AppState::with_profile`, so the synthetic demo
seed route exists only in local profiles. It also wires the back-channel logout revocation hub
(PostgreSQL-shared revocations, polled every `AXIOM_REVOCATION_POLL_SECS`).

## Migrations

* Run by `axiom-server migrate` as `axiom_migrator`, never by the serving process: Helm
  `pre-install,pre-upgrade` Job (`templates/migrate-job.yaml`), compose service `migrate`.
* One runner at a time: session advisory lock with a bounded wait (`AXIOM_MIGRATION_LOCK_WAIT_SECS`,
  default 300) plus sqlx's own lock. Connect **directly** to PostgreSQL (PgBouncer transaction
  pooling cannot hold session locks).
* Refused: a dirty schema (a migration recorded as failed), a schema newer than the binary
  (applied versions it does not embed), checksum drift of an applied migration.
* After migrating it installs the binding key and the deployment identity
  (`axiom.install_binding_key`, `axiom.configure_deployment`), idempotently.
* Bootstrap (roles, extensions, schema) is a one-time privileged step:
  `deployment/postgres/bootstrap.sql` (compose: `db-init`).

## Upgrade and rollback

1. Build images; record digests; scan (trivy) and keep SBOMs (CI artifacts).
2. `tofu apply` the deploy stack vN+1 (approval-gated workflow; procedure in
   [../BYOC_DEPLOY_UPGRADE.md](../BYOC_DEPLOY_UPGRADE.md)).
3. Render values: `infrastructure/tofu/axiom-helm-values` (digests, outputs, secret NAMES).
4. `helm upgrade --atomic`: ExternalSecret hook -> migration Job -> rolling update
   (`maxUnavailable: 0`), PodDisruptionBudgets keep one server and one web pod.
5. Rollback = previous image digests (`helm rollback`). Migrations are expand/contract, so the
   previous image runs against the newer schema; the migration Job of the older image refuses to
   touch a newer schema (by design), so rollback never migrates backwards. A contract migration
   that would break the previous image must ship one release after the code that stops using it.

Graceful shutdown: SIGTERM -> readiness off -> drain (`AXIOM_SHUTDOWN_DRAIN_SECS`) -> listeners
stop, in-flight requests finish; the worker stops after its current cycle (lease-based outbox
claims are reclaimed by another worker if one dies mid-cycle).

## Secrets

* The chart never contains secret values (CI asserts no `data:`/`stringData:` in rendered output).
  It references a Secret populated by the External Secrets Operator from the cloud secret
  manager (`secrets.externalSecret.remoteRefs` are entry **names**), or any pre-created Secret.
* Cloud access uses workload identity only (`serviceAccount.annotations`, e.g. GKE
  `iam.gke.io/gcp-service-account`); `automountServiceAccountToken: false` everywhere.
* Secrets are files only (M0.5): the runtime Secret's keys are mounted read-only at
  `/run/secrets/axiom` (mode 0440) and the workloads set `AXIOM_DATABASE_URL_FILE`,
  `AXIOM_RELAY_DATABASE_URL_FILE` (worker, outbox on), `AXIOM_MIGRATOR_DATABASE_URL_FILE`
  (migration Job) and `AXIOM_BINDING_KEY_FILE`. `axiom-config` reads each `*_FILE` once, trims it,
  refuses a file other users may read or non-owners may write (mode & 0o026), an empty, oversized
  (> 64 KiB) or non-UTF-8 file, and setting both `KEY` and `KEY_FILE`; the value then passes the
  same production guard as an inline value. No `secretKeyRef` environment variables remain (CI
  asserts it) and the checkov CKV_K8S_35 skips are gone.

## Kubernetes hardening

Pod Security `restricted` compatible (non-root, seccomp RuntimeDefault, no privilege escalation,
all capabilities dropped, read-only root filesystem); optional Namespace with PSA labels
(`podSecurity.createNamespace`). NetworkPolicies: default deny for the release, then web <- ingress
controller, server <- web/ingress controller, admin ports <- monitoring namespace; egress only to
DNS, the database CIDR, the identity provider CIDRs and the Google APIs VIP
(`199.36.153.4/30`, matching the deploy stack firewall). TLS is mandatory when ingress is enabled.

* **GKE metadata server** (M0.5): with Workload Identity Federation for GKE under default-deny,
  server and worker need egress to `169.254.169.252/32:988` and, on GKE Dataplane V2,
  `169.254.169.254/32:80`
  (<https://docs.cloud.google.com/kubernetes-engine/docs/how-to/network-policy#network-policy-and-workload-identity>).
  `networkPolicy.gkeMetadataServer`: `auto` (default; on for `byoc-gcp`, off otherwise), `on`, `off`.
  Turn it `on` for `production-gcp`/`staging-gcp` on GKE with Workload Identity. Web and the
  migration Job never get it.
* **Migration Job ordering**: its NetworkPolicy (`axiom-migrate`, DNS + database only) is a
  pre-install/pre-upgrade hook with weight -10, lower than the Job (-5), so it exists before the
  Job's pod on the first install too (regular release objects, including the default deny, are
  created only after pre-install hooks). It is kept between releases (`before-hook-creation`) and,
  like every hook object, is not deleted by `helm uninstall`.
* **Namespace ownership** is optional: `podSecurity.createNamespace=false` (default) expects an
  existing namespace labelled for PSA `restricted`; `true` renders the Namespace with those labels
  (only when no other tool creates it).

## Rate limiting behind proxies (M0.5)

The API keeps a token bucket per client address before authentication and per principal after it
(`AXIOM_RATE_LIMIT_BURST`, default 120; `AXIOM_RATE_LIMIT_PER_SEC`, default 20). Behind the web
tier or an ingress controller the TCP peer is a proxy, so the client address comes from the
forwarding header, believed ONLY from peers in `AXIOM_TRUSTED_PROXY_CIDRS` (Helm
`config.trustedProxyCidrs`, default empty = trust nobody) and ONLY from the header named by
`AXIOM_FORWARDED_HEADER` (`x-forwarded-for`, the default, written by the web nginx with
`$proxy_add_x_forwarded_for`; or `forwarded`, RFC 7239). The chain is walked from the right and the
first untrusted hop is the client; a header from any other peer is ignored; `/0` is refused. IPv6
clients share a bucket per /64. Production checklist: set the pod CIDR of the web tier and of the
ingress controller (e.g. the GKE cluster's pod range); leave it empty only when the API is reached
directly. Compose pins the web container to `10.231.0.10` on the edge network and trusts only that
address.

## Observability

`/metrics` (admin port): `axiom_build_info`, `axiom_ready`, `axiom_draining`,
`axiom_http_responses_total{class}`, worker counters (`axiom_outbox_*`, `axiom_permit_purge_*`) and
`axiom_worker_agents_enabled`. No tenant identifiers, no configuration values. Logs are JSON on
stdout with correlation ids from the API; configuration errors log the violation code and key only.

## Known gaps (honest list)

* **Agents planning not started**: no hosted model adapter in this build makes live calls
  (`axiom_model_gateway::StubAdapter`). Since M0.5 the worker runs the agents queue in
  **execute-only** mode (`AXIOM_WORKER_AGENTS`, Helm `worker.agentsExecutor.enabled`, default on):
  approved drafts (agent runs and automation drafts) execute under the single-use approval permit,
  kill switch, session and reviewed-diff checks; `plan` jobs stay queued. The worker hydrates each
  tenant's durable agent profiles (written by agent registration since M0.5) before every cycle;
  agents registered before M0.5 have no durable profile and must be re-registered by an MFA admin
  or their executions are refused (fail closed). The smoke e2e still checks registration/approval
  refusals without MFA; the positive execute path is covered by the agents PG suite
  (`AG-PG-M05-execute-only-worker`), because producing a draft end-to-end needs a model or an
  automation workflow fixture. Outcomes has no background queue (nothing to run).
* **Outbox publisher wired for GCP Pub/Sub only.** AWS/Azure profiles must set
  `AXIOM_WORKER_OUTBOX=off` (the worker refuses otherwise). Pooled deployments need a shared topic;
  the tenant-data module creates per-tenant topics (fits silo/BYOC).
* **Policy installs are per process** (`Enforcer` is in memory); multi-replica policy distribution
  is not part of M8.
* Full-stack compose runs `local-core` (no message bus); the emulators run alongside but the
  server does not use them. Cloud adapter coverage stays in Stage B (`ci-stage-b-emulators`).
* No real Kubernetes cluster: manifests are validated by kubeconform/checkov/trivy only.
* **Time-boxed image scan exceptions (server/worker only)**: the `distroless/cc-debian12:nonroot`
  digest shipped libc6 and libssl3 versions with a Debian fix available (CVE-2026-136270,
  CVE-2026-84782), and distroless no longer rebuilds Debian 12 images (deprecated Sept 2026), so
  M0.5 moved the runtime to `cc-debian13:nonroot`; the exceptions stay only while a scan of the new
  base still reports them. Both are recorded in
  `deployment/docker/trivyignore-distroless.yaml` with a reachability statement (no setuid
  binaries, no privilege escalation, binaries use rustls and never load OpenSSL) and expire on
  2027-01-31, after which the image scan fails again. Bump the base digest as soon as distroless
  republishes. The web image is scanned with no exceptions (`apk upgrade` at build time).

## Stage C checklist (for Ram; gate stays closed until each item is signed off)

- [ ] Owner authorisation for real-cloud spend, project/account ids, budget + kill switch (OI-11).
- [ ] Registry chosen; images pushed by CI with provenance; digests recorded in the release.
- [ ] GKE (or Cloud Run) cluster plan approved; External Secrets Operator + ClusterSecretStore with
      Workload Identity; NetworkPolicy enforcement enabled (Dataplane V2).
- [ ] Cloud SQL (PG18) private IP; bootstrap run by the owner; role passwords or IAM DB auth in
      Secret Manager; TLS `verify-full`.
- [ ] Production Keycloak realm (`deployment/keycloak-prod`) with MFA policy; issuer https.
- [ ] Binding key generated in Secret Manager (CSPRNG, 32 bytes, hex); rotation procedure tested.
- [ ] Deploy stack apply via `gcp-sandbox.yml` (approval-gated), then `axiom-helm-values`, then
      `helm upgrade --install --atomic` into a namespace with PSA `restricted`.
- [ ] Post-deploy checks: `/readyz`, smoke against real IdP (no demo route), refusal of emulator
      env in staging, back-channel logout, permit purge run, outbox to the real topic.
- [ ] Rollback rehearsal (previous digests) and migration refusal on newer schema observed.
- [ ] Security review of the live deployment; evidence recorded (docs/CLOUD_EVIDENCE.md).

## CI

Workflow `.github/workflows/deploy-m8.yml`: `helm-chart`, `tofu-wiring`, `images-and-smoke`.
Stage A builds, lints and unit-tests `crates/server` (settings, migration preflight, headers,
admin metrics, purge schedule). Results are reported per check (passed / failed; nothing is
skipped silently).
