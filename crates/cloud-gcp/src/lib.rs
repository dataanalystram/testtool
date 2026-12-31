//! GCP adapters for the provider-neutral cloud traits (ADR-004).
//!
//! * [`GcsObjectStore`] - `ObjectStorageProvider` on Cloud Storage. Data plane (upload /
//!   download) uses the official `google-cloud-storage` crate. Object administration (head /
//!   list / delete) uses the official `StorageControl` gRPC client in production; in emulator
//!   mode it uses the documented JSON API, because floci-gcp does not implement the gRPC-only
//!   `google.storage.v2` control surface that `StorageControl` speaks (stated in floci-gcp's
//!   own Rust compatibility test, `compatibility-tests/sdk-test-rust/tests/gcs.rs`).
//! * [`SecretManagerStore`] - `SecretProvider` on Secret Manager (official
//!   `google-cloud-secretmanager-v1`), user-managed replication pinned to approved regions.
//! * [`CloudKmsKeyProvider`] - `EncryptionKeyProvider` on Cloud KMS (official
//!   `google-cloud-kms-v1`); the caller's AAD is passed as Cloud KMS
//!   `additionalAuthenticatedData`, so ciphertext for one tenant does not decrypt under another.
//! * [`PubSubQueue`] - `MessageQueueProvider` + `EventProvider` on Pub/Sub via its documented
//!   REST API. The official `google-cloud-pubsub` crate is gRPC streaming with automatic lease
//!   management, which cannot express the trait's explicit visibility timeout; REST `pull` +
//!   `modifyAckDeadline` can (see docs/adr/MULTICLOUD_TESTING.md).
//!
//! Construction:
//! * production / BYOC: `*::production(...)` builds clients from Application Default
//!   Credentials, i.e. GKE / Cloud Run Workload Identity (short-lived, platform-issued). No
//!   service-account key files.
//! * emulator (floci-gcp): [`GcpEmulator`] accepts only an explicit loopback endpoint and uses
//!   anonymous credentials, so no credential discovery and no metadata-server lookup
//!   (169.254.169.254 / metadata.google.internal) ever happens.
//!
//! Emulator results are evidence of functional behaviour only, never of IAM, VPC-SC, CMEK
//! custody or tenant isolation (docs/EMULATOR_LIMITATIONS.md).

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use rand::RngCore as _;
use serde_json::{Value, json};

use axiom_cloud::{
    CloudError, CloudResult, DataKey, EncryptionKeyProvider, EventProvider, MessageQueueProvider, ObjectMeta, ObjectStorageProvider,
    PutOptions, ReceivedMessage, SecretProvider, SecretValue, validate_name,
};

use google_cloud_kms_v1::client::KeyManagementService;
use google_cloud_secretmanager_v1::client::SecretManagerService;
use google_cloud_storage::client::{Storage, StorageControl};

/// Regions approved for provider-managed GCP data (owner decision, 30 Dec 2026). A DR region is
/// an open owner/counsel decision (docs/GCP_SANDBOX_PLAN.md).
pub const APPROVED_REGIONS: &[&str] = &["europe-west1"];

// ---------------------------------------------------------------- error mapping

fn classify_http(op: &str, status: Option<u16>, detail: &str) -> CloudError {
    let msg = format!("{op}: {}", detail.chars().take(300).collect::<String>());
    match status {
        Some(404) => CloudError::NotFound(msg),
        Some(409 | 412) => CloudError::AlreadyExists(msg),
        Some(401 | 403) => CloudError::PermissionDenied(msg),
        Some(400) => CloudError::InvalidArgument(msg),
        Some(429 | 500..=599) => CloudError::Transient(msg),
        _ => CloudError::Provider(msg),
    }
}

/// Map a google-cloud-rust (gax) error from its HTTP status, then its RPC status code.
fn map_gax(op: &str, err: &google_cloud_gax::error::Error) -> CloudError {
    use google_cloud_gax::error::rpc::Code;
    let status = err.http_status_code().or_else(|| {
        err.status().map(|s| match s.code {
            Code::NotFound => 404,
            Code::AlreadyExists => 409,
            Code::FailedPrecondition => 412,
            Code::PermissionDenied | Code::Unauthenticated => 403,
            Code::InvalidArgument => 400,
            Code::Unavailable | Code::ResourceExhausted | Code::DeadlineExceeded => 503,
            _ => 0,
        })
    });
    if err.is_timeout() || err.is_connect() {
        return CloudError::Transient(format!("{op}: {err}"));
    }
    classify_http(op, status, &err.to_string())
}

fn map_reqwest(op: &str, err: reqwest::Error) -> CloudError {
    if err.is_timeout() || err.is_connect() {
        CloudError::Transient(format!("{op}: {err}"))
    } else {
        CloudError::Provider(format!("{op}: {err}"))
    }
}

async fn check(op: &str, resp: reqwest::Response) -> CloudResult<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    Err(classify_http(op, Some(status), &body))
}

// ---------------------------------------------------------------- endpoints

/// Validate an emulator endpoint: http(s), loopback host (127.0.0.0/8, ::1, localhost), an
/// explicit port, and no userinfo, path, query or fragment. Parsed, not prefix-matched, so
/// `http://127.0.0.1:1@evil.example` is refused.
pub fn loopback_endpoint(raw: &str) -> CloudResult<String> {
    let bad = || CloudError::InvalidArgument("emulator endpoint must be a loopback http(s) URL with an explicit port".into());
    let u = url::Url::parse(raw).map_err(|_| bad())?;
    let host_ok = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    let ok = matches!(u.scheme(), "http" | "https")
        && host_ok
        && u.username().is_empty()
        && u.password().is_none()
        && (u.path().is_empty() || u.path() == "/")
        && u.query().is_none()
        && u.fragment().is_none();
    let (Some(host), Some(port)) = (u.host_str(), u.port()) else { return Err(bad()) };
    if !ok {
        return Err(bad());
    }
    Ok(format!("{}://{host}:{port}", u.scheme()))
}

fn http_client() -> CloudResult<reqwest::Client> {
    reqwest::Client::builder().timeout(Duration::from_secs(30)).build().map_err(|e| CloudError::Provider(format!("http client: {e}")))
}

/// Loopback-only http client for emulators: proxies are ignored so emulator traffic can never
/// be routed off-host by an ambient `HTTP(S)_PROXY`.
fn emulator_http_client() -> CloudResult<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| CloudError::Provider(format!("http client: {e}")))
}

/// RFC 3986 percent-encoding of one path segment (everything but unreserved characters).
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// floci-gcp (or any GCP emulator) on loopback with anonymous credentials.
#[derive(Debug, Clone)]
pub struct GcpEmulator {
    pub endpoint: String,
    pub project: String,
}

impl GcpEmulator {
    pub fn loopback(endpoint: &str, project: &str) -> CloudResult<Self> {
        validate_project(project)?;
        Ok(Self { endpoint: loopback_endpoint(endpoint)?, project: project.to_string() })
    }

    fn anonymous() -> google_cloud_auth::credentials::Credentials {
        google_cloud_auth::credentials::anonymous::Builder::new().build()
    }

    pub async fn storage(&self) -> CloudResult<GcsObjectStore> {
        let data = Storage::builder()
            .with_endpoint(&self.endpoint)
            .with_credentials(Self::anonymous())
            .build()
            .await
            .map_err(|e| CloudError::Provider(format!("storage client: {e}")))?;
        Ok(GcsObjectStore { data, control: GcsControl::EmulatorJson { http: emulator_http_client()?, endpoint: self.endpoint.clone() } })
    }

    pub async fn secret_manager(&self) -> CloudResult<SecretManagerStore> {
        let client = SecretManagerService::builder()
            .with_endpoint(&self.endpoint)
            .with_credentials(Self::anonymous())
            .build()
            .await
            .map_err(|e| CloudError::Provider(format!("secret manager client: {e}")))?;
        Ok(SecretManagerStore::from_client(client, &self.project, APPROVED_REGIONS))
    }

    pub async fn kms(&self) -> CloudResult<CloudKmsKeyProvider> {
        let client = KeyManagementService::builder()
            .with_endpoint(&self.endpoint)
            .with_credentials(Self::anonymous())
            .build()
            .await
            .map_err(|e| CloudError::Provider(format!("kms client: {e}")))?;
        Ok(CloudKmsKeyProvider { client })
    }

    pub fn pubsub(&self) -> CloudResult<PubSubQueue> {
        Ok(PubSubQueue {
            http: emulator_http_client()?,
            endpoint: self.endpoint.clone(),
            project: self.project.clone(),
            credentials: None,
            ack_deadline_secs: 10,
        })
    }

    /// Register this emulator's project through the Resource Manager v1 API
    /// (`POST /v1/projects`). Needed when floci-gcp runs with `FLOCI_GCP_PROJECTS_STRICT=true`,
    /// where only the default project and projects created this way exist and every other
    /// project answers 403. 409 (exists) is success. Emulator provisioning only: production
    /// projects come from the bootstrap OpenTofu stack.
    pub async fn ensure_project(&self) -> CloudResult<()> {
        let resp = emulator_http_client()?
            .post(format!("{}/v1/projects", self.endpoint))
            .json(&json!({ "projectId": self.project, "name": self.project }))
            .send()
            .await
            .map_err(|e| map_reqwest("resourcemanager.projects.create", e))?;
        match check("resourcemanager.projects.create", resp).await {
            Ok(_) | Err(CloudError::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Create a bucket through the JSON API (test/dev provisioning only; production buckets come
    /// from OpenTofu). 409 (exists) is success.
    pub async fn create_bucket(&self, bucket: &str) -> CloudResult<()> {
        let resp = emulator_http_client()?
            .post(format!("{}/storage/v1/b", self.endpoint))
            .query(&[("project", self.project.as_str())])
            .json(&json!({ "name": bucket, "location": "EUROPE-WEST1" }))
            .send()
            .await
            .map_err(|e| map_reqwest("storage.buckets.insert", e))?;
        match check("storage.buckets.insert", resp).await {
            Ok(_) | Err(CloudError::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn validate_project(project: &str) -> CloudResult<()> {
    let ok = (6..=30).contains(&project.len()) && project.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument("invalid GCP project id".into())) }
}

// ---------------------------------------------------------------- Cloud Storage

enum GcsControl {
    Grpc(StorageControl),
    EmulatorJson { http: reqwest::Client, endpoint: String },
}

pub struct GcsObjectStore {
    data: Storage,
    control: GcsControl,
}

impl fmt::Debug for GcsObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.control {
            GcsControl::Grpc(_) => "storage-control-grpc",
            GcsControl::EmulatorJson { .. } => "emulator-json",
        };
        f.debug_struct("GcsObjectStore").field("control", &mode).finish_non_exhaustive()
    }
}

fn bucket_path(bucket: &str) -> String {
    format!("projects/_/buckets/{bucket}")
}

fn json_u64(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_u64().unwrap_or(0),
        _ => 0,
    }
}

fn meta_from_json(v: &Value) -> ObjectMeta {
    ObjectMeta {
        key: v.get("name").and_then(Value::as_str).unwrap_or_default().to_string(),
        size: v.get("size").map(json_u64).unwrap_or(0),
        etag: v.get("etag").and_then(Value::as_str).map(str::to_string),
    }
}

impl GcsObjectStore {
    /// Production: Application Default Credentials (Workload Identity on GKE / Cloud Run).
    pub async fn production() -> CloudResult<Self> {
        let data = Storage::builder().build().await.map_err(|e| CloudError::Provider(format!("storage client: {e}")))?;
        let control = StorageControl::builder().build().await.map_err(|e| CloudError::Provider(format!("storage control client: {e}")))?;
        Ok(Self { data, control: GcsControl::Grpc(control) })
    }

    fn validate(bucket: &str, key: &str) -> CloudResult<()> {
        validate_name("bucket", bucket, false)?;
        validate_name("key", key, true)
    }
}

#[async_trait]
impl ObjectStorageProvider for GcsObjectStore {
    fn provider_name(&self) -> &'static str {
        "gcp-gcs"
    }

    async fn put_object(&self, bucket: &str, key: &str, body: Bytes, opts: PutOptions) -> CloudResult<ObjectMeta> {
        Self::validate(bucket, key)?;
        let len = body.len() as u64;
        let mut w = self.data.write_object(bucket_path(bucket), key, body);
        if let Some(ct) = opts.content_type {
            w = w.set_content_type(ct);
        }
        if opts.if_none_match {
            // ifGenerationMatch=0: succeed only if no live object exists.
            w = w.set_if_generation_match(0_i64);
        }
        let obj = w.send_unbuffered().await.map_err(|e| map_gax("storage.objects.insert", &e))?;
        Ok(ObjectMeta {
            key: key.to_string(),
            size: u64::try_from(obj.size).unwrap_or(len),
            etag: Some(obj.etag).filter(|e| !e.is_empty()),
        })
    }

    async fn get_object(&self, bucket: &str, key: &str) -> CloudResult<Bytes> {
        Self::validate(bucket, key)?;
        let mut resp = self.data.read_object(bucket_path(bucket), key).send().await.map_err(|e| map_gax("storage.objects.get", &e))?;
        let mut out = Vec::new();
        while let Some(chunk) = resp.next().await {
            out.extend_from_slice(&chunk.map_err(|e| map_gax("storage.objects.get(body)", &e))?);
        }
        Ok(Bytes::from(out))
    }

    async fn head_object(&self, bucket: &str, key: &str) -> CloudResult<ObjectMeta> {
        Self::validate(bucket, key)?;
        match &self.control {
            GcsControl::Grpc(c) => {
                let o = c
                    .get_object()
                    .set_bucket(bucket_path(bucket))
                    .set_object(key)
                    .send()
                    .await
                    .map_err(|e| map_gax("storage.objects.get(meta)", &e))?;
                Ok(ObjectMeta { key: o.name, size: u64::try_from(o.size).unwrap_or(0), etag: Some(o.etag).filter(|e| !e.is_empty()) })
            }
            GcsControl::EmulatorJson { http, endpoint } => {
                let resp = http
                    .get(format!("{endpoint}/storage/v1/b/{}/o/{}", pct(bucket), pct(key)))
                    .send()
                    .await
                    .map_err(|e| map_reqwest("storage.objects.get(meta)", e))?;
                let v: Value = check("storage.objects.get(meta)", resp)
                    .await?
                    .json()
                    .await
                    .map_err(|e| CloudError::Provider(format!("storage.objects.get(meta) body: {e}")))?;
                Ok(meta_from_json(&v))
            }
        }
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> CloudResult<()> {
        Self::validate(bucket, key)?;
        let res = match &self.control {
            GcsControl::Grpc(c) => c
                .delete_object()
                .set_bucket(bucket_path(bucket))
                .set_object(key)
                .send()
                .await
                .map(|_| ())
                .map_err(|e| map_gax("storage.objects.delete", &e)),
            GcsControl::EmulatorJson { http, endpoint } => {
                let resp = http
                    .delete(format!("{endpoint}/storage/v1/b/{}/o/{}", pct(bucket), pct(key)))
                    .send()
                    .await
                    .map_err(|e| map_reqwest("storage.objects.delete", e))?;
                check("storage.objects.delete", resp).await.map(|_| ())
            }
        };
        match res {
            Ok(()) | Err(CloudError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn list_objects(&self, bucket: &str, prefix: &str) -> CloudResult<Vec<ObjectMeta>> {
        validate_name("bucket", bucket, false)?;
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let next = match &self.control {
                GcsControl::Grpc(c) => {
                    let page = c
                        .list_objects()
                        .set_parent(bucket_path(bucket))
                        .set_prefix(prefix)
                        .set_page_token(token.clone())
                        .send()
                        .await
                        .map_err(|e| map_gax("storage.objects.list", &e))?;
                    out.extend(page.objects.into_iter().map(|o| ObjectMeta {
                        key: o.name,
                        size: u64::try_from(o.size).unwrap_or(0),
                        etag: Some(o.etag).filter(|e| !e.is_empty()),
                    }));
                    page.next_page_token
                }
                GcsControl::EmulatorJson { http, endpoint } => {
                    let mut q = vec![("prefix", prefix.to_string())];
                    if !token.is_empty() {
                        q.push(("pageToken", token.clone()));
                    }
                    let resp = http
                        .get(format!("{endpoint}/storage/v1/b/{}/o", pct(bucket)))
                        .query(&q)
                        .send()
                        .await
                        .map_err(|e| map_reqwest("storage.objects.list", e))?;
                    let v: Value = check("storage.objects.list", resp)
                        .await?
                        .json()
                        .await
                        .map_err(|e| CloudError::Provider(format!("storage.objects.list body: {e}")))?;
                    if let Some(items) = v.get("items").and_then(Value::as_array) {
                        out.extend(items.iter().map(meta_from_json));
                    }
                    v.get("nextPageToken").and_then(Value::as_str).unwrap_or_default().to_string()
                }
            };
            if next.is_empty() {
                break;
            }
            token = next;
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- Secret Manager

pub struct SecretManagerStore {
    client: SecretManagerService,
    project: String,
    replica_locations: Vec<String>,
}

impl fmt::Debug for SecretManagerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretManagerStore")
            .field("project", &self.project)
            .field("replicas", &self.replica_locations)
            .finish_non_exhaustive()
    }
}

fn validate_secret_id(name: &str) -> CloudResult<()> {
    let ok = !name.is_empty() && name.len() <= 255 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument("invalid secret name".into())) }
}

impl SecretManagerStore {
    /// Production: ADC (Workload Identity). Secrets replicate only to `replica_locations`
    /// (user-managed replication), never Google's automatic global replication.
    pub async fn production(project: &str, replica_locations: &[&str]) -> CloudResult<Self> {
        validate_project(project)?;
        let client =
            SecretManagerService::builder().build().await.map_err(|e| CloudError::Provider(format!("secret manager client: {e}")))?;
        Ok(Self::from_client(client, project, replica_locations))
    }

    pub fn from_client(client: SecretManagerService, project: &str, replica_locations: &[&str]) -> Self {
        Self { client, project: project.to_string(), replica_locations: replica_locations.iter().map(|s| s.to_string()).collect() }
    }

    fn secret_name(&self, name: &str) -> String {
        format!("projects/{}/secrets/{name}", self.project)
    }
}

#[async_trait]
impl SecretProvider for SecretManagerStore {
    fn provider_name(&self) -> &'static str {
        "gcp-secretmanager"
    }

    async fn put_secret(&self, name: &str, value: &SecretValue) -> CloudResult<String> {
        use google_cloud_secretmanager_v1::model::replication::{UserManaged, user_managed::Replica};
        use google_cloud_secretmanager_v1::model::{Replication, Secret, SecretPayload};
        validate_secret_id(name)?;
        let replication = Replication::new().set_user_managed(
            UserManaged::new().set_replicas(self.replica_locations.iter().map(|l| Replica::new().set_location(l.clone()))),
        );
        let created = self
            .client
            .create_secret()
            .set_parent(format!("projects/{}", self.project))
            .set_secret_id(name)
            .set_secret(Secret::new().set_replication(replication))
            .send()
            .await;
        if let Err(e) = created {
            match map_gax("secretmanager.secrets.create", &e) {
                CloudError::AlreadyExists(_) => {}
                other => return Err(other),
            }
        }
        let v = self
            .client
            .add_secret_version()
            .set_parent(self.secret_name(name))
            .set_payload(SecretPayload::new().set_data(Bytes::copy_from_slice(value.expose())))
            .send()
            .await
            .map_err(|e| map_gax("secretmanager.secrets.addVersion", &e))?;
        Ok(v.name)
    }

    async fn get_secret(&self, name: &str) -> CloudResult<SecretValue> {
        validate_secret_id(name)?;
        let resp = self
            .client
            .access_secret_version()
            .set_name(format!("{}/versions/latest", self.secret_name(name)))
            .send()
            .await
            .map_err(|e| map_gax("secretmanager.versions.access", &e))?;
        resp.payload
            .map(|p| SecretValue::new(p.data.to_vec()))
            .ok_or_else(|| CloudError::Provider("secretmanager.versions.access: empty payload".into()))
    }

    async fn delete_secret(&self, name: &str) -> CloudResult<()> {
        validate_secret_id(name)?;
        self.client.delete_secret().set_name(self.secret_name(name)).send().await.map_err(|e| map_gax("secretmanager.secrets.delete", &e))
    }
}

// ---------------------------------------------------------------- Cloud KMS

pub struct CloudKmsKeyProvider {
    client: KeyManagementService,
}

impl fmt::Debug for CloudKmsKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudKmsKeyProvider").finish_non_exhaustive()
    }
}

fn validate_key_name(key: &str) -> CloudResult<()> {
    let parts: Vec<&str> = key.split('/').collect();
    let ok = parts.len() == 8
        && parts[0] == "projects"
        && parts[2] == "locations"
        && parts[4] == "keyRings"
        && parts[6] == "cryptoKeys"
        && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument("key id must be projects/*/locations/*/keyRings/*/cryptoKeys/*".into())) }
}

impl CloudKmsKeyProvider {
    pub async fn production() -> CloudResult<Self> {
        let client = KeyManagementService::builder().build().await.map_err(|e| CloudError::Provider(format!("kms client: {e}")))?;
        Ok(Self { client })
    }

    pub fn from_client(client: KeyManagementService) -> Self {
        Self { client }
    }

    /// Dev/test provisioning helper: create (or reuse) a symmetric ENCRYPT_DECRYPT key and return
    /// its resource name. Production keys are created by OpenTofu, not by the application.
    pub async fn ensure_symmetric_key(&self, project: &str, location: &str, ring: &str, key: &str) -> CloudResult<String> {
        use google_cloud_kms_v1::model::crypto_key::CryptoKeyPurpose;
        use google_cloud_kms_v1::model::{CryptoKey, KeyRing};
        let parent = format!("projects/{project}/locations/{location}");
        let ring_name = format!("{parent}/keyRings/{ring}");
        if let Err(e) = self.client.create_key_ring().set_parent(parent).set_key_ring_id(ring).set_key_ring(KeyRing::new()).send().await {
            match map_gax("kms.keyRings.create", &e) {
                CloudError::AlreadyExists(_) => {}
                other => return Err(other),
            }
        }
        let name = format!("{ring_name}/cryptoKeys/{key}");
        match self
            .client
            .create_crypto_key()
            .set_parent(ring_name)
            .set_crypto_key_id(key)
            .set_crypto_key(CryptoKey::new().set_purpose(CryptoKeyPurpose::EncryptDecrypt))
            .send()
            .await
        {
            Ok(k) if !k.name.is_empty() => Ok(k.name),
            Ok(_) => Ok(name),
            Err(e) => match map_gax("kms.cryptoKeys.create", &e) {
                CloudError::AlreadyExists(_) => Ok(name),
                other => Err(other),
            },
        }
    }
}

#[async_trait]
impl EncryptionKeyProvider for CloudKmsKeyProvider {
    fn provider_name(&self) -> &'static str {
        "gcp-kms"
    }

    async fn encrypt(&self, key_id: &str, plaintext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        validate_key_name(key_id)?;
        let out = self
            .client
            .encrypt()
            .set_name(key_id)
            .set_plaintext(Bytes::copy_from_slice(plaintext))
            .set_additional_authenticated_data(Bytes::copy_from_slice(aad))
            .send()
            .await
            .map_err(|e| map_gax("kms.encrypt", &e))?;
        if out.ciphertext.is_empty() {
            return Err(CloudError::Provider("kms.encrypt: empty ciphertext".into()));
        }
        Ok(out.ciphertext.to_vec())
    }

    async fn decrypt(&self, key_id: &str, ciphertext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        validate_key_name(key_id)?;
        let out = self
            .client
            .decrypt()
            .set_name(key_id)
            .set_ciphertext(Bytes::copy_from_slice(ciphertext))
            .set_additional_authenticated_data(Bytes::copy_from_slice(aad))
            .send()
            .await
            .map_err(|e| match map_gax("kms.decrypt", &e) {
                // Cloud KMS answers INVALID_ARGUMENT / FAILED_PRECONDITION for wrong AAD or
                // corrupted ciphertext.
                CloudError::InvalidArgument(_) | CloudError::AlreadyExists(_) => CloudError::Integrity,
                other => other,
            })?;
        Ok(out.plaintext.to_vec())
    }

    async fn generate_data_key(&self, key_id: &str, aad: &[u8]) -> CloudResult<DataKey> {
        // Cloud KMS has no GenerateDataKey: generate locally from the OS CSPRNG, wrap with KMS.
        let mut dek = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut dek);
        let wrapped = self.encrypt(key_id, &dek, aad).await?;
        Ok(DataKey { plaintext: SecretValue::new(dek), wrapped })
    }
}

// ---------------------------------------------------------------- Pub/Sub (REST)

/// One queue name maps to a topic and a pull subscription of the same id.
pub struct PubSubQueue {
    http: reqwest::Client,
    endpoint: String,
    project: String,
    credentials: Option<google_cloud_auth::credentials::Credentials>,
    ack_deadline_secs: u32,
}

impl fmt::Debug for PubSubQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PubSubQueue")
            .field("endpoint", &self.endpoint)
            .field("project", &self.project)
            .field("authenticated", &self.credentials.is_some())
            .finish_non_exhaustive()
    }
}

fn validate_pubsub_id(id: &str) -> CloudResult<()> {
    let ok = (3..=255).contains(&id.len())
        && id.starts_with(|c: char| c.is_ascii_alphabetic())
        && !id.starts_with("goog")
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '%'));
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument("invalid Pub/Sub id".into())) }
}

impl PubSubQueue {
    /// Production: https://pubsub.googleapis.com with ADC (Workload Identity) bearer tokens.
    pub async fn production(project: &str) -> CloudResult<Self> {
        validate_project(project)?;
        let credentials = google_cloud_auth::credentials::Builder::default()
            .build()
            .map_err(|e| CloudError::PermissionDenied(format!("pubsub credentials: {e}")))?;
        Ok(Self {
            http: http_client()?,
            endpoint: "https://pubsub.googleapis.com".into(),
            project: project.to_string(),
            credentials: Some(credentials),
            ack_deadline_secs: 30,
        })
    }

    fn topic(&self, q: &str) -> String {
        format!("projects/{}/topics/{q}", self.project)
    }

    fn sub(&self, q: &str) -> String {
        format!("projects/{}/subscriptions/{q}", self.project)
    }

    async fn auth(&self, rb: reqwest::RequestBuilder) -> CloudResult<reqwest::RequestBuilder> {
        use google_cloud_auth::credentials::CacheableResource;
        let Some(c) = &self.credentials else { return Ok(rb) };
        match c.headers(http::Extensions::new()).await.map_err(|e| CloudError::PermissionDenied(format!("pubsub token: {e}")))? {
            CacheableResource::New { data, .. } => Ok(rb.headers(data)),
            CacheableResource::NotModified => Err(CloudError::Provider("pubsub token: unexpected NotModified".into())),
        }
    }

    async fn call(&self, op: &str, method: reqwest::Method, path: &str, body: Option<Value>) -> CloudResult<Value> {
        let mut rb = self.http.request(method, format!("{}/v1/{path}", self.endpoint));
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let resp = self.auth(rb).await?.send().await.map_err(|e| map_reqwest(op, e))?;
        let resp = check(op, resp).await?;
        let text = resp.text().await.map_err(|e| map_reqwest(op, e))?;
        if text.trim().is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_str(&text).map_err(|e| CloudError::Provider(format!("{op}: bad json: {e}")))
    }

    async fn modify_ack_deadline(&self, queue: &str, ack_ids: &[String], secs: u32) -> CloudResult<()> {
        self.call(
            "pubsub.subscriptions.modifyAckDeadline",
            reqwest::Method::POST,
            &format!("{}:modifyAckDeadline", self.sub(queue)),
            Some(json!({ "ackIds": ack_ids, "ackDeadlineSeconds": secs })),
        )
        .await
        .map(|_| ())
    }

    /// Negative acknowledgement: hand the message back for redelivery now instead of waiting for
    /// its ack deadline. Implemented as `modifyAckDeadline` with `ackDeadlineSeconds: 0`, the
    /// documented way to nack over REST
    /// (https://cloud.google.com/pubsub/docs/reference/rest/v1/projects.subscriptions/modifyAckDeadline:
    /// "0 ... will make the message immediately available for redelivery"; Google notes delivery
    /// timing is best-effort). floci-gcp 0.16.0 routes a 0 deadline straight to its nack path.
    pub async fn nack(&self, queue: &str, receipt: &str) -> CloudResult<()> {
        validate_pubsub_id(queue)?;
        self.modify_ack_deadline(queue, &[receipt.to_string()], 0).await
    }
}

#[async_trait]
impl MessageQueueProvider for PubSubQueue {
    fn provider_name(&self) -> &'static str {
        "gcp-pubsub"
    }

    async fn ensure_queue(&self, queue: &str) -> CloudResult<()> {
        validate_pubsub_id(queue)?;
        match self.call("pubsub.topics.create", reqwest::Method::PUT, &self.topic(queue), Some(json!({}))).await {
            Ok(_) | Err(CloudError::AlreadyExists(_)) => {}
            Err(e) => return Err(e),
        }
        let body = json!({ "topic": self.topic(queue), "ackDeadlineSeconds": self.ack_deadline_secs });
        match self.call("pubsub.subscriptions.create", reqwest::Method::PUT, &self.sub(queue), Some(body)).await {
            Ok(_) | Err(CloudError::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Pub/Sub has no broker-side deduplication; `dedup_id` travels as the `axiom-dedup-id`
    /// attribute and consumers deduplicate (the outbox consumer is idempotent by event id).
    async fn send(&self, queue: &str, body: &[u8], dedup_id: Option<&str>) -> CloudResult<String> {
        validate_pubsub_id(queue)?;
        let attrs: Vec<(String, String)> = dedup_id.map(|d| vec![("axiom-dedup-id".to_string(), d.to_string())]).unwrap_or_default();
        self.publish(queue, body, &attrs).await
    }

    async fn receive(&self, queue: &str, max: u32, visibility: Duration) -> CloudResult<Vec<ReceivedMessage>> {
        validate_pubsub_id(queue)?;
        let v = self
            .call(
                "pubsub.subscriptions.pull",
                reqwest::Method::POST,
                &format!("{}:pull", self.sub(queue)),
                Some(json!({ "maxMessages": max.clamp(1, 1000), "returnImmediately": true })),
            )
            .await?;
        let mut out = Vec::new();
        for m in v.get("receivedMessages").and_then(Value::as_array).cloned().unwrap_or_default() {
            let ack = m.get("ackId").and_then(Value::as_str).unwrap_or_default().to_string();
            let msg = m.get("message").cloned().unwrap_or(Value::Null);
            let data = B64.decode(msg.get("data").and_then(Value::as_str).unwrap_or_default()).map_err(|_| CloudError::Integrity)?;
            out.push(ReceivedMessage {
                message_id: msg.get("messageId").and_then(Value::as_str).unwrap_or_default().to_string(),
                body: data,
                receipt: ack,
                delivery_count: m.get("deliveryAttempt").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).unwrap_or(1),
            });
        }
        if !out.is_empty() {
            // Visibility timeout == ack deadline. Pub/Sub accepts 0..=600 s.
            let secs = u32::try_from(visibility.as_secs()).unwrap_or(600).min(600);
            let ids: Vec<String> = out.iter().map(|m| m.receipt.clone()).collect();
            self.modify_ack_deadline(queue, &ids, secs).await?;
        }
        Ok(out)
    }

    async fn ack(&self, queue: &str, receipt: &str) -> CloudResult<()> {
        validate_pubsub_id(queue)?;
        self.call(
            "pubsub.subscriptions.acknowledge",
            reqwest::Method::POST,
            &format!("{}:acknowledge", self.sub(queue)),
            Some(json!({ "ackIds": [receipt] })),
        )
        .await
        .map(|_| ())
    }
}

#[async_trait]
impl EventProvider for PubSubQueue {
    fn provider_name(&self) -> &'static str {
        "gcp-pubsub"
    }

    async fn publish(&self, topic: &str, body: &[u8], attributes: &[(String, String)]) -> CloudResult<String> {
        validate_pubsub_id(topic)?;
        let attrs: serde_json::Map<String, Value> = attributes.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect();
        let v = self
            .call(
                "pubsub.topics.publish",
                reqwest::Method::POST,
                &format!("{}:publish", self.topic(topic)),
                Some(json!({ "messages": [{ "data": B64.encode(body), "attributes": attrs }] })),
            )
            .await?;
        v.get("messageIds")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| CloudError::Provider("pubsub.topics.publish: no message id".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_endpoint_is_parsed_not_prefix_matched() {
        assert_eq!(loopback_endpoint("http://127.0.0.1:4588").ok().as_deref(), Some("http://127.0.0.1:4588"));
        assert_eq!(loopback_endpoint("http://localhost:4588/").ok().as_deref(), Some("http://localhost:4588"));
        assert_eq!(loopback_endpoint("http://[::1]:4588").ok().as_deref(), Some("http://[::1]:4588"));
        for bad in [
            "http://127.0.0.1:4588@evil.example",
            "http://evil.example:4588",
            "http://user:pw@127.0.0.1:4588",
            "http://127.0.0.1:4588/path",
            "http://127.0.0.1",
            "http://169.254.169.254:80",
            "http://metadata.google.internal:80",
            "file:///etc/passwd",
        ] {
            assert!(loopback_endpoint(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn identifiers_are_validated() {
        assert!(validate_key_name("projects/p-1/locations/europe-west1/keyRings/r/cryptoKeys/k").is_ok());
        assert!(validate_key_name("projects/p/locations/l/keyRings/r/cryptoKeys/../x").is_err());
        assert!(validate_secret_id("axiom-contract-1").is_ok());
        assert!(validate_secret_id("a/b").is_err());
        assert!(validate_pubsub_id("axiom-contract-1").is_ok());
        assert!(validate_pubsub_id("goog-x").is_err());
        assert!(validate_project("axiom-ci-tenant-a").is_ok());
        assert!(validate_project("Bad_Project").is_err());
    }

    #[test]
    fn percent_encoding_encodes_slashes() {
        assert_eq!(pct("tenants/a b/x.txt"), "tenants%2Fa%20b%2Fx.txt");
    }

    #[test]
    fn http_status_mapping() {
        assert!(matches!(classify_http("op", Some(404), ""), CloudError::NotFound(_)));
        assert!(matches!(classify_http("op", Some(412), ""), CloudError::AlreadyExists(_)));
        assert!(matches!(classify_http("op", Some(403), ""), CloudError::PermissionDenied(_)));
        assert!(matches!(classify_http("op", Some(503), ""), CloudError::Transient(_)));
    }
}
