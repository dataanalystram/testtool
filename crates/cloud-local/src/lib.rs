//! Local adapters for `local-core` and tests.
//!
//! These are real implementations (not mocks): the filesystem store persists objects, the key
//! provider performs AES-256-GCM authenticated encryption with the RustCrypto `aes-gcm` crate
//! (no custom cryptography), and the audit sink is an append-only hash-chained JSONL file.
//! They are NOT intended for production; the production profile guard refuses `local` cloud.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use bytes::Bytes;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use axiom_cloud::{
    AuditSink, AuditSinkRecord, CloudError, CloudResult, ComputeProvider, DataKey, DeploymentDescriptor, DeploymentProvider,
    EncryptionKeyProvider, EventProvider, JobSpec, JobStatus, MessageQueueProvider, ObjectMeta, ObjectStorageProvider, PutOptions,
    ReceivedMessage, SecretProvider, SecretValue, WorkloadIdentity, WorkloadIdentityProvider, validate_name,
};

fn etag(b: &[u8]) -> String {
    hex::encode(&Sha256::digest(b)[..16])
}

// ---------------------------------------------------------------- object storage

/// In-memory object store.
#[derive(Debug, Default, Clone)]
pub struct MemoryObjectStore {
    inner: Arc<Mutex<BTreeMap<(String, String), Bytes>>>,
}

#[async_trait]
impl ObjectStorageProvider for MemoryObjectStore {
    fn provider_name(&self) -> &'static str {
        "local-memory"
    }
    async fn put_object(&self, bucket: &str, key: &str, body: Bytes, opts: PutOptions) -> CloudResult<ObjectMeta> {
        validate_name("bucket", bucket, false)?;
        validate_name("key", key, true)?;
        let mut m = self.inner.lock().await;
        let k = (bucket.to_string(), key.to_string());
        if opts.if_none_match && m.contains_key(&k) {
            return Err(CloudError::AlreadyExists(key.to_string()));
        }
        let meta = ObjectMeta { key: key.to_string(), size: body.len() as u64, etag: Some(etag(&body)) };
        m.insert(k, body);
        Ok(meta)
    }
    async fn get_object(&self, bucket: &str, key: &str) -> CloudResult<Bytes> {
        validate_name("key", key, true)?;
        self.inner.lock().await.get(&(bucket.to_string(), key.to_string())).cloned().ok_or_else(|| CloudError::NotFound(key.to_string()))
    }
    async fn head_object(&self, bucket: &str, key: &str) -> CloudResult<ObjectMeta> {
        let b = self.get_object(bucket, key).await?;
        Ok(ObjectMeta { key: key.to_string(), size: b.len() as u64, etag: Some(etag(&b)) })
    }
    async fn delete_object(&self, bucket: &str, key: &str) -> CloudResult<()> {
        validate_name("key", key, true)?;
        self.inner.lock().await.remove(&(bucket.to_string(), key.to_string()));
        Ok(())
    }
    async fn list_objects(&self, bucket: &str, prefix: &str) -> CloudResult<Vec<ObjectMeta>> {
        let m = self.inner.lock().await;
        Ok(m.iter()
            .filter(|((b, k), _)| b == bucket && k.starts_with(prefix))
            .map(|((_, k), v)| ObjectMeta { key: k.clone(), size: v.len() as u64, etag: Some(etag(v)) })
            .collect())
    }
}

/// Filesystem object store rooted at a directory; keys are validated so they cannot escape it.
#[derive(Debug, Clone)]
pub struct FsObjectStore {
    root: PathBuf,
}

impl FsObjectStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    fn path(&self, bucket: &str, key: &str) -> CloudResult<PathBuf> {
        validate_name("bucket", bucket, false)?;
        validate_name("key", key, true)?;
        Ok(self.root.join(bucket).join(key))
    }
}

fn io_err(e: std::io::Error, key: &str) -> CloudError {
    match e.kind() {
        std::io::ErrorKind::NotFound => CloudError::NotFound(key.to_string()),
        std::io::ErrorKind::AlreadyExists => CloudError::AlreadyExists(key.to_string()),
        std::io::ErrorKind::PermissionDenied => CloudError::PermissionDenied(key.to_string()),
        _ => CloudError::Provider(e.to_string()),
    }
}

#[async_trait]
impl ObjectStorageProvider for FsObjectStore {
    fn provider_name(&self) -> &'static str {
        "local-fs"
    }
    async fn put_object(&self, bucket: &str, key: &str, body: Bytes, opts: PutOptions) -> CloudResult<ObjectMeta> {
        let path = self.path(bucket, key)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| io_err(e, key))?;
        }
        // Write to a temp file then rename: readers never observe a partial object.
        let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
        {
            let mut f = tokio::fs::File::create(&tmp).await.map_err(|e| io_err(e, key))?;
            f.write_all(&body).await.map_err(|e| io_err(e, key))?;
            f.sync_all().await.map_err(|e| io_err(e, key))?;
        }
        if opts.if_none_match {
            // hard_link fails atomically if the destination exists.
            let r = tokio::fs::hard_link(&tmp, &path).await;
            let _ = tokio::fs::remove_file(&tmp).await;
            r.map_err(|e| io_err(e, key))?;
        } else {
            tokio::fs::rename(&tmp, &path).await.map_err(|e| io_err(e, key))?;
        }
        Ok(ObjectMeta { key: key.to_string(), size: body.len() as u64, etag: Some(etag(&body)) })
    }
    async fn get_object(&self, bucket: &str, key: &str) -> CloudResult<Bytes> {
        let path = self.path(bucket, key)?;
        tokio::fs::read(&path).await.map(Bytes::from).map_err(|e| io_err(e, key))
    }
    async fn head_object(&self, bucket: &str, key: &str) -> CloudResult<ObjectMeta> {
        let b = self.get_object(bucket, key).await?;
        Ok(ObjectMeta { key: key.to_string(), size: b.len() as u64, etag: Some(etag(&b)) })
    }
    async fn delete_object(&self, bucket: &str, key: &str) -> CloudResult<()> {
        let path = self.path(bucket, key)?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e, key)),
        }
    }
    async fn list_objects(&self, bucket: &str, prefix: &str) -> CloudResult<Vec<ObjectMeta>> {
        validate_name("bucket", bucket, false)?;
        let base = self.root.join(bucket);
        let mut out = Vec::new();
        let mut stack = vec![base.clone()];
        while let Some(dir) = stack.pop() {
            let mut rd = match tokio::fs::read_dir(&dir).await {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(e, prefix)),
            };
            while let Some(entry) = rd.next_entry().await.map_err(|e| io_err(e, prefix))? {
                let p = entry.path();
                let ft = entry.file_type().await.map_err(|e| io_err(e, prefix))?;
                if ft.is_dir() {
                    stack.push(p);
                } else if let Some(key) = rel_key(&base, &p)
                    && key.starts_with(prefix)
                    && !key.contains(".tmp-")
                {
                    let len = entry.metadata().await.map_err(|e| io_err(e, prefix))?.len();
                    out.push(ObjectMeta { key, size: len, etag: None });
                }
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }
}

fn rel_key(base: &Path, p: &Path) -> Option<String> {
    let rel = p.strip_prefix(base).ok()?;
    Some(rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect::<Vec<_>>().join("/"))
}

// ---------------------------------------------------------------- secrets

#[derive(Debug, Default, Clone)]
pub struct MemorySecretStore {
    inner: Arc<Mutex<HashMap<String, Vec<SecretValue>>>>,
}

#[async_trait]
impl SecretProvider for MemorySecretStore {
    fn provider_name(&self) -> &'static str {
        "local-memory"
    }
    async fn put_secret(&self, name: &str, value: &SecretValue) -> CloudResult<String> {
        validate_name("secret", name, false)?;
        let mut m = self.inner.lock().await;
        let versions = m.entry(name.to_string()).or_default();
        versions.push(value.clone());
        Ok(versions.len().to_string())
    }
    async fn get_secret(&self, name: &str) -> CloudResult<SecretValue> {
        self.inner.lock().await.get(name).and_then(|v| v.last().cloned()).ok_or_else(|| CloudError::NotFound(name.to_string()))
    }
    async fn delete_secret(&self, name: &str) -> CloudResult<()> {
        self.inner.lock().await.remove(name);
        Ok(())
    }
}

// ---------------------------------------------------------------- keys (AES-256-GCM)

/// Local key-encryption keys. Ciphertext format: `version(1) || nonce(12) || aes-gcm(ct||tag)`.
#[derive(Clone)]
pub struct LocalKeyProvider {
    keys: Arc<Mutex<HashMap<String, [u8; 32]>>>,
}

impl std::fmt::Debug for LocalKeyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalKeyProvider(<keys redacted>)")
    }
}

impl Default for LocalKeyProvider {
    fn default() -> Self {
        Self { keys: Arc::new(Mutex::new(HashMap::new())) }
    }
}

const CT_VERSION: u8 = 1;

impl LocalKeyProvider {
    async fn key(&self, key_id: &str) -> CloudResult<Aes256Gcm> {
        validate_name("key id", key_id, true)?;
        let mut m = self.keys.lock().await;
        let k = m.entry(key_id.to_string()).or_insert_with(|| {
            let mut k = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut k);
            k
        });
        Aes256Gcm::new_from_slice(k).map_err(|_| CloudError::Provider("key init".into()))
    }
}

#[async_trait]
impl EncryptionKeyProvider for LocalKeyProvider {
    fn provider_name(&self) -> &'static str {
        "local-aes256gcm"
    }
    async fn encrypt(&self, key_id: &str, plaintext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        let cipher = self.key(key_id).await?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .map_err(|_| CloudError::Provider("encrypt".into()))?;
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(CT_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }
    async fn decrypt(&self, key_id: &str, ciphertext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        if ciphertext.len() < 1 + 12 + 16 || ciphertext[0] != CT_VERSION {
            return Err(CloudError::Integrity);
        }
        let cipher = self.key(key_id).await?;
        cipher.decrypt(Nonce::from_slice(&ciphertext[1..13]), Payload { msg: &ciphertext[13..], aad }).map_err(|_| CloudError::Integrity)
    }
    async fn generate_data_key(&self, key_id: &str, aad: &[u8]) -> CloudResult<DataKey> {
        let mut dk = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut dk);
        let wrapped = self.encrypt(key_id, &dk, aad).await?;
        Ok(DataKey { plaintext: SecretValue::new(dk.to_vec()), wrapped })
    }
}

// ---------------------------------------------------------------- queue & events

#[derive(Debug)]
struct Msg {
    id: String,
    body: Vec<u8>,
    visible_at: Instant,
    receipt: Option<String>,
    deliveries: u32,
}

#[derive(Debug, Default, Clone)]
pub struct MemoryQueue {
    queues: Arc<Mutex<HashMap<String, VecDeque<Msg>>>>,
}

#[async_trait]
impl MessageQueueProvider for MemoryQueue {
    fn provider_name(&self) -> &'static str {
        "local-memory"
    }
    async fn ensure_queue(&self, queue: &str) -> CloudResult<()> {
        validate_name("queue", queue, false)?;
        self.queues.lock().await.entry(queue.to_string()).or_default();
        Ok(())
    }
    async fn send(&self, queue: &str, body: &[u8], _dedup_id: Option<&str>) -> CloudResult<String> {
        let mut q = self.queues.lock().await;
        let q = q.get_mut(queue).ok_or_else(|| CloudError::NotFound(queue.to_string()))?;
        let id = uuid::Uuid::now_v7().to_string();
        q.push_back(Msg { id: id.clone(), body: body.to_vec(), visible_at: Instant::now(), receipt: None, deliveries: 0 });
        Ok(id)
    }
    async fn receive(&self, queue: &str, max: u32, visibility: Duration) -> CloudResult<Vec<ReceivedMessage>> {
        let mut q = self.queues.lock().await;
        let q = q.get_mut(queue).ok_or_else(|| CloudError::NotFound(queue.to_string()))?;
        let now = Instant::now();
        let mut out = Vec::new();
        for m in q.iter_mut().filter(|m| m.visible_at <= now).take(max as usize) {
            let receipt = uuid::Uuid::new_v4().to_string();
            m.receipt = Some(receipt.clone());
            m.visible_at = now + visibility;
            m.deliveries += 1;
            out.push(ReceivedMessage { message_id: m.id.clone(), body: m.body.clone(), receipt, delivery_count: m.deliveries });
        }
        Ok(out)
    }
    async fn ack(&self, queue: &str, receipt: &str) -> CloudResult<()> {
        let mut q = self.queues.lock().await;
        let q = q.get_mut(queue).ok_or_else(|| CloudError::NotFound(queue.to_string()))?;
        let before = q.len();
        q.retain(|m| m.receipt.as_deref() != Some(receipt));
        if q.len() == before { Err(CloudError::NotFound("receipt".into())) } else { Ok(()) }
    }
}

/// (topic, payload) of an event published to the in-memory bus.
pub type PublishedEvent = (String, Vec<u8>);

#[derive(Debug, Default, Clone)]
pub struct MemoryEventBus {
    pub published: Arc<Mutex<Vec<PublishedEvent>>>,
}

#[async_trait]
impl EventProvider for MemoryEventBus {
    fn provider_name(&self) -> &'static str {
        "local-memory"
    }
    async fn publish(&self, topic: &str, body: &[u8], _attributes: &[(String, String)]) -> CloudResult<String> {
        validate_name("topic", topic, false)?;
        self.published.lock().await.push((topic.to_string(), body.to_vec()));
        Ok(uuid::Uuid::now_v7().to_string())
    }
}

// ---------------------------------------------------------------- identity, audit sink, compute, deployment

#[derive(Debug, Clone)]
pub struct LocalWorkloadIdentity {
    pub principal: String,
}

#[async_trait]
impl WorkloadIdentityProvider for LocalWorkloadIdentity {
    fn provider_name(&self) -> &'static str {
        "local"
    }
    async fn current_identity(&self) -> CloudResult<WorkloadIdentity> {
        Ok(WorkloadIdentity { provider: "local".into(), principal: self.principal.clone(), expires_at: None })
    }
}

/// Append-only, hash-chained JSONL audit sink. Each line: `{"prev":..,"hash":..,"record":..}`.
#[derive(Debug, Clone)]
pub struct FileAuditSink {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl FileAuditSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), lock: Arc::new(Mutex::new(())) }
    }
    async fn lines(&self) -> CloudResult<Vec<serde_json::Value>> {
        match tokio::fs::read_to_string(&self.path).await {
            Ok(s) => s.lines().map(|l| serde_json::from_str(l).map_err(|_| CloudError::Integrity)).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(CloudError::Provider(e.to_string())),
        }
    }
}

fn chain(prev: &str, record: &str) -> String {
    hex::encode(Sha256::digest(format!("{prev}\n{record}").as_bytes()))
}

#[async_trait]
impl AuditSink for FileAuditSink {
    fn provider_name(&self) -> &'static str {
        "local-file"
    }
    async fn write(&self, record: &AuditSinkRecord) -> CloudResult<()> {
        let _g = self.lock.lock().await;
        let prev = self.lines().await?.last().and_then(|v| v["hash"].as_str().map(str::to_string)).unwrap_or_else(|| "genesis".into());
        let rec = serde_json::to_string(record).map_err(|e| CloudError::Provider(e.to_string()))?;
        let line = serde_json::json!({ "prev": prev, "hash": chain(&prev, &rec), "record": rec });
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
            .map_err(|e| CloudError::Provider(e.to_string()))?;
        f.write_all(format!("{line}\n").as_bytes()).await.map_err(|e| CloudError::Provider(e.to_string()))?;
        f.sync_all().await.map_err(|e| CloudError::Provider(e.to_string()))?;
        Ok(())
    }
    async fn verify(&self) -> CloudResult<u64> {
        let mut prev = "genesis".to_string();
        let lines = self.lines().await?;
        for l in &lines {
            let (Some(p), Some(h), Some(r)) = (l["prev"].as_str(), l["hash"].as_str(), l["record"].as_str()) else {
                return Err(CloudError::Integrity);
            };
            if p != prev || h != chain(p, r) {
                return Err(CloudError::Integrity);
            }
            prev = h.to_string();
        }
        Ok(lines.len() as u64)
    }
}

/// In-process compute: runs registered handlers on Tokio tasks with a hard timeout.
type Handler = Arc<dyn Fn(serde_json::Value) -> Result<(), String> + Send + Sync>;

#[derive(Clone, Default)]
pub struct LocalCompute {
    handlers: Arc<Mutex<HashMap<String, Handler>>>,
    jobs: Arc<Mutex<HashMap<String, JobStatus>>>,
}

impl std::fmt::Debug for LocalCompute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalCompute")
    }
}

impl LocalCompute {
    pub async fn register(&self, name: &str, h: impl Fn(serde_json::Value) -> Result<(), String> + Send + Sync + 'static) {
        self.handlers.lock().await.insert(name.to_string(), Arc::new(h));
    }
}

#[async_trait]
impl ComputeProvider for LocalCompute {
    fn provider_name(&self) -> &'static str {
        "local-tokio"
    }
    async fn submit(&self, spec: JobSpec) -> CloudResult<String> {
        let h =
            self.handlers.lock().await.get(&spec.handler).cloned().ok_or_else(|| CloudError::InvalidArgument("unknown handler".into()))?;
        let id = uuid::Uuid::now_v7().to_string();
        self.jobs.lock().await.insert(id.clone(), JobStatus::Running);
        let jobs = self.jobs.clone();
        let jid = id.clone();
        tokio::spawn(async move {
            let args = spec.args.clone();
            let res = tokio::time::timeout(spec.timeout, tokio::task::spawn_blocking(move || h(args))).await;
            let status = match res {
                Err(_) => JobStatus::TimedOut,
                Ok(Ok(Ok(()))) => JobStatus::Succeeded,
                _ => JobStatus::Failed,
            };
            jobs.lock().await.insert(jid, status);
        });
        Ok(id)
    }
    async fn status(&self, job_id: &str) -> CloudResult<JobStatus> {
        self.jobs.lock().await.get(job_id).copied().ok_or_else(|| CloudError::NotFound(job_id.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct LocalDeployment {
    pub profile: String,
}

#[async_trait]
impl DeploymentProvider for LocalDeployment {
    fn provider_name(&self) -> &'static str {
        "local"
    }
    async fn describe(&self) -> CloudResult<DeploymentDescriptor> {
        Ok(DeploymentDescriptor {
            provider: "local".into(),
            profile: self.profile.clone(),
            region: None,
            data_plane_boundary: "developer-machine".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        })
    }
}
