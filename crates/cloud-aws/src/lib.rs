//! AWS adapters built on the official aws-sdk-rust crates (ADR-003).
//!
//! * [`S3ObjectStore`] - `ObjectStorageProvider` on Amazon S3.
//! * [`SecretsManagerStore`] - `SecretProvider` on AWS Secrets Manager (binary secrets).
//! * [`KmsKeyProvider`] - `EncryptionKeyProvider` on AWS KMS; the caller's AAD is bound as a
//!   KMS encryption context, so ciphertext for one tenant does not decrypt under another.
//! * [`SqsQueue`] - `MessageQueueProvider` on Amazon SQS standard queues (at-least-once).
//!
//! Construction:
//! * production / BYOC: build the SDK clients with `aws-config` (IRSA / EKS Pod Identity, never
//!   static keys) and pass them to `from_client`;
//! * emulator (Floci) tests: [`EmulatorEndpoint`] builds clients pinned to an explicit loopback
//!   endpoint with dummy static credentials and NO credential chain, so the SDK never consults
//!   instance metadata (169.254.169.254) or a developer's real profile.
//!
//! Emulator results are evidence of functional behaviour only, never of authorisation or key
//! custody (docs/adr/MULTICLOUD_TESTING.md).

use std::collections::HashMap;
use std::error::Error as StdError;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use tokio::sync::Mutex;

use axiom_cloud::{
    CloudError, CloudResult, DataKey, EncryptionKeyProvider, MessageQueueProvider, ObjectMeta, ObjectStorageProvider, PutOptions,
    ReceivedMessage, SecretProvider, SecretValue, validate_name,
};

// ---------------------------------------------------------------- error mapping

/// The SDK error and raw response types are shared by every aws-sdk-* crate (they live in
/// aws-smithy-runtime-api), so one mapper serves S3, SQS, Secrets Manager and KMS.
type SdkError<E> = aws_sdk_s3::error::SdkError<E, aws_sdk_s3::config::http::HttpResponse>;

/// Map any SDK error to a `CloudError` from its AWS error code and HTTP status.
/// Error text is kept short and never includes request bodies.
fn map_sdk_err<E>(op: &str, err: SdkError<E>) -> CloudError
where
    E: aws_sdk_s3::error::ProvideErrorMetadata + StdError + Send + Sync + 'static,
{
    use aws_sdk_s3::error::ProvideErrorMetadata;
    let status = err.raw_response().map(|r| r.status().as_u16());
    let code = err.code().unwrap_or_default().to_string();
    classify(op, status, &code, &aws_sdk_s3::error::DisplayErrorContext(&err).to_string())
}

/// Classify by AWS error code first, then HTTP status.
fn classify(op: &str, status: Option<u16>, code: &str, detail: &str) -> CloudError {
    let msg = format!("{op}: {code} {}", detail.chars().take(300).collect::<String>());
    match code {
        "NoSuchKey"
        | "NotFound"
        | "NoSuchBucket"
        | "ResourceNotFoundException"
        | "AWS.SimpleQueueService.NonExistentQueue"
        | "QueueDoesNotExist"
        | "NotFoundException" => return CloudError::NotFound(msg),
        "PreconditionFailed" | "ResourceExistsException" | "ConditionalRequestConflict" => return CloudError::AlreadyExists(msg),
        "AccessDenied" | "AccessDeniedException" | "UnauthorizedOperation" | "InvalidClientTokenId" => {
            return CloudError::PermissionDenied(msg);
        }
        "InvalidCiphertextException" | "IncorrectKeyException" => return CloudError::Integrity,
        "ThrottlingException" | "SlowDown" | "RequestTimeout" | "ServiceUnavailable" | "InternalError" => {
            return CloudError::Transient(msg);
        }
        _ => {}
    }
    match status {
        Some(404) => CloudError::NotFound(msg),
        Some(412) => CloudError::AlreadyExists(msg),
        Some(401 | 403) => CloudError::PermissionDenied(msg),
        Some(429 | 500..=599) => CloudError::Transient(msg),
        Some(400) => CloudError::InvalidArgument(msg),
        _ => CloudError::Provider(msg),
    }
}

// ---------------------------------------------------------------- emulator construction

/// Explicit endpoint + dummy credentials for emulator tests. There is deliberately no
/// constructor that reads the ambient AWS credential chain, and the fields are private so the
/// only way to build one is through the validating [`EmulatorEndpoint::loopback`].
#[derive(Debug, Clone)]
pub struct EmulatorEndpoint {
    endpoint: String,
    region: String,
}

/// Validate an emulator endpoint: http(s), loopback host (127.0.0.0/8, ::1, localhost), an
/// explicit port, and no userinfo, path, query or fragment. The URL is parsed, not
/// prefix-matched, so `http://127.0.0.1.evil.example:4566` and `http://127.0.0.1:1@evil.example`
/// are refused. Returns the normalised `scheme://host:port` form. Same rule as the GCP and Azure
/// adapters (`axiom_cloud_gcp::loopback_endpoint`, `axiom_cloud_azure::validate_endpoint`).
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

impl EmulatorEndpoint {
    /// Refuses non-loopback endpoints: emulator credentials must never be sent anywhere else.
    pub fn loopback(endpoint: impl Into<String>, region: impl Into<String>) -> CloudResult<Self> {
        let endpoint = loopback_endpoint(&endpoint.into())?;
        Ok(Self { endpoint, region: region.into() })
    }

    /// The validated, normalised endpoint (`scheme://host:port`).
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    fn creds() -> aws_sdk_s3::config::Credentials {
        // Floci's documented dummy pair; not a secret.
        aws_sdk_s3::config::Credentials::new("test", "test", None, None, "axiom-emulator-static")
    }

    pub fn s3(&self) -> aws_sdk_s3::Client {
        let conf = aws_sdk_s3::Config::builder()
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new(self.region.clone()))
            .credentials_provider(Self::creds())
            .endpoint_url(&self.endpoint)
            .force_path_style(true)
            .build();
        aws_sdk_s3::Client::from_conf(conf)
    }

    pub fn sqs(&self) -> aws_sdk_sqs::Client {
        let conf = aws_sdk_sqs::Config::builder()
            .behavior_version(aws_sdk_sqs::config::BehaviorVersion::latest())
            .region(aws_sdk_sqs::config::Region::new(self.region.clone()))
            .credentials_provider(Self::creds())
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_sqs::Client::from_conf(conf)
    }

    pub fn secrets_manager(&self) -> aws_sdk_secretsmanager::Client {
        let conf = aws_sdk_secretsmanager::Config::builder()
            .behavior_version(aws_sdk_secretsmanager::config::BehaviorVersion::latest())
            .region(aws_sdk_secretsmanager::config::Region::new(self.region.clone()))
            .credentials_provider(Self::creds())
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_secretsmanager::Client::from_conf(conf)
    }

    pub fn kms(&self) -> aws_sdk_kms::Client {
        let conf = aws_sdk_kms::Config::builder()
            .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
            .region(aws_sdk_kms::config::Region::new(self.region.clone()))
            .credentials_provider(Self::creds())
            .endpoint_url(&self.endpoint)
            .build();
        aws_sdk_kms::Client::from_conf(conf)
    }
}

// ---------------------------------------------------------------- S3

#[derive(Debug, Clone)]
pub struct S3ObjectStore {
    client: aws_sdk_s3::Client,
}

impl S3ObjectStore {
    pub fn from_client(client: aws_sdk_s3::Client) -> Self {
        Self { client }
    }
}

#[async_trait]
impl ObjectStorageProvider for S3ObjectStore {
    fn provider_name(&self) -> &'static str {
        "aws-s3"
    }

    async fn put_object(&self, bucket: &str, key: &str, body: Bytes, opts: PutOptions) -> CloudResult<ObjectMeta> {
        validate_name("bucket", bucket, false)?;
        validate_name("object key", key, true)?;
        let size = body.len() as u64;
        let mut req = self.client.put_object().bucket(bucket).key(key).body(aws_sdk_s3::primitives::ByteStream::from(body));
        if let Some(ct) = opts.content_type {
            req = req.content_type(ct);
        }
        if opts.if_none_match {
            // S3 conditional write (atomic create-only); 412 PreconditionFailed when the key exists.
            req = req.if_none_match("*");
        }
        let out = req.send().await.map_err(|e| map_sdk_err("s3:PutObject", e))?;
        Ok(ObjectMeta { key: key.to_string(), size, etag: out.e_tag().map(str::to_string) })
    }

    async fn get_object(&self, bucket: &str, key: &str) -> CloudResult<Bytes> {
        validate_name("bucket", bucket, false)?;
        validate_name("object key", key, true)?;
        let out = self.client.get_object().bucket(bucket).key(key).send().await.map_err(|e| map_sdk_err("s3:GetObject", e))?;
        let data = out.body.collect().await.map_err(|e| CloudError::Transient(format!("s3:GetObject body: {e}")))?;
        Ok(data.into_bytes())
    }

    async fn head_object(&self, bucket: &str, key: &str) -> CloudResult<ObjectMeta> {
        validate_name("bucket", bucket, false)?;
        validate_name("object key", key, true)?;
        let out = self.client.head_object().bucket(bucket).key(key).send().await.map_err(|e| map_sdk_err("s3:HeadObject", e))?;
        Ok(ObjectMeta {
            key: key.to_string(),
            size: out.content_length().unwrap_or_default().max(0) as u64,
            etag: out.e_tag().map(str::to_string),
        })
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> CloudResult<()> {
        validate_name("bucket", bucket, false)?;
        validate_name("object key", key, true)?;
        match self.client.delete_object().bucket(bucket).key(key).send().await {
            Ok(_) => Ok(()),
            Err(e) => match map_sdk_err("s3:DeleteObject", e) {
                CloudError::NotFound(_) => Ok(()),
                other => Err(other),
            },
        }
    }

    async fn list_objects(&self, bucket: &str, prefix: &str) -> CloudResult<Vec<ObjectMeta>> {
        validate_name("bucket", bucket, false)?;
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut req = self.client.list_objects_v2().bucket(bucket).prefix(prefix);
            if let Some(t) = &token {
                req = req.continuation_token(t);
            }
            let page = req.send().await.map_err(|e| map_sdk_err("s3:ListObjectsV2", e))?;
            for o in page.contents() {
                if let Some(k) = o.key() {
                    out.push(ObjectMeta {
                        key: k.to_string(),
                        size: o.size().unwrap_or_default().max(0) as u64,
                        etag: o.e_tag().map(str::to_string),
                    });
                }
            }
            match page.next_continuation_token() {
                Some(t) if page.is_truncated().unwrap_or(false) => token = Some(t.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- Secrets Manager

#[derive(Debug, Clone)]
pub struct SecretsManagerStore {
    client: aws_sdk_secretsmanager::Client,
}

impl SecretsManagerStore {
    pub fn from_client(client: aws_sdk_secretsmanager::Client) -> Self {
        Self { client }
    }
}

#[async_trait]
impl SecretProvider for SecretsManagerStore {
    fn provider_name(&self) -> &'static str {
        "aws-secretsmanager"
    }

    async fn put_secret(&self, name: &str, value: &SecretValue) -> CloudResult<String> {
        validate_name("secret", name, true)?;
        let blob = aws_sdk_secretsmanager::primitives::Blob::new(value.expose().to_vec());
        match self.client.put_secret_value().secret_id(name).secret_binary(blob.clone()).send().await {
            Ok(out) => out.version_id().map(str::to_string).ok_or_else(|| CloudError::Provider("PutSecretValue: no version id".into())),
            Err(e) => match map_sdk_err("secretsmanager:PutSecretValue", e) {
                CloudError::NotFound(_) => {
                    let out = self
                        .client
                        .create_secret()
                        .name(name)
                        .secret_binary(blob)
                        .send()
                        .await
                        .map_err(|e| map_sdk_err("secretsmanager:CreateSecret", e))?;
                    out.version_id().map(str::to_string).ok_or_else(|| CloudError::Provider("CreateSecret: no version id".into()))
                }
                other => Err(other),
            },
        }
    }

    async fn get_secret(&self, name: &str) -> CloudResult<SecretValue> {
        validate_name("secret", name, true)?;
        let out =
            self.client.get_secret_value().secret_id(name).send().await.map_err(|e| map_sdk_err("secretsmanager:GetSecretValue", e))?;
        if let Some(b) = out.secret_binary() {
            return Ok(SecretValue::new(b.as_ref().to_vec()));
        }
        if let Some(s) = out.secret_string() {
            return Ok(SecretValue::new(s.as_bytes().to_vec()));
        }
        Err(CloudError::Provider("GetSecretValue: empty secret".into()))
    }

    async fn delete_secret(&self, name: &str) -> CloudResult<()> {
        validate_name("secret", name, true)?;
        match self.client.delete_secret().secret_id(name).force_delete_without_recovery(true).send().await {
            Ok(_) => Ok(()),
            Err(e) => match map_sdk_err("secretsmanager:DeleteSecret", e) {
                CloudError::NotFound(_) => Ok(()),
                other => Err(other),
            },
        }
    }
}

// ---------------------------------------------------------------- KMS

#[derive(Debug, Clone)]
pub struct KmsKeyProvider {
    client: aws_sdk_kms::Client,
}

impl KmsKeyProvider {
    pub fn from_client(client: aws_sdk_kms::Client) -> Self {
        Self { client }
    }

    /// Bind the caller's AAD as the KMS encryption context (string map; hex keeps it exact).
    fn context(aad: &[u8]) -> HashMap<String, String> {
        HashMap::from([("axiom-aad".to_string(), hex::encode(aad))])
    }
}

#[async_trait]
impl EncryptionKeyProvider for KmsKeyProvider {
    fn provider_name(&self) -> &'static str {
        "aws-kms"
    }

    async fn encrypt(&self, key_id: &str, plaintext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        let out = self
            .client
            .encrypt()
            .key_id(key_id)
            .plaintext(aws_sdk_kms::primitives::Blob::new(plaintext.to_vec()))
            .set_encryption_context(Some(Self::context(aad)))
            .send()
            .await
            .map_err(|e| map_sdk_err("kms:Encrypt", e))?;
        out.ciphertext_blob().map(|b| b.as_ref().to_vec()).ok_or_else(|| CloudError::Provider("kms:Encrypt: no ciphertext".into()))
    }

    async fn decrypt(&self, key_id: &str, ciphertext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        let out = self
            .client
            .decrypt()
            .key_id(key_id)
            .ciphertext_blob(aws_sdk_kms::primitives::Blob::new(ciphertext.to_vec()))
            .set_encryption_context(Some(Self::context(aad)))
            .send()
            .await
            .map_err(|e| match map_sdk_err("kms:Decrypt", e) {
                // A wrong context or tampered blob must surface as an integrity failure.
                CloudError::InvalidArgument(_) => CloudError::Integrity,
                other => other,
            })?;
        out.plaintext().map(|b| b.as_ref().to_vec()).ok_or_else(|| CloudError::Provider("kms:Decrypt: no plaintext".into()))
    }

    async fn generate_data_key(&self, key_id: &str, aad: &[u8]) -> CloudResult<DataKey> {
        let out = self
            .client
            .generate_data_key()
            .key_id(key_id)
            .key_spec(aws_sdk_kms::types::DataKeySpec::Aes256)
            .set_encryption_context(Some(Self::context(aad)))
            .send()
            .await
            .map_err(|e| map_sdk_err("kms:GenerateDataKey", e))?;
        let plaintext =
            out.plaintext().map(|b| b.as_ref().to_vec()).ok_or_else(|| CloudError::Provider("kms:GenerateDataKey: no plaintext".into()))?;
        let wrapped = out
            .ciphertext_blob()
            .map(|b| b.as_ref().to_vec())
            .ok_or_else(|| CloudError::Provider("kms:GenerateDataKey: no blob".into()))?;
        Ok(DataKey { plaintext: SecretValue::new(plaintext), wrapped })
    }
}

// ---------------------------------------------------------------- SQS

/// SQS standard queue. Bodies are base64 so arbitrary bytes survive SQS's text-only body rule.
/// `dedup_id` is honoured only by FIFO queues; standard queues are at-least-once and callers
/// must deduplicate (the outbox consumer uses idempotency keys).
#[derive(Debug)]
pub struct SqsQueue {
    client: aws_sdk_sqs::Client,
    urls: Mutex<HashMap<String, String>>,
}

impl SqsQueue {
    pub fn from_client(client: aws_sdk_sqs::Client) -> Self {
        Self { client, urls: Mutex::new(HashMap::new()) }
    }

    async fn url(&self, queue: &str) -> CloudResult<String> {
        validate_name("queue", queue, false)?;
        if let Some(u) = self.urls.lock().await.get(queue) {
            return Ok(u.clone());
        }
        let out = self.client.get_queue_url().queue_name(queue).send().await.map_err(|e| map_sdk_err("sqs:GetQueueUrl", e))?;
        let url = out.queue_url().ok_or_else(|| CloudError::NotFound(format!("queue {queue}")))?.to_string();
        self.urls.lock().await.insert(queue.to_string(), url.clone());
        Ok(url)
    }
}

#[async_trait]
impl MessageQueueProvider for SqsQueue {
    fn provider_name(&self) -> &'static str {
        "aws-sqs"
    }

    async fn ensure_queue(&self, queue: &str) -> CloudResult<()> {
        validate_name("queue", queue, false)?;
        let out = self.client.create_queue().queue_name(queue).send().await.map_err(|e| map_sdk_err("sqs:CreateQueue", e))?;
        if let Some(u) = out.queue_url() {
            self.urls.lock().await.insert(queue.to_string(), u.to_string());
        }
        Ok(())
    }

    async fn send(&self, queue: &str, body: &[u8], _dedup_id: Option<&str>) -> CloudResult<String> {
        let url = self.url(queue).await?;
        let out = self
            .client
            .send_message()
            .queue_url(url)
            .message_body(B64.encode(body))
            .send()
            .await
            .map_err(|e| map_sdk_err("sqs:SendMessage", e))?;
        out.message_id().map(str::to_string).ok_or_else(|| CloudError::Provider("sqs:SendMessage: no message id".into()))
    }

    async fn receive(&self, queue: &str, max: u32, visibility: Duration) -> CloudResult<Vec<ReceivedMessage>> {
        let url = self.url(queue).await?;
        let out = self
            .client
            .receive_message()
            .queue_url(url)
            .max_number_of_messages(max.clamp(1, 10) as i32)
            .visibility_timeout(visibility.as_secs().min(43_200) as i32)
            .wait_time_seconds(1)
            .message_system_attribute_names(aws_sdk_sqs::types::MessageSystemAttributeName::ApproximateReceiveCount)
            .send()
            .await
            .map_err(|e| map_sdk_err("sqs:ReceiveMessage", e))?;
        let mut msgs = Vec::new();
        for m in out.messages() {
            let body = B64.decode(m.body().unwrap_or_default()).map_err(|_| CloudError::Integrity)?;
            let delivery_count = m
                .attributes()
                .and_then(|a| a.get(&aws_sdk_sqs::types::MessageSystemAttributeName::ApproximateReceiveCount))
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            msgs.push(ReceivedMessage {
                message_id: m.message_id().unwrap_or_default().to_string(),
                body,
                receipt: m.receipt_handle().unwrap_or_default().to_string(),
                delivery_count,
            });
        }
        Ok(msgs)
    }

    async fn ack(&self, queue: &str, receipt: &str) -> CloudResult<()> {
        let url = self.url(queue).await?;
        self.client
            .delete_message()
            .queue_url(url)
            .receipt_handle(receipt)
            .send()
            .await
            .map_err(|e| map_sdk_err("sqs:DeleteMessage", e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulator_endpoint_must_be_loopback() {
        assert!(EmulatorEndpoint::loopback("http://127.0.0.1:4566", "us-east-1").is_ok());
        assert!(EmulatorEndpoint::loopback("https://s3.amazonaws.com", "us-east-1").is_err());
        assert!(EmulatorEndpoint::loopback("http://localhost.floci.io:4566", "us-east-1").is_err());
        assert!(EmulatorEndpoint::loopback("http://10.0.0.5:4566", "us-east-1").is_err());
    }

    #[test]
    fn loopback_endpoint_is_parsed_not_prefix_matched() {
        let ok = |raw: &str| EmulatorEndpoint::loopback(raw, "us-east-1").map(|e| e.endpoint().to_string()).ok();
        assert_eq!(ok("http://127.0.0.1:4566").as_deref(), Some("http://127.0.0.1:4566"));
        assert_eq!(ok("http://127.0.0.1:4566/").as_deref(), Some("http://127.0.0.1:4566"));
        assert_eq!(ok("http://127.0.0.2:4566").as_deref(), Some("http://127.0.0.2:4566"));
        assert_eq!(ok("http://LOCALHOST:4566").as_deref(), Some("http://localhost:4566"));
        assert_eq!(ok("http://[::1]:4566").as_deref(), Some("http://[::1]:4566"));
        for bad in [
            // Spoofs that defeated the old string-prefix check.
            "http://127.0.0.1.evil.example:4566",
            "http://127.0.0.1:1@evil.example",
            "http://127.0.0.1:4566@evil.example",
            "http://localhost:4566@evil.example:80",
            "http://localhost.evil.example:4566",
            "http://[::1]:4566@evil.example",
            // Userinfo, paths, queries, fragments, missing port, wrong scheme, garbage.
            "http://user:pw@127.0.0.1:4566",
            "http://127.0.0.1:4566/path",
            "http://127.0.0.1:4566?x=1",
            "http://127.0.0.1:4566#frag",
            "http://127.0.0.1",
            "ftp://127.0.0.1:4566",
            "file:///etc/passwd",
            "http://0.0.0.0:4566",
            "http://[::ffff:10.0.0.1]:4566",
            "127.0.0.1:4566",
            "",
        ] {
            assert!(EmulatorEndpoint::loopback(bad, "us-east-1").is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn classify_maps_codes_and_statuses() {
        assert!(matches!(classify("op", Some(404), "NoSuchKey", ""), CloudError::NotFound(_)));
        assert!(matches!(classify("op", Some(412), "", ""), CloudError::AlreadyExists(_)));
        assert!(matches!(classify("op", Some(400), "InvalidCiphertextException", ""), CloudError::Integrity));
        assert!(matches!(classify("op", Some(403), "", ""), CloudError::PermissionDenied(_)));
        assert!(matches!(classify("op", Some(503), "", ""), CloudError::Transient(_)));
    }
}
