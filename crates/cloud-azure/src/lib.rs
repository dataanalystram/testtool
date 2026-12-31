//! Azure adapters for the provider-neutral cloud traits (ADR-004), over Azure's documented
//! REST APIs with `reqwest`.
//!
//! * [`BlobStore`] - `ObjectStorageProvider` on Azure Blob Storage (block blobs).
//! * [`KeyVaultSecrets`] - `SecretProvider` on Key Vault secrets (binary values base64-encoded).
//! * [`KeyVaultEnvelope`] - `EncryptionKeyProvider`: AES-256-GCM envelope encryption done
//!   client-side, with a fresh data key per call wrapped by a Key Vault RSA key (RSA-OAEP-256).
//!   Key Vault standard-tier keys have no AAD parameter, so the caller's AAD is bound by the
//!   local AES-GCM layer (and the envelope header, including the wrapping key version, is bound
//!   too). The key-encryption key never leaves Key Vault.
//! * [`StorageQueue`] - `MessageQueueProvider` on Azure Storage Queues (visibility timeout,
//!   pop receipts, at-least-once). Chosen over Service Bus because floci-az serves Service Bus
//!   messaging as a stub by default (`mocked: true`; real messaging needs an unauthenticated
//!   Artemis sidecar), while Storage Queues are implemented natively by both floci-az and Azurite.
//!
//! Why REST and not the official `azure_*` crates: the Key Vault SDKs require HTTPS and the
//! challenge flow, which floci-az serves only with its self-signed TLS proxy; the Rust Blob SDK
//! has no Shared Key / account-SAS signing for Azurite. Raw REST keeps one code path for
//! emulator and cloud and makes the auth header explicit (docs/adr/MULTICLOUD_TESTING.md).
//!
//! Auth:
//! * production / BYOC: [`Auth::Bearer`] with a [`TokenSource`] such as
//!   [`ManagedIdentityToken`] (IMDS, short-lived Entra tokens). No account keys in production.
//! * emulators: [`Auth::AccountSas`] (signed with a per-run random key, Azurite) or
//!   [`Auth::EmulatorNone`] (floci-az, which by default serves unauthenticated requests). Both
//!   are refused for non-loopback endpoints.
//!
//! Emulator results are evidence of functional behaviour only, never of Entra ID, RBAC, Key
//! Vault access policies, network rules or HSM custody (docs/EMULATOR_LIMITATIONS.md).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use bytes::Bytes;
use hmac::{Hmac, Mac};
use rand::RngCore as _;
use serde_json::{Value, json};
use sha2::Sha256;

use axiom_cloud::{
    CloudError, CloudResult, DataKey, EncryptionKeyProvider, MessageQueueProvider, ObjectMeta, ObjectStorageProvider, PutOptions,
    ReceivedMessage, SecretProvider, SecretValue, validate_name,
};

/// Storage REST version sent on every Blob / Queue request.
pub const STORAGE_API_VERSION: &str = "2021-08-06";
/// Key Vault data-plane REST version.
pub const KEYVAULT_API_VERSION: &str = "7.4";

// ---------------------------------------------------------------- errors and helpers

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

/// RFC 3986 percent-encoding (everything but unreserved characters; `/` kept when asked).
fn pct(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Inner text of every `<tag>...</tag>` element (no attributes, as in the Blob/Queue schemas).
fn xml_all<'a>(s: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

fn xml_one(s: &str, tag: &str) -> Option<String> {
    xml_all(s, tag).first().map(|v| xml_unescape(v))
}

/// Validate an endpoint. Emulator endpoints must be loopback http(s) with an explicit port and
/// no userinfo, query or fragment (a path such as `/devstoreaccount1` is allowed); production
/// endpoints must be https.
pub fn validate_endpoint(raw: &str, emulator: bool) -> CloudResult<String> {
    let bad = |m: &str| CloudError::InvalidArgument(m.to_string());
    let u = url::Url::parse(raw).map_err(|_| bad("endpoint is not a URL"))?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        return Err(bad("endpoint must not carry credentials, query or fragment"));
    }
    if emulator {
        let host_ok = match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        if !(matches!(u.scheme(), "http" | "https") && host_ok && u.port().is_some()) {
            return Err(bad("emulator endpoint must be a loopback http(s) URL with an explicit port"));
        }
    } else if u.scheme() != "https" {
        return Err(bad("cloud endpoint must be https"));
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

fn http_client(emulator: bool) -> CloudResult<reqwest::Client> {
    let mut b = reqwest::Client::builder().timeout(Duration::from_secs(30));
    if emulator {
        // Emulator traffic must never be routed off-host by an ambient proxy.
        b = b.no_proxy();
    }
    b.build().map_err(|e| CloudError::Provider(format!("http client: {e}")))
}

// ---------------------------------------------------------------- auth

/// Source of short-lived Entra ID access tokens.
#[async_trait]
pub trait TokenSource: Send + Sync {
    async fn token(&self, resource: &str) -> CloudResult<String>;
}

/// Azure Managed Identity through the Instance Metadata Service (production only).
#[derive(Debug, Clone, Default)]
pub struct ManagedIdentityToken {
    /// Client id of a user-assigned identity; `None` for the system-assigned identity.
    pub client_id: Option<String>,
}

#[async_trait]
impl TokenSource for ManagedIdentityToken {
    async fn token(&self, resource: &str) -> CloudResult<String> {
        let mut q = vec![("api-version", "2018-02-01".to_string()), ("resource", resource.to_string())];
        if let Some(c) = &self.client_id {
            q.push(("client_id", c.clone()));
        }
        let resp = http_client(false)?
            .get("http://169.254.169.254/metadata/identity/oauth2/token")
            .header("Metadata", "true")
            .query(&q)
            .send()
            .await
            .map_err(|e| map_reqwest("imds.token", e))?;
        let v: Value = check("imds.token", resp).await?.json().await.map_err(|e| CloudError::Provider(format!("imds.token: {e}")))?;
        v.get("access_token")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| CloudError::PermissionDenied("imds.token: no access_token".into()))
    }
}

#[derive(Clone)]
pub enum Auth {
    /// Entra ID bearer tokens (production).
    Bearer(Arc<dyn TokenSource>),
    /// Account SAS query string (emulators only; signed with a per-run random key).
    AccountSas(String),
    /// No credential, or a fixed placeholder bearer token for Key Vault. Emulators only:
    /// floci-az serves these by default because it does not verify credentials.
    EmulatorNone,
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Auth::Bearer(_) => "Auth::Bearer(<token source>)",
            Auth::AccountSas(_) => "Auth::AccountSas(<redacted>)",
            Auth::EmulatorNone => "Auth::EmulatorNone",
        })
    }
}

/// Build an account SAS (signed version 2020-08-04) over the given services (`b`, `q`),
/// valid for `ttl`. Used only to talk to Azurite with a per-run random account key.
pub fn account_sas(account: &str, key_b64: &str, services: &str, ttl: Duration) -> CloudResult<String> {
    let key = B64.decode(key_b64).map_err(|_| CloudError::InvalidArgument("account key is not base64".into()))?;
    let expiry = (chrono::Utc::now() + chrono::Duration::seconds(i64::try_from(ttl.as_secs()).unwrap_or(3600)))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let (sv, sp, srt, spr) = ("2020-08-04", "rwdlacup", "sco", "https,http");
    let string_to_sign = format!("{account}\n{sp}\n{services}\n{srt}\n\n{expiry}\n\n{spr}\n{sv}\n");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).map_err(|_| CloudError::InvalidArgument("bad account key".into()))?;
    mac.update(string_to_sign.as_bytes());
    let sig = B64.encode(mac.finalize().into_bytes());
    Ok(format!("sv={sv}&ss={services}&srt={srt}&sp={sp}&se={}&spr={}&sig={}", pct(&expiry, false), pct(spr, false), pct(&sig, false)))
}

/// Shared request plumbing for every Azure adapter.
#[derive(Clone)]
struct Client {
    http: reqwest::Client,
    base: String,
    auth: Auth,
    /// Entra resource for bearer tokens (`https://storage.azure.com` / `https://vault.azure.net`).
    resource: &'static str,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("base", &self.base).field("auth", &self.auth).finish_non_exhaustive()
    }
}

impl Client {
    fn new(base: &str, auth: Auth, resource: &'static str) -> CloudResult<Self> {
        let emulator = !matches!(auth, Auth::Bearer(_));
        Ok(Self { http: http_client(emulator)?, base: validate_endpoint(base, emulator)?, auth, resource })
    }

    /// `path_and_query` starts with `/`; may already contain a query string.
    async fn req(&self, method: reqwest::Method, path_and_query: &str) -> CloudResult<reqwest::RequestBuilder> {
        let mut url = format!("{}{path_and_query}", self.base);
        let mut rb_auth: Option<String> = None;
        match &self.auth {
            Auth::AccountSas(sas) => {
                url.push(if url.contains('?') { '&' } else { '?' });
                url.push_str(sas);
            }
            Auth::Bearer(src) => rb_auth = Some(format!("Bearer {}", src.token(self.resource).await?)),
            Auth::EmulatorNone => {
                if self.resource == "https://vault.azure.net" {
                    // floci-az Key Vault answers 401 without *some* bearer token; it never reads it.
                    rb_auth = Some("Bearer emulator-unverified".into());
                }
            }
        }
        let mut rb = self.http.request(method, url).header("x-ms-version", STORAGE_API_VERSION);
        if let Some(a) = rb_auth {
            rb = rb.header("Authorization", a);
        }
        Ok(rb)
    }
}

// ---------------------------------------------------------------- Blob Storage

/// `base` is the account blob endpoint: `https://{account}.blob.core.windows.net`, or path-style
/// `http://127.0.0.1:10000/{account}` for emulators.
#[derive(Debug, Clone)]
pub struct BlobStore {
    c: Client,
}

impl BlobStore {
    pub fn new(base: &str, auth: Auth) -> CloudResult<Self> {
        Ok(Self { c: Client::new(base, auth, "https://storage.azure.com")? })
    }

    fn path(container: &str, key: &str) -> String {
        format!("/{}/{}", pct(container, false), pct(key, true))
    }

    /// Create a container (dev/test provisioning; production containers come from OpenTofu).
    pub async fn create_container(&self, container: &str) -> CloudResult<()> {
        validate_name("container", container, false)?;
        let rb = self.c.req(reqwest::Method::PUT, &format!("/{}?restype=container", pct(container, false))).await?;
        let resp = rb.header("Content-Length", "0").send().await.map_err(|e| map_reqwest("blob.createContainer", e))?;
        match check("blob.createContainer", resp).await {
            Ok(_) | Err(CloudError::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Version id the service assigned to the last write, if blob versioning is enabled.
    pub async fn put_returning_version(&self, container: &str, key: &str, body: Bytes) -> CloudResult<Option<String>> {
        validate_name("key", key, true)?;
        let rb = self.c.req(reqwest::Method::PUT, &Self::path(container, key)).await?;
        let resp = rb.header("x-ms-blob-type", "BlockBlob").body(body).send().await.map_err(|e| map_reqwest("blob.put", e))?;
        let resp = check("blob.put", resp).await?;
        Ok(resp.headers().get("x-ms-version-id").and_then(|v| v.to_str().ok()).map(str::to_string))
    }

    /// Read one specific (possibly previous) version of a blob: `GET ...?versionid=<id>`
    /// (https://learn.microsoft.com/rest/api/storageservices/get-blob, `versionid` URI parameter,
    /// x-ms-version 2019-12-12 or later). Requires blob versioning on the account.
    pub async fn get_version(&self, container: &str, key: &str, version_id: &str) -> CloudResult<Bytes> {
        validate_name("container", container, false)?;
        validate_name("key", key, true)?;
        if version_id.is_empty() || version_id.len() > 64 || version_id.chars().any(|c| c.is_control()) {
            return Err(CloudError::InvalidArgument("invalid blob version id".into()));
        }
        let path = format!("{}?versionid={}", Self::path(container, key), pct(version_id, false));
        let resp = self.c.req(reqwest::Method::GET, &path).await?.send().await.map_err(|e| map_reqwest("blob.getVersion", e))?;
        check("blob.getVersion", resp).await?.bytes().await.map_err(|e| map_reqwest("blob.getVersion(body)", e))
    }
}

#[async_trait]
impl ObjectStorageProvider for BlobStore {
    fn provider_name(&self) -> &'static str {
        "azure-blob"
    }

    async fn put_object(&self, bucket: &str, key: &str, body: Bytes, opts: PutOptions) -> CloudResult<ObjectMeta> {
        validate_name("container", bucket, false)?;
        validate_name("key", key, true)?;
        let size = body.len() as u64;
        let mut rb = self.c.req(reqwest::Method::PUT, &Self::path(bucket, key)).await?.header("x-ms-blob-type", "BlockBlob");
        if let Some(ct) = opts.content_type {
            rb = rb.header("Content-Type", ct);
        }
        if opts.if_none_match {
            rb = rb.header("If-None-Match", "*");
        }
        let resp = rb.body(body).send().await.map_err(|e| map_reqwest("blob.put", e))?;
        let resp = check("blob.put", resp).await?;
        let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
        Ok(ObjectMeta { key: key.to_string(), size, etag })
    }

    async fn get_object(&self, bucket: &str, key: &str) -> CloudResult<Bytes> {
        validate_name("container", bucket, false)?;
        validate_name("key", key, true)?;
        let resp =
            self.c.req(reqwest::Method::GET, &Self::path(bucket, key)).await?.send().await.map_err(|e| map_reqwest("blob.get", e))?;
        check("blob.get", resp).await?.bytes().await.map_err(|e| map_reqwest("blob.get(body)", e))
    }

    async fn head_object(&self, bucket: &str, key: &str) -> CloudResult<ObjectMeta> {
        validate_name("container", bucket, false)?;
        validate_name("key", key, true)?;
        let resp =
            self.c.req(reqwest::Method::HEAD, &Self::path(bucket, key)).await?.send().await.map_err(|e| map_reqwest("blob.head", e))?;
        let resp = check("blob.head", resp).await?;
        let h = resp.headers();
        let size = h.get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok()).unwrap_or(0);
        let etag = h.get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
        Ok(ObjectMeta { key: key.to_string(), size, etag })
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> CloudResult<()> {
        validate_name("container", bucket, false)?;
        validate_name("key", key, true)?;
        let resp =
            self.c.req(reqwest::Method::DELETE, &Self::path(bucket, key)).await?.send().await.map_err(|e| map_reqwest("blob.delete", e))?;
        match check("blob.delete", resp).await {
            Ok(_) | Err(CloudError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn list_objects(&self, bucket: &str, prefix: &str) -> CloudResult<Vec<ObjectMeta>> {
        validate_name("container", bucket, false)?;
        let mut out = Vec::new();
        let mut marker = String::new();
        loop {
            let mut q = format!("/{}?restype=container&comp=list&prefix={}", pct(bucket, false), pct(prefix, false));
            if !marker.is_empty() {
                q.push_str(&format!("&marker={}", pct(&marker, false)));
            }
            let resp = self.c.req(reqwest::Method::GET, &q).await?.send().await.map_err(|e| map_reqwest("blob.list", e))?;
            let xml = check("blob.list", resp).await?.text().await.map_err(|e| map_reqwest("blob.list(body)", e))?;
            for b in xml_all(&xml, "Blob") {
                let Some(name) = xml_one(b, "Name") else { continue };
                out.push(ObjectMeta {
                    key: name,
                    size: xml_one(b, "Content-Length").and_then(|s| s.parse().ok()).unwrap_or(0),
                    etag: xml_one(b, "Etag"),
                });
            }
            marker = xml_one(&xml, "NextMarker").unwrap_or_default();
            if marker.is_empty() {
                break;
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- Key Vault

fn validate_kv_name(name: &str) -> CloudResult<()> {
    let ok = !name.is_empty() && name.len() <= 127 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument("invalid Key Vault object name".into())) }
}

/// Last path segment of a Key Vault object id (`.../secrets/{name}/{version}`).
fn version_of(id: &str) -> Option<String> {
    id.rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_string)
}

const SECRET_CONTENT_TYPE: &str = "application/vnd.axiom.secret+base64";

/// `vault` is `https://{vault}.vault.azure.net`, or `http://127.0.0.1:4577/{account}-keyvault`
/// for floci-az.
#[derive(Debug, Clone)]
pub struct KeyVaultSecrets {
    c: Client,
}

impl KeyVaultSecrets {
    pub fn new(vault: &str, auth: Auth) -> CloudResult<Self> {
        if matches!(auth, Auth::AccountSas(_)) {
            return Err(CloudError::InvalidArgument("Key Vault does not accept SAS".into()));
        }
        Ok(Self { c: Client::new(vault, auth, "https://vault.azure.net")? })
    }
}

#[async_trait]
impl SecretProvider for KeyVaultSecrets {
    fn provider_name(&self) -> &'static str {
        "azure-keyvault-secrets"
    }

    async fn put_secret(&self, name: &str, value: &SecretValue) -> CloudResult<String> {
        validate_kv_name(name)?;
        let rb = self.c.req(reqwest::Method::PUT, &format!("/secrets/{name}?api-version={KEYVAULT_API_VERSION}")).await?;
        let resp = rb
            .json(&json!({ "value": B64.encode(value.expose()), "contentType": SECRET_CONTENT_TYPE }))
            .send()
            .await
            .map_err(|e| map_reqwest("keyvault.setSecret", e))?;
        let v: Value =
            check("keyvault.setSecret", resp).await?.json().await.map_err(|e| CloudError::Provider(format!("keyvault.setSecret: {e}")))?;
        v.get("id").and_then(Value::as_str).and_then(version_of).ok_or_else(|| CloudError::Provider("keyvault.setSecret: no id".into()))
    }

    async fn get_secret(&self, name: &str) -> CloudResult<SecretValue> {
        validate_kv_name(name)?;
        let rb = self.c.req(reqwest::Method::GET, &format!("/secrets/{name}/?api-version={KEYVAULT_API_VERSION}")).await?;
        let resp = rb.send().await.map_err(|e| map_reqwest("keyvault.getSecret", e))?;
        let v: Value =
            check("keyvault.getSecret", resp).await?.json().await.map_err(|e| CloudError::Provider(format!("keyvault.getSecret: {e}")))?;
        let raw = v.get("value").and_then(Value::as_str).ok_or_else(|| CloudError::Provider("keyvault.getSecret: no value".into()))?;
        if v.get("contentType").and_then(Value::as_str) == Some(SECRET_CONTENT_TYPE) {
            B64.decode(raw).map(SecretValue::new).map_err(|_| CloudError::Integrity)
        } else {
            Ok(SecretValue::new(raw.as_bytes().to_vec()))
        }
    }

    /// Soft delete (the vault's retention / purge protection then applies); the name is not
    /// reusable until purged or recovered.
    async fn delete_secret(&self, name: &str) -> CloudResult<()> {
        validate_kv_name(name)?;
        let rb = self.c.req(reqwest::Method::DELETE, &format!("/secrets/{name}?api-version={KEYVAULT_API_VERSION}")).await?;
        let resp = rb.send().await.map_err(|e| map_reqwest("keyvault.deleteSecret", e))?;
        check("keyvault.deleteSecret", resp).await.map(|_| ())
    }
}

const ENVELOPE_MAGIC: &[u8; 5] = b"AXKV1";

/// Envelope encryption with a Key Vault RSA key-encryption key.
///
/// Ciphertext layout: `AXKV1 | u8 len | kek version | u16 BE len | wrapped DEK | 12-byte nonce |
/// AES-256-GCM(ciphertext || tag)`. The GCM AAD is `header || caller AAD`, so changing the
/// recorded key version, the wrapped key or the caller's AAD fails authentication.
#[derive(Debug, Clone)]
pub struct KeyVaultEnvelope {
    c: Client,
}

impl KeyVaultEnvelope {
    pub fn new(vault: &str, auth: Auth) -> CloudResult<Self> {
        if matches!(auth, Auth::AccountSas(_)) {
            return Err(CloudError::InvalidArgument("Key Vault does not accept SAS".into()));
        }
        Ok(Self { c: Client::new(vault, auth, "https://vault.azure.net")? })
    }

    /// Dev/test provisioning helper: create an RSA-2048 wrapKey/unwrapKey key. Production keys
    /// are created by OpenTofu (HSM-backed `RSA-HSM` on Premium vaults).
    pub async fn create_rsa_key(&self, name: &str) -> CloudResult<String> {
        validate_kv_name(name)?;
        let rb = self.c.req(reqwest::Method::POST, &format!("/keys/{name}/create?api-version={KEYVAULT_API_VERSION}")).await?;
        let resp = rb
            .json(&json!({ "kty": "RSA", "key_size": 2048, "key_ops": ["wrapKey", "unwrapKey"] }))
            .send()
            .await
            .map_err(|e| map_reqwest("keyvault.createKey", e))?;
        let v: Value =
            check("keyvault.createKey", resp).await?.json().await.map_err(|e| CloudError::Provider(format!("keyvault.createKey: {e}")))?;
        v.pointer("/key/kid")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| CloudError::Provider("keyvault.createKey: no kid".into()))
    }

    async fn key_op(&self, op: &str, path: &str, value: &[u8]) -> CloudResult<(Vec<u8>, String)> {
        let rb = self.c.req(reqwest::Method::POST, &format!("{path}?api-version={KEYVAULT_API_VERSION}")).await?;
        let resp =
            rb.json(&json!({ "alg": "RSA-OAEP-256", "value": B64URL.encode(value) })).send().await.map_err(|e| map_reqwest(op, e))?;
        let v: Value = check(op, resp).await?.json().await.map_err(|e| CloudError::Provider(format!("{op}: {e}")))?;
        let out = v
            .get("value")
            .and_then(Value::as_str)
            .map(|s| B64URL.decode(s.trim_end_matches('=')))
            .ok_or_else(|| CloudError::Provider(format!("{op}: no value")))?
            .map_err(|_| CloudError::Integrity)?;
        let kid = v.get("kid").and_then(Value::as_str).unwrap_or_default().to_string();
        Ok((out, kid))
    }

    fn header(version: &str, wrapped: &[u8]) -> CloudResult<Vec<u8>> {
        let vlen = u8::try_from(version.len()).map_err(|_| CloudError::Provider("key version too long".into()))?;
        let wlen = u16::try_from(wrapped.len()).map_err(|_| CloudError::Provider("wrapped key too long".into()))?;
        let mut h = Vec::with_capacity(8 + version.len() + wrapped.len());
        h.extend_from_slice(ENVELOPE_MAGIC);
        h.push(vlen);
        h.extend_from_slice(version.as_bytes());
        h.extend_from_slice(&wlen.to_be_bytes());
        h.extend_from_slice(wrapped);
        Ok(h)
    }
}

#[async_trait]
impl EncryptionKeyProvider for KeyVaultEnvelope {
    fn provider_name(&self) -> &'static str {
        "azure-keyvault-keys"
    }

    async fn encrypt(&self, key_id: &str, plaintext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        validate_kv_name(key_id)?;
        let mut dek = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut dek);
        let (wrapped, kid) = self.key_op("keyvault.wrapKey", &format!("/keys/{key_id}/wrapkey"), &dek).await?;
        let version = version_of(&kid).filter(|v| v != key_id).unwrap_or_default();
        if !version.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(CloudError::Provider("keyvault.wrapKey: unexpected kid".into()));
        }
        let header = Self::header(&version, &wrapped)?;
        let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|_| CloudError::Provider("aes key init".into()))?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let full_aad = [header.as_slice(), aad].concat();
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &full_aad })
            .map_err(|_| CloudError::Provider("aes-gcm encrypt".into()))?;
        Ok([header.as_slice(), &nonce, &ct].concat())
    }

    async fn decrypt(&self, key_id: &str, ciphertext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>> {
        validate_kv_name(key_id)?;
        let c = ciphertext;
        if c.len() < 6 || &c[..5] != ENVELOPE_MAGIC {
            return Err(CloudError::Integrity);
        }
        let vlen = usize::from(c[5]);
        let p = 6 + vlen;
        if c.len() < p + 2 {
            return Err(CloudError::Integrity);
        }
        let version = std::str::from_utf8(&c[6..p]).map_err(|_| CloudError::Integrity)?;
        if !version.chars().all(|ch| ch.is_ascii_alphanumeric()) {
            return Err(CloudError::Integrity);
        }
        let wlen = usize::from(u16::from_be_bytes([c[p], c[p + 1]]));
        let w_end = p + 2 + wlen;
        if c.len() < w_end + 12 + 16 {
            return Err(CloudError::Integrity);
        }
        let header = &c[..w_end];
        let wrapped = &c[p + 2..w_end];
        let path = if version.is_empty() { format!("/keys/{key_id}/unwrapkey") } else { format!("/keys/{key_id}/{version}/unwrapkey") };
        let (dek, _) = self.key_op("keyvault.unwrapKey", &path, wrapped).await.map_err(|e| match e {
            CloudError::InvalidArgument(_) => CloudError::Integrity,
            other => other,
        })?;
        let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|_| CloudError::Integrity)?;
        let full_aad = [header, aad].concat();
        cipher
            .decrypt(Nonce::from_slice(&c[w_end..w_end + 12]), Payload { msg: &c[w_end + 12..], aad: &full_aad })
            .map_err(|_| CloudError::Integrity)
    }

    async fn generate_data_key(&self, key_id: &str, aad: &[u8]) -> CloudResult<DataKey> {
        let mut dek = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut dek);
        let wrapped = self.encrypt(key_id, &dek, aad).await?;
        Ok(DataKey { plaintext: SecretValue::new(dek), wrapped })
    }
}

// ---------------------------------------------------------------- Storage Queues

fn validate_queue_name(q: &str) -> CloudResult<()> {
    let ok = (3..=63).contains(&q.len())
        && q.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !q.starts_with('-')
        && !q.ends_with('-')
        && !q.contains("--");
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument("invalid queue name".into())) }
}

/// `base` is `https://{account}.queue.core.windows.net`, or `http://127.0.0.1:4577/{account}-queue`
/// (floci-az) / `http://127.0.0.1:10001/{account}` (Azurite).
#[derive(Debug, Clone)]
pub struct StorageQueue {
    c: Client,
}

impl StorageQueue {
    pub fn new(base: &str, auth: Auth) -> CloudResult<Self> {
        Ok(Self { c: Client::new(base, auth, "https://storage.azure.com")? })
    }
}

#[async_trait]
impl MessageQueueProvider for StorageQueue {
    fn provider_name(&self) -> &'static str {
        "azure-storage-queue"
    }

    async fn ensure_queue(&self, queue: &str) -> CloudResult<()> {
        validate_queue_name(queue)?;
        let rb = self.c.req(reqwest::Method::PUT, &format!("/{queue}")).await?;
        let resp = rb.header("Content-Length", "0").send().await.map_err(|e| map_reqwest("queue.create", e))?;
        match check("queue.create", resp).await {
            Ok(_) | Err(CloudError::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Storage Queues have no broker-side deduplication; consumers deduplicate by event id.
    async fn send(&self, queue: &str, body: &[u8], _dedup_id: Option<&str>) -> CloudResult<String> {
        validate_queue_name(queue)?;
        let xml = format!("<QueueMessage><MessageText>{}</MessageText></QueueMessage>", xml_escape(&B64.encode(body)));
        let rb = self.c.req(reqwest::Method::POST, &format!("/{queue}/messages")).await?;
        let resp = rb.header("Content-Type", "application/xml").body(xml).send().await.map_err(|e| map_reqwest("queue.put", e))?;
        let text = check("queue.put", resp).await?.text().await.map_err(|e| map_reqwest("queue.put(body)", e))?;
        xml_one(&text, "MessageId").ok_or_else(|| CloudError::Provider("queue.put: no MessageId".into()))
    }

    async fn receive(&self, queue: &str, max: u32, visibility: Duration) -> CloudResult<Vec<ReceivedMessage>> {
        validate_queue_name(queue)?;
        let vis = visibility.as_secs().clamp(1, 7 * 24 * 3600);
        let rb = self
            .c
            .req(reqwest::Method::GET, &format!("/{queue}/messages?numofmessages={}&visibilitytimeout={vis}", max.clamp(1, 32)))
            .await?;
        let resp = rb.send().await.map_err(|e| map_reqwest("queue.get", e))?;
        let text = check("queue.get", resp).await?.text().await.map_err(|e| map_reqwest("queue.get(body)", e))?;
        let mut out = Vec::new();
        for m in xml_all(&text, "QueueMessage") {
            let (Some(id), Some(pop)) = (xml_one(m, "MessageId"), xml_one(m, "PopReceipt")) else { continue };
            let body = B64.decode(xml_one(m, "MessageText").unwrap_or_default()).map_err(|_| CloudError::Integrity)?;
            out.push(ReceivedMessage {
                message_id: id.clone(),
                body,
                receipt: format!("{id}|{pop}"),
                delivery_count: xml_one(m, "DequeueCount").and_then(|s| s.parse().ok()).unwrap_or(1),
            });
        }
        Ok(out)
    }

    async fn ack(&self, queue: &str, receipt: &str) -> CloudResult<()> {
        validate_queue_name(queue)?;
        let (id, pop) = receipt.split_once('|').ok_or_else(|| CloudError::InvalidArgument("bad receipt".into()))?;
        let rb =
            self.c.req(reqwest::Method::DELETE, &format!("/{queue}/messages/{}?popreceipt={}", pct(id, false), pct(pop, false))).await?;
        let resp = rb.send().await.map_err(|e| map_reqwest("queue.delete", e))?;
        check("queue.delete", resp).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_parsed() {
        assert!(validate_endpoint("http://127.0.0.1:10000/devstoreaccount1", true).is_ok());
        assert!(validate_endpoint("http://127.0.0.1:4577@evil.example/x", true).is_err());
        assert!(validate_endpoint("http://evil.example:10000/a", true).is_err());
        assert!(validate_endpoint("http://169.254.169.254:80/", true).is_err());
        assert!(validate_endpoint("http://acct.blob.core.windows.net", false).is_err());
        assert!(validate_endpoint("https://acct.blob.core.windows.net", false).is_ok());
        assert!(validate_endpoint("https://acct.blob.core.windows.net/?sig=x", false).is_err());
    }

    #[test]
    fn emulator_auth_refused_for_cloud_endpoints() {
        assert!(BlobStore::new("https://acct.blob.core.windows.net", Auth::EmulatorNone).is_err());
        assert!(KeyVaultSecrets::new("https://v.vault.azure.net", Auth::AccountSas("sv=x".into())).is_err());
    }

    #[test]
    fn xml_helpers() {
        let x = "<EnumerationResults><Blobs><Blob><Name>a&amp;b</Name><Properties><Content-Length>3</Content-Length></Properties></Blob><Blob><Name>c</Name></Blob></Blobs><NextMarker /></EnumerationResults>";
        let blobs = xml_all(x, "Blob");
        assert_eq!(blobs.len(), 2);
        assert_eq!(xml_one(blobs[0], "Name").as_deref(), Some("a&b"));
        assert_eq!(xml_one(blobs[0], "Content-Length").as_deref(), Some("3"));
        assert_eq!(xml_one(x, "NextMarker"), None);
    }

    #[test]
    fn sas_is_well_formed_and_deterministic_shape() {
        let key = B64.encode([7u8; 64]);
        let sas = account_sas("axiomci", &key, "bq", Duration::from_secs(600)).unwrap_or_default();
        assert!(sas.starts_with("sv=2020-08-04&ss=bq&srt=sco&sp=rwdlacup&se="));
        assert!(sas.contains("&sig="));
        assert!(account_sas("a", "not base64!", "b", Duration::from_secs(1)).is_err());
    }

    #[test]
    fn names_validated() {
        assert!(validate_queue_name("axiom-contract-abc").is_ok());
        assert!(validate_queue_name("Bad").is_err());
        assert!(validate_kv_name("axiom-contract-1").is_ok());
        assert!(validate_kv_name("a_b").is_err());
        assert_eq!(version_of("https://v/secrets/n/abc123").as_deref(), Some("abc123"));
    }
}
