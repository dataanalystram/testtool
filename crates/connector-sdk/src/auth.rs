//! Authentication.
//!
//! Configuration names secrets; it never contains them. Values are fetched from the tenant's
//! [`SecretProvider`] (AWS Secrets Manager / GCP Secret Manager / Azure Key Vault / local) at
//! the moment they are needed, held in memory only, and redacted from `Debug`.
//!
//! Token exchanges use the connection's [`GuardedClient`]: the `token_url` must pass the egress
//! policy (https outside local profiles, no internal / metadata destinations, checked again at
//! connect time) and redirects are never followed, so client secrets cannot be sent elsewhere.
//!
//! Supported methods and the vendor documents they follow:
//! * API key header: Gainsight `Accesskey` header,
//!   <https://support.gainsight.com/docs/company-api-documentation> ("Authentication").
//! * HTTP Basic with the key as user and an empty password: Skilljar,
//!   <https://support.gainsight.com/Skilljar/Develop_and_Customize/API/Getting_started_with_the_Skilljar_API>.
//! * Bearer token: HubSpot private-app / OAuth access tokens,
//!   <https://developers.hubspot.com/docs/apps/developer-platform/build-apps/authentication/overview>.
//! * OAuth 2.0 client credentials (RFC 6749 §4.4): Salesforce client credentials flow,
//!   <https://help.salesforce.com/s/articleView?id=sf.connected_app_client_credentials_setup.htm&type=5>.
//! * OAuth 2.0 JWT bearer (RFC 7523 §2.1): Salesforce JWT bearer flow,
//!   <https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_jwt_flow.htm&type=5>.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axiom_contracts::cloud::SecretProvider;
use reqwest::RequestBuilder;
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::ConnectorError;
use crate::egress::GuardedClient;

/// A secret held in memory. `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(SecretString)
    }
}

/// How a connection authenticates. Every `*_secret` field is a secret **name** in the
/// tenant's secret store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthConfig {
    /// Local sources (files) and test servers.
    None,
    ApiKeyHeader {
        header: String,
        secret: String,
    },
    Basic {
        username_secret: String,
        password_secret: Option<String>,
    },
    Bearer {
        token_secret: String,
    },
    Oauth2ClientCredentials {
        token_url: String,
        client_id_secret: String,
        client_secret_secret: String,
        scope: Option<String>,
    },
    Oauth2JwtBearer {
        token_url: String,
        /// `iss`: the connected app's consumer key (not a secret).
        client_id: String,
        /// `sub`: the integration user.
        subject: String,
        /// `aud`: e.g. `https://login.salesforce.com`.
        audience: String,
        private_key_secret: String,
    },
}

/// Claims for an RFC 7523 assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
}

/// Signs JWT bearer assertions. Production uses [`Rs256Signer`] (Salesforce requires RS256).
pub trait JwtSigner: Send + Sync + fmt::Debug {
    fn sign(&self, claims: &JwtClaims, key: &[u8]) -> Result<String, ConnectorError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Rs256Signer;

impl JwtSigner for Rs256Signer {
    fn sign(&self, claims: &JwtClaims, key: &[u8]) -> Result<String, ConnectorError> {
        let key =
            jsonwebtoken::EncodingKey::from_rsa_pem(key).map_err(|_| ConnectorError::Auth("private key is not a valid RSA PEM".into()))?;
        jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), claims, &key)
            .map_err(|e| ConnectorError::Auth(format!("could not sign assertion: {e}")))
    }
}

/// HS256 signer for fixture tests only (a test cannot hold an RSA private key without tripping
/// secret scanners). Never valid against Salesforce.
#[cfg(any(test, feature = "test-impls"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct Hs256TestSigner;

#[cfg(any(test, feature = "test-impls"))]
impl JwtSigner for Hs256TestSigner {
    fn sign(&self, claims: &JwtClaims, key: &[u8]) -> Result<String, ConnectorError> {
        let key = jsonwebtoken::EncodingKey::from_secret(key).map_err(|e| ConnectorError::Auth(e.to_string()))?;
        jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256), claims, &key)
            .map_err(|e| ConnectorError::Auth(e.to_string()))
    }
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: SecretString,
    instance_url: Option<String>,
    expires_at: Instant,
}

/// Token endpoint answer. `access_token` is a [`SecretString`], so `Debug` never prints it.
#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: SecretString,
    #[serde(default)]
    instance_url: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Resolves credentials and decorates requests.
pub struct Authenticator {
    config: AuthConfig,
    secrets: Arc<dyn SecretProvider>,
    http: GuardedClient,
    signer: Arc<dyn JwtSigner>,
    cache: Mutex<Option<CachedToken>>,
    /// Lifetime assumed when a token endpoint omits `expires_in` (Salesforce does).
    default_token_ttl: Duration,
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator")
            .field("config", &self.config)
            .field("secrets", &self.secrets.provider_name())
            .field("signer", &self.signer)
            .finish_non_exhaustive()
    }
}

impl Authenticator {
    /// `http` is the connection's egress-guarded client (no redirects, guarded resolver).
    pub fn new(config: AuthConfig, secrets: Arc<dyn SecretProvider>, http: GuardedClient) -> Self {
        Self {
            config,
            secrets,
            http,
            signer: Arc::new(Rs256Signer),
            cache: Mutex::new(None),
            default_token_ttl: Duration::from_secs(10 * 60),
        }
    }

    pub fn with_signer(mut self, signer: Arc<dyn JwtSigner>) -> Self {
        self.signer = signer;
        self
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    async fn secret(&self, name: &str) -> Result<SecretString, ConnectorError> {
        let v = self.secrets.get_secret(name).await?;
        let s = std::str::from_utf8(v.expose()).map_err(|_| ConnectorError::Secret(format!("secret {name} is not UTF-8")))?;
        Ok(SecretString::new(s.trim_end_matches(['\r', '\n'])))
    }

    /// Add credentials to `rb`.
    pub async fn apply(&self, rb: RequestBuilder) -> Result<RequestBuilder, ConnectorError> {
        match &self.config {
            AuthConfig::None => Ok(rb),
            AuthConfig::ApiKeyHeader { header, secret } => {
                let name = HeaderName::from_bytes(header.as_bytes())
                    .map_err(|_| ConnectorError::Config(format!("invalid header name {header}")))?;
                let mut value = HeaderValue::from_str(self.secret(secret).await?.expose())
                    .map_err(|_| ConnectorError::Secret(format!("secret {secret} is not a valid header value")))?;
                value.set_sensitive(true);
                Ok(rb.header(name, value))
            }
            AuthConfig::Basic { username_secret, password_secret } => {
                let user = self.secret(username_secret).await?;
                let pass = match password_secret {
                    Some(p) => self.secret(p).await?,
                    None => SecretString::new(""),
                };
                Ok(rb.basic_auth(user.expose(), Some(pass.expose())))
            }
            AuthConfig::Bearer { token_secret } => Ok(rb.bearer_auth(self.secret(token_secret).await?.expose())),
            AuthConfig::Oauth2ClientCredentials { .. } | AuthConfig::Oauth2JwtBearer { .. } => {
                let tok = self.access_token().await?;
                Ok(rb.bearer_auth(tok.token.expose()))
            }
        }
    }

    /// Instance URL returned by the token endpoint (Salesforce), if any.
    pub async fn instance_url(&self) -> Result<Option<String>, ConnectorError> {
        match &self.config {
            AuthConfig::Oauth2ClientCredentials { .. } | AuthConfig::Oauth2JwtBearer { .. } => Ok(self.access_token().await?.instance_url),
            _ => Ok(None),
        }
    }

    /// Drop a cached token after the vendor answered 401.
    pub async fn invalidate(&self) {
        *self.cache.lock().await = None;
    }

    /// Whether a 401 can be fixed by fetching a new token.
    pub fn refreshable(&self) -> bool {
        matches!(self.config, AuthConfig::Oauth2ClientCredentials { .. } | AuthConfig::Oauth2JwtBearer { .. })
    }

    async fn access_token(&self) -> Result<CachedToken, ConnectorError> {
        let mut cache = self.cache.lock().await;
        // Refresh 30 s early so a token never expires mid-request.
        if let Some(t) = cache.as_ref()
            && Instant::now() + Duration::from_secs(30) < t.expires_at
        {
            return Ok(t.clone());
        }
        let fresh = self.fetch_token().await?;
        *cache = Some(fresh.clone());
        Ok(fresh)
    }

    async fn fetch_token(&self) -> Result<CachedToken, ConnectorError> {
        let (token_url, form) = match &self.config {
            AuthConfig::Oauth2ClientCredentials { token_url, client_id_secret, client_secret_secret, scope } => {
                let id = self.secret(client_id_secret).await?;
                let secret = self.secret(client_secret_secret).await?;
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                ser.append_pair("grant_type", "client_credentials")
                    .append_pair("client_id", id.expose())
                    .append_pair("client_secret", secret.expose());
                if let Some(s) = scope {
                    ser.append_pair("scope", s);
                }
                (token_url, SecretString::new(ser.finish()))
            }
            AuthConfig::Oauth2JwtBearer { token_url, client_id, subject, audience, private_key_secret } => {
                let key = self.secret(private_key_secret).await?;
                let claims = JwtClaims {
                    iss: client_id.clone(),
                    sub: subject.clone(),
                    aud: audience.clone(),
                    // Salesforce: the assertion must expire within three minutes.
                    exp: chrono::Utc::now().timestamp() + 180,
                };
                let assertion = self.signer.sign(&claims, key.expose().as_bytes())?;
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                    .append_pair("assertion", &assertion)
                    .finish();
                (token_url, SecretString::new(body))
            }
            _ => return Err(ConnectorError::Config("token exchange requested for a non-OAuth connection".into())),
        };
        let url = url::Url::parse(token_url).map_err(|_| ConnectorError::Config("token_url is not a valid URL".into()))?;
        // Egress policy: scheme, host and IP literal now; resolved addresses at connect time.
        let resp = self
            .http
            .request(reqwest::Method::POST, &url)?
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form.expose().to_owned())
            .send()
            .await
            .map_err(ConnectorError::from)?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            // Token endpoint bodies may echo client ids; report only the status.
            return Err(ConnectorError::Auth(format!("token endpoint returned status {status}")));
        }
        let tr: TokenResponse = resp.json().await.map_err(|_| ConnectorError::Auth("token endpoint returned an unreadable body".into()))?;
        let ttl = tr.expires_in.map(Duration::from_secs).unwrap_or(self.default_token_ttl);
        Ok(CachedToken { token: tr.access_token, instance_url: tr.instance_url, expires_at: Instant::now() + ttl })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_debug_is_redacted() {
        let s = SecretString::new("sk-live-very-secret");
        assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
    }

    #[test]
    fn config_holds_names_not_values_and_rejects_unknown_fields() {
        let c: AuthConfig = serde_json::from_value(
            serde_json::json!({"method": "api_key_header", "header": "Accesskey", "secret": "tenants/t1/gainsight/accesskey"}),
        )
        .unwrap();
        assert_eq!(c, AuthConfig::ApiKeyHeader { header: "Accesskey".into(), secret: "tenants/t1/gainsight/accesskey".into() });
        let bad =
            serde_json::from_value::<AuthConfig>(serde_json::json!({"method": "bearer", "token_secret": "n", "token": "inline-secret"}));
        assert!(bad.is_err(), "inline secret values must be rejected");
    }

    #[test]
    fn token_response_debug_never_prints_the_token() {
        // Built at runtime so secret scanners see no token-shaped literal.
        let fake = ["fixture", "token", "value"].join("-");
        let tr: TokenResponse = serde_json::from_value(serde_json::json!({"access_token": fake, "expires_in": 60})).unwrap();
        let dbg = format!("{tr:?}");
        assert!(!dbg.contains(&fake), "{dbg}");
        assert!(dbg.contains("<redacted>"));
        assert_eq!(tr.access_token.expose(), fake);
    }

    #[test]
    fn rs256_signer_rejects_non_pem() {
        let c = JwtClaims { iss: "i".into(), sub: "s".into(), aud: "a".into(), exp: 1 };
        assert!(matches!(Rs256Signer.sign(&c, b"not a key"), Err(ConnectorError::Auth(_))));
    }
}
