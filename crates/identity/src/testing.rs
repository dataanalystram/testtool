//! Ephemeral test issuer: a fresh ES256 key per instance, shaped like Keycloak access tokens.
//! Only compiled with the `test-support` feature.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

#[derive(Debug)]
pub struct TestIssuer {
    pub issuer: String,
    pub audience: String,
    pub kid: String,
    encoding: EncodingKey,
    jwks: JwkSet,
}

impl TestIssuer {
    pub fn new(issuer: &str, audience: &str) -> Self {
        let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("generate P-256 key");
        let pkcs8 = kp.to_pkcs8v1().expect("pkcs8");
        let point = kp.public_key().as_ref().to_vec(); // 0x04 || X || Y
        let kid = format!("test-{}", uuid::Uuid::new_v4().simple());
        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            }]
        }))
        .expect("jwks");
        Self { issuer: issuer.into(), audience: audience.into(), kid, encoding: EncodingKey::from_ec_der(pkcs8.as_ref()), jwks }
    }

    pub fn jwks(&self) -> JwkSet {
        self.jwks.clone()
    }

    /// Standard Keycloak-like access-token claims, valid for 5 minutes.
    pub fn claims(&self, sub: &str, tenant: &str, roles: &[&str]) -> Value {
        let now = now();
        json!({
            "iss": self.issuer, "aud": self.audience, "sub": sub, "typ": "Bearer",
            "exp": now + 300, "iat": now, "nbf": now - 5, "azp": "axiom-web",
            "sid": format!("sid-{sub}"), "jti": uuid::Uuid::new_v4().to_string(),
            "axiom_tenant": tenant, "amr": ["pwd", "otp"],
            "realm_access": { "roles": roles },
        })
    }

    pub fn sign(&self, claims: &Value) -> String {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(self.kid.clone());
        encode(&h, claims, &self.encoding).expect("sign")
    }

    pub fn sign_with_header(&self, header: Header, claims: &Value) -> String {
        encode(&header, claims, &self.encoding).expect("sign")
    }

    pub fn token(&self, sub: &str, tenant: &str, roles: &[&str]) -> String {
        self.sign(&self.claims(sub, tenant, roles))
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// Build an unsigned `alg: none` token by hand (jsonwebtoken refuses to create one).
pub fn alg_none_token(claims: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    format!("{h}.{p}.")
}
