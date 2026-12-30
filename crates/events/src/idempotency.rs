//! Request idempotency keys (Stripe-style semantics).
//!
//! `begin` is called inside the business transaction. Concurrent duplicates block on the
//! primary key until the first transaction finishes, then observe its stored response.

use sha2::{Digest, Sha256};

use axiom_tenancy::TenantTx;

use crate::EventError;

#[derive(Debug, Clone, PartialEq)]
pub enum Begin {
    /// First time this key is seen: perform the operation, then call [`complete`].
    Started,
    /// Same key and same request: return the stored response, do not repeat the operation.
    Replay { status: i32, body: serde_json::Value },
    /// Same key, different request body: reject (HTTP 422).
    Mismatch,
    /// A previous attempt with this key did not finish (crashed before commit would roll the
    /// row back, so this indicates an in-flight request in another transaction).
    InProgress,
}

pub fn request_hash(method: &str, path: &str, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(method.as_bytes());
    h.update([0]);
    h.update(path.as_bytes());
    h.update([0]);
    h.update(body);
    h.finalize().into()
}

pub async fn begin(tx: &mut TenantTx, scope: &str, key: &str, hash: &[u8; 32]) -> Result<Begin, EventError> {
    let inserted = sqlx::query(
        "INSERT INTO axiom.idempotency_keys (scope, key, request_hash) VALUES ($1, $2, $3) ON CONFLICT (tenant_id, scope, key) DO NOTHING",
    )
    .bind(scope)
    .bind(key)
    .bind(hash.as_slice())
    .execute(tx.conn())
    .await?;
    if inserted.rows_affected() == 1 {
        return Ok(Begin::Started);
    }
    let row: (Vec<u8>, String, Option<i32>, Option<serde_json::Value>) = sqlx::query_as(
        "SELECT request_hash, status, response_status, response_body FROM axiom.idempotency_keys WHERE scope = $1 AND key = $2 FOR UPDATE",
    )
    .bind(scope)
    .bind(key)
    .fetch_one(tx.conn())
    .await?;
    if row.0.as_slice() != hash.as_slice() {
        return Ok(Begin::Mismatch);
    }
    match (row.1.as_str(), row.2, row.3) {
        ("completed", Some(status), Some(body)) => Ok(Begin::Replay { status, body }),
        _ => Ok(Begin::InProgress),
    }
}

pub async fn complete(tx: &mut TenantTx, scope: &str, key: &str, status: i32, body: &serde_json::Value) -> Result<(), EventError> {
    sqlx::query("UPDATE axiom.idempotency_keys SET status = 'completed', response_status = $3, response_body = $4 WHERE scope = $1 AND key = $2")
        .bind(scope)
        .bind(key)
        .bind(status)
        .bind(body)
        .execute(tx.conn())
        .await?;
    Ok(())
}
