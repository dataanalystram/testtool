//! PostgreSQL source connector (read-only).
//!
//! * Runs every statement inside `START TRANSACTION READ ONLY` with a statement timeout, and
//!   refuses to start when the login is a superuser, has `BYPASSRLS` or `REPLICATION`
//!   (<https://www.postgresql.org/docs/18/view-pg-roles.html>), or holds
//!   INSERT/UPDATE/DELETE/TRUNCATE on any table in the configured schemas (the source login
//!   must be a read-only role). The privilege check covers the configured schemas only; writes
//!   elsewhere are still impossible because every statement runs in a read-only transaction.
//!   <https://www.postgresql.org/docs/18/sql-set-transaction.html>,
//!   <https://www.postgresql.org/docs/18/functions-info.html> (`has_table_privilege`).
//! * Tables, views and columns are discovered from `information_schema.tables` /
//!   `information_schema.columns`, which list what the login may access.
//!   <https://www.postgresql.org/docs/18/infoschema-tables.html>,
//!   <https://www.postgresql.org/docs/18/infoschema-columns.html>.
//!   Primary and foreign keys come from `pg_catalog` (`pg_index`, `pg_constraint`), because the
//!   `information_schema` constraint views hide constraints of tables on which the login only
//!   has SELECT. <https://www.postgresql.org/docs/18/infoschema-table-constraints.html>,
//!   <https://www.postgresql.org/docs/18/catalog-pg-constraint.html>
//! * Reads use keyset pagination over (cursor column, primary key) with typed row comparison,
//!   never OFFSET. An optional per-table cursor column (monotonic integer or timestamp, NOT
//!   NULL) gives incremental sync. <https://www.postgresql.org/docs/18/functions-comparisons.html#ROW-WISE-COMPARISON>

use std::collections::HashMap;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::pagination::{Page, PageToken};
use axiom_connector_sdk::schema::{Cardinality, ObjectKind, ObjectSchema, Relationship};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::common::field;

#[derive(Debug, Clone)]
pub struct PgSourceConfig {
    /// Schemas whose tables and views are exposed (default `public`).
    pub schemas: Vec<String>,
    /// Incremental cursor column per object (`schema.table` → column).
    pub cursors: HashMap<String, String>,
    pub statement_timeout_ms: u32,
}

impl Default for PgSourceConfig {
    fn default() -> Self {
        Self { schemas: vec!["public".into()], cursors: HashMap::new(), statement_timeout_ms: 60_000 }
    }
}

#[derive(Debug, Clone)]
struct KeyCol {
    name: String,
    sql_type: String,
}

#[derive(Debug)]
pub struct PostgresConnector {
    pool: PgPool,
    manifest: ConnectorManifest,
    cfg: PgSourceConfig,
}

/// Quote an identifier for SQL (`"` doubled).
pub fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// `format_type()` output used in casts; catalog-derived, still checked.
fn safe_type(t: &str) -> Result<&str, ConnectorError> {
    let ok =
        !t.is_empty() && t.len() <= 128 && t.chars().all(|c| c.is_ascii_alphanumeric() || " _.,()[]\"".contains(c)) && !t.contains("--");
    if ok { Ok(t) } else { Err(ConnectorError::Source(format!("unsupported key type {t:?}"))) }
}

fn src(e: sqlx::Error) -> ConnectorError {
    // Database errors carry no credentials; keep the message short.
    let msg: String = e.to_string().chars().take(300).collect();
    ConnectorError::Source(msg)
}

impl PostgresConnector {
    /// `pool` must log in as the dedicated read-only source role.
    pub async fn connect(pool: PgPool, cfg: PgSourceConfig) -> Result<Self, ConnectorError> {
        if cfg.schemas.is_empty() {
            return Err(ConnectorError::Config("at least one schema is required".into()));
        }
        let me = Self { pool, manifest: crate::manifests::load(crate::manifests::POSTGRES)?, cfg };
        let mut tx = me.read_tx().await?;
        let (superuser, bypassrls, replication): (bool, bool, bool) =
            sqlx::query_as("SELECT rolsuper, rolbypassrls, rolreplication FROM pg_roles WHERE rolname = current_user")
                .fetch_one(&mut *tx)
                .await
                .map_err(src)?;
        if superuser {
            return Err(ConnectorError::Config("source login is a superuser; use a dedicated read-only role".into()));
        }
        if bypassrls || replication {
            return Err(ConnectorError::Config(
                "source login has BYPASSRLS or REPLICATION; use a dedicated read-only role without them".into(),
            ));
        }
        let writable: Vec<String> = sqlx::query_scalar(
            "SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = ANY($1) AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
               AND (has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE')
                    OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE'))
             ORDER BY 1 LIMIT 5",
        )
        .bind(&me.cfg.schemas)
        .fetch_all(&mut *tx)
        .await
        .map_err(src)?;
        tx.rollback().await.map_err(src)?;
        if !writable.is_empty() {
            return Err(ConnectorError::Config(format!("source login can write to {writable:?}; grant SELECT only")));
        }
        Ok(me)
    }

    async fn read_tx(&self) -> Result<Transaction<'static, Postgres>, ConnectorError> {
        let mut tx = self.pool.begin().await.map_err(src)?;
        sqlx::query("SET TRANSACTION READ ONLY").execute(&mut *tx).await.map_err(src)?;
        sqlx::query(sqlx::AssertSqlSafe(format!("SET LOCAL statement_timeout = {}", self.cfg.statement_timeout_ms)))
            .execute(&mut *tx)
            .await
            .map_err(src)?;
        Ok(tx)
    }

    /// `schema.table` split, restricted to the configured schemas.
    fn split<'a>(&self, object: &'a str) -> Result<(&'a str, &'a str), ConnectorError> {
        let (s, t) = object.split_once('.').ok_or_else(|| ConnectorError::Config(format!("object must be schema.table: {object:?}")))?;
        if !self.cfg.schemas.iter().any(|x| x == s) || t.is_empty() {
            return Err(ConnectorError::Config(format!("{object:?} is outside the configured schemas")));
        }
        Ok((s, t))
    }

    async fn key_columns(&self, tx: &mut Transaction<'static, Postgres>, schema: &str, table: &str) -> Result<Vec<KeyCol>, ConnectorError> {
        let rows = sqlx::query(
            "SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS typ
             FROM pg_index i
             JOIN pg_class c ON c.oid = i.indrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
             JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
             WHERE i.indisprimary AND n.nspname = $1 AND c.relname = $2
             ORDER BY k.ord",
        )
        .bind(schema)
        .bind(table)
        .fetch_all(&mut **tx)
        .await
        .map_err(src)?;
        rows.iter().map(|r| Ok(KeyCol { name: r.try_get("name").map_err(src)?, sql_type: r.try_get("typ").map_err(src)? })).collect()
    }

    async fn column(
        &self,
        tx: &mut Transaction<'static, Postgres>,
        schema: &str,
        table: &str,
        col: &str,
    ) -> Result<(KeyCol, bool), ConnectorError> {
        let r = sqlx::query(
            "SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS typ, a.attnotnull AS notnull
             FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = $2 AND a.attname = $3 AND a.attnum > 0 AND NOT a.attisdropped",
        )
        .bind(schema)
        .bind(table)
        .bind(col)
        .fetch_optional(&mut **tx)
        .await
        .map_err(src)?
        .ok_or_else(|| ConnectorError::Config(format!("cursor column {col:?} not found")))?;
        Ok((KeyCol { name: r.try_get("name").map_err(src)?, sql_type: r.try_get("typ").map_err(src)? }, r.try_get("notnull").map_err(src)?))
    }
}

fn is_integer_type(t: &str) -> bool {
    matches!(t, "smallint" | "integer" | "bigint")
}

#[async_trait]
impl Connector for PostgresConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        let mut tx = self.read_tx().await?;
        let rows = sqlx::query(
            "SELECT table_schema::text AS s, table_name::text AS t, table_type::text AS k FROM information_schema.tables
             WHERE table_schema = ANY($1) AND table_type IN ('BASE TABLE', 'VIEW') ORDER BY 1, 2",
        )
        .bind(&self.cfg.schemas)
        .fetch_all(&mut *tx)
        .await
        .map_err(src)?;
        tx.rollback().await.map_err(src)?;
        rows.iter()
            .map(|r| {
                let s: String = r.try_get("s").map_err(src)?;
                let t: String = r.try_get("t").map_err(src)?;
                let k: String = r.try_get("k").map_err(src)?;
                Ok(ObjectRef { name: format!("{s}.{t}"), label: Some(k.to_lowercase()), kind: ObjectKind::Custom })
            })
            .collect()
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let (schema, table) = self.split(object)?;
        let mut tx = self.read_tx().await?;
        let cols = sqlx::query(
            "SELECT column_name::text AS name, data_type::text AS dt, udt_name::text AS udt, is_nullable::text AS nullable
             FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
        )
        .bind(schema)
        .bind(table)
        .fetch_all(&mut *tx)
        .await
        .map_err(src)?;
        if cols.is_empty() {
            return Err(ConnectorError::Config(format!("{object} not found or not readable")));
        }
        let pk = self.key_columns(&mut tx, schema, table).await?;
        let fks = sqlx::query(
            "SELECT con.conname::text AS name, a.attname::text AS col, fn.nspname::text AS fs, fc.relname::text AS ft
             FROM pg_constraint con
             JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_class fc ON fc.oid = con.confrelid JOIN pg_namespace fn ON fn.oid = fc.relnamespace
             JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
             JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
             WHERE con.contype = 'f' AND n.nspname = $1 AND c.relname = $2 ORDER BY con.conname, k.ord",
        )
        .bind(schema)
        .bind(table)
        .fetch_all(&mut *tx)
        .await
        .map_err(src)?;
        tx.rollback().await.map_err(src)?;

        let mut refs: HashMap<String, Vec<String>> = HashMap::new();
        let mut relationships = Vec::new();
        for r in &fks {
            let col: String = r.try_get("col").map_err(src)?;
            let target = format!("{}.{}", r.try_get::<String, _>("fs").map_err(src)?, r.try_get::<String, _>("ft").map_err(src)?);
            refs.entry(col.clone()).or_default().push(target.clone());
            relationships.push(Relationship {
                name: Some(r.try_get("name").map_err(src)?),
                from_object: object.to_owned(),
                from_field: Some(col),
                to_object: target,
                cardinality: Cardinality::ManyToOne,
            });
        }
        let mut fields = Vec::with_capacity(cols.len());
        for c in &cols {
            let name: String = c.try_get("name").map_err(src)?;
            let dt: String = c.try_get("dt").map_err(src)?;
            let udt: String = c.try_get("udt").map_err(src)?;
            let nullable = c.try_get::<String, _>("nullable").map_err(src)? == "YES";
            let t = if dt == "USER-DEFINED" || dt == "ARRAY" { udt } else { dt };
            let r = refs.remove(&name).unwrap_or_default();
            fields.push(field(&name, None, &t, nullable, false, r));
        }
        Ok(ObjectSchema {
            name: object.to_owned(),
            label: None,
            kind: ObjectKind::Custom,
            primary_key: pk.iter().map(|k| k.name.clone()).collect(),
            cursor_field: self.cfg.cursors.get(object).cloned(),
            fields,
            relationships,
            vendor_metadata: Value::Null,
        })
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let (schema, table) = self.split(&req.object)?;
        let mut tx = self.read_tx().await?;
        let pk = self.key_columns(&mut tx, schema, table).await?;
        if pk.is_empty() {
            return Err(ConnectorError::Unsupported(format!("{} has no primary key; keyset reads need one", req.object)));
        }
        let cursor = match self.cfg.cursors.get(&req.object) {
            Some(c) => {
                let (col, notnull) = self.column(&mut tx, schema, table, c).await?;
                if !notnull {
                    return Err(ConnectorError::Config(format!("cursor column {c} must be NOT NULL")));
                }
                Some(col)
            }
            None => None,
        };
        let mut order: Vec<KeyCol> = cursor.iter().cloned().collect();
        order.extend(pk.iter().filter(|k| cursor.as_ref().is_none_or(|c| c.name != k.name)).cloned());

        let tbl = format!("{}.{}", quote_ident(schema), quote_ident(table));
        let cols: Vec<String> = order.iter().map(|k| format!("t.{}", quote_ident(&k.name))).collect();
        let key_text: Vec<String> = order.iter().enumerate().map(|(i, k)| format!("(t.{})::text AS k{i}", quote_ident(&k.name))).collect();
        let mut sql = format!("SELECT to_jsonb(t) AS doc, {} FROM {tbl} t WHERE true", key_text.join(", "));
        let mut binds: Vec<String> = Vec::new();
        if let (Some(c), Some(w)) = (&cursor, &req.watermark) {
            let v = match w {
                Watermark::Integer(i) => i.to_string(),
                Watermark::Token(s) => s.clone(),
                Watermark::Timestamp(t) => t.to_rfc3339(),
            };
            binds.push(v);
            sql.push_str(&format!(" AND t.{} >= ${}::{}", quote_ident(&c.name), binds.len(), safe_type(&c.sql_type)?));
        }
        if let Some(tok) = &req.page {
            let PageToken::Cursor(s) = tok else { return Err(ConnectorError::Pagination(format!("unexpected page token {tok:?}"))) };
            let last: Vec<String> = serde_json::from_str(s).map_err(|_| ConnectorError::Pagination("bad keyset token".into()))?;
            if last.len() != order.len() {
                return Err(ConnectorError::Pagination("keyset token does not match the key".into()));
            }
            let mut params = Vec::new();
            for (k, v) in order.iter().zip(last) {
                binds.push(v);
                params.push(format!("${}::{}", binds.len(), safe_type(&k.sql_type)?));
            }
            sql.push_str(&format!(" AND ({}) > ({})", cols.join(", "), params.join(", ")));
        }
        let limit = req.page_size.clamp(1, 10_000);
        sql.push_str(&format!(" ORDER BY {} LIMIT {limit}", cols.join(", ")));
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for b in &binds {
            q = q.bind(b);
        }
        let rows = q.fetch_all(&mut *tx).await.map_err(src)?;
        tx.rollback().await.map_err(src)?;

        let mut items = Vec::with_capacity(rows.len());
        let mut last_keys: Option<Vec<String>> = None;
        let pk_start = usize::from(cursor.is_some());
        for r in &rows {
            let doc: Value = r.try_get("doc").map_err(src)?;
            let keys: Vec<String> =
                (0..order.len()).map(|i| r.try_get::<String, _>(format!("k{i}").as_str()).map_err(src)).collect::<Result<_, _>>()?;
            let pk_vals = &keys[pk_start..];
            let id = if pk_vals.len() == 1 { pk_vals[0].clone() } else { json!(pk_vals).to_string() };
            let watermark = cursor.as_ref().map(|c| {
                if is_integer_type(&c.sql_type) {
                    keys[0].parse::<i64>().map(Watermark::Integer).unwrap_or_else(|_| Watermark::Token(keys[0].clone()))
                } else {
                    Watermark::Token(keys[0].clone())
                }
            });
            items.push(Record { object: req.object.clone(), id, fields: doc, modified_at: None, watermark, deleted: false });
            last_keys = Some(keys);
        }
        let next = if rows.len() as u32 == limit { last_keys.map(|k| PageToken::Cursor(json!(k).to_string())) } else { None };
        Ok(Page { items, next })
    }

    async fn count(&self, object: &str) -> Result<Option<u64>, ConnectorError> {
        let (schema, table) = self.split(object)?;
        let mut tx = self.read_tx().await?;
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {}.{}", quote_ident(schema), quote_ident(table))))
                .fetch_one(&mut *tx)
                .await
                .map_err(src)?;
        tx.rollback().await.map_err(src)?;
        Ok(u64::try_from(n).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_quoted_and_types_checked() {
        assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
        assert!(safe_type("timestamp with time zone").is_ok());
        assert!(safe_type("character varying(20)").is_ok());
        assert!(safe_type("int; DROP TABLE x").is_err());
        assert!(safe_type("int--").is_err());
    }
}
