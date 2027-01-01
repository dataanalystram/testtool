//! Home feed tags and notes (M14, frontend API add-on; migration 20270116000001). Tags and notes
//! annotate a feed item the caller can already see; they never widen access to the item.
//!
//! Every route follows the outcomes conventions (`outcomes.rs`): a tenant header naming another
//! tenant is refused (403 + deny audit); authorisation is central (bound single-use permit, deny
//! audit on refusal); the work runs in the caller's tenant-bound transaction with the principal
//! bound (`begin_as`), so RLS and the author triggers check the bound principal; an item the caller
//! cannot see is answered exactly like a missing item (404); an allow audit event is appended in the
//! same transaction.
//!
//! Marking-aware reads, in layers:
//! 1. an annotation is returned only for an item in the caller's own feed right now (the feed is
//!    computed with the caller's security context, markings included);
//! 2. each row stores the item's markings at write time and is returned only to a reader holding
//!    every one of them (so a later change to the feed rules cannot expose an older annotation);
//! 3. a `private` note is readable only by its author (restrictive RLS policy);
//! 4. an @-mention the reader cannot see (not among the links of the items in their own feed) is
//!    redacted for readers other than the author: its label is replaced in the body and its target
//!    is withheld.
//!
//! Authorisation borrows existing grants until the security owner adds an annotation resource type:
//! reading annotations, tagging and private notes need `list entity` (like feed done / remind);
//! a tenant-visible note also needs `create entity`.
//!
//! Contract types mirror `FeedTag` / `FeedNote` from contracts 0.3.0 (branch `int2/housekeeping`,
//! not merged yet) in [`contract_shim`]; swap to `axiom_contracts::feed` when it merges.

use std::collections::{BTreeMap, BTreeSet};

use axiom_identity::Principal;
use axiom_outcomes::feed::FeedItem;
use axiom_outcomes_store_pg::feed;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::outcomes::{Q, allow, audit_and_commit, begin, check, day, guard, not_found, parse, require_read, require_write, sec_for};
use crate::{ApiError, AppState, Authenticated, RequestId};

const BODY_LIMIT: usize = 16 * 1024;
/// Most tags one principal may put on one item.
pub const MAX_TAGS_PER_ITEM: i64 = 20;
/// Most @-mentions in one note.
pub const MAX_MENTIONS: usize = 20;
/// Replacement for the label of a mention the reader may not see.
pub const RESTRICTED_LABEL: &str = "restricted item";

/// Local mirror of contracts 0.3.0 `crates/contracts/src/feed.rs` (same names and fields).
pub mod contract_shim {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Serialize};
    use uuid::Uuid;

    /// Maximum note body length in characters.
    pub const FEED_NOTE_MAX_CHARS: usize = 4000;

    /// The feed item an annotation is attached to.
    #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
    pub struct FeedItemRef {
        pub kind: String,
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FeedTag {
        pub tenant_id: Uuid,
        pub item: FeedItemRef,
        pub tag: String,
        pub tagged_by: String,
        pub tagged_at: DateTime<Utc>,
    }

    /// `true` when `tag` matches `^[a-z0-9][a-z0-9_-]{0,63}$`.
    pub fn is_valid_tag(tag: &str) -> bool {
        let b = tag.as_bytes();
        match b.first() {
            Some(c) if b.len() <= 64 && (c.is_ascii_lowercase() || c.is_ascii_digit()) => {
                b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
            }
            _ => false,
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum NoteVisibility {
        /// Only the author.
        Private,
        /// Everyone in the tenant who can see the item.
        Tenant,
    }

    impl NoteVisibility {
        pub fn as_str(self) -> &'static str {
            match self {
                NoteVisibility::Private => "private",
                NoteVisibility::Tenant => "tenant",
            }
        }
        pub fn parse(s: &str) -> Option<Self> {
            match s {
                "private" => Some(NoteVisibility::Private),
                "tenant" => Some(NoteVisibility::Tenant),
                _ => None,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FeedNote {
        pub id: Uuid,
        pub tenant_id: Uuid,
        pub item: FeedItemRef,
        pub body: String,
        pub visibility: NoteVisibility,
        pub author: String,
        pub created_at: DateTime<Utc>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub updated_at: Option<DateTime<Utc>>,
    }

    /// Body rule from the contract: not blank, at most [`FEED_NOTE_MAX_CHARS`] characters.
    pub fn validate_body(body: &str) -> Result<(), String> {
        let n = body.chars().count();
        if n == 0 || body.trim().is_empty() {
            return Err("note body must not be empty".into());
        }
        if n > FEED_NOTE_MAX_CHARS {
            return Err(format!("note body exceeds {FEED_NOTE_MAX_CHARS} characters"));
        }
        Ok(())
    }
}

use contract_shim::{FeedItemRef, FeedNote, FeedTag, NoteVisibility, is_valid_tag, validate_body};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/feed/annotations", get(list_annotations))
        .route("/v1/feed/{id}/tags/{tag}", put(add_tag).delete(remove_tag))
        .route("/v1/feed/{id}/notes", post(add_note))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

/// A stored @-mention: a link the author could see when writing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mention {
    pub kind: String,
    pub id: String,
    pub label: String,
}

/// A mention as a reader receives it: the link, or only the fact that one was withheld.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum MentionView {
    Visible { kind: String, id: String, label: String },
    Restricted { restricted: bool },
}

/// `true` when every marking the row carries is held by the reader.
pub fn markings_cover(reader: &BTreeSet<String>, row: &[String]) -> bool {
    row.iter().all(|m| reader.contains(m))
}

/// Redact, for a reader who is not the author, the mentions whose target the reader cannot see:
/// `@label` is replaced in the body and the target is withheld. The author sees their note as written.
pub fn redact(body: &str, mentions: &[Mention], visible: &BTreeSet<(String, String)>, is_author: bool) -> (String, Vec<MentionView>) {
    let mut out = body.to_string();
    let mut views = Vec::with_capacity(mentions.len());
    // Longest label first, so a label that contains a shorter one is replaced whole.
    let mut hidden: Vec<&Mention> = Vec::new();
    for m in mentions {
        if is_author || visible.contains(&(m.kind.clone(), m.id.clone())) {
            views.push(MentionView::Visible { kind: m.kind.clone(), id: m.id.clone(), label: m.label.clone() });
        } else {
            hidden.push(m);
            views.push(MentionView::Restricted { restricted: true });
        }
    }
    hidden.sort_by_key(|m| std::cmp::Reverse(m.label.chars().count()));
    for m in hidden {
        if !m.label.is_empty() {
            out = out.replace(&format!("@{}", m.label), &format!("@{RESTRICTED_LABEL}"));
        }
    }
    (out, views)
}

fn kind_of(item_id: &str) -> &'static str {
    if item_id.starts_with("out_") { "outcome" } else { "insight" }
}

fn item_ref(item_id: &str) -> FeedItemRef {
    FeedItemRef { kind: kind_of(item_id).into(), id: item_id.into() }
}

fn valid_item_id(s: &str) -> bool {
    let hex = s.strip_prefix("ins_").or_else(|| s.strip_prefix("out_"));
    hex.is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn invalid(rid: &RequestId, field: &str, msg: &str) -> ApiError {
    let issues = json!([{"field": field, "message": msg}]);
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", issues.to_string(), rid)
}

fn db(rid: &RequestId, e: sqlx::Error) -> ApiError {
    ApiError::internal(rid, &e.to_string())
}

/// The caller's feed right now (their security context), as a map by item id.
async fn visible_items(
    st: &AppState,
    p: &Principal,
    rid: &RequestId,
    conn: &mut PgConnection,
    sec: &axiom_ontology::SecurityContext,
    q: &Q,
    what: (&str, Option<String>, &str),
) -> Result<BTreeMap<String, FeedItem>, ApiError> {
    let today = day(rid, q.as_of.as_deref())?;
    let items = check(st, p, rid, what, feed::items(conn, sec, today, Utc::now()).await).await?;
    Ok(items.into_iter().map(|i| (i.id.clone(), i)).collect())
}

fn linkables(items: &BTreeMap<String, FeedItem>) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for it in items.values() {
        for l in &it.links {
            out.insert((l.kind.to_string(), l.id.clone()), l.label.clone());
        }
    }
    out
}

fn markings_vec(it: &FeedItem) -> Vec<String> {
    it.markings.iter().cloned().collect()
}

async fn list_annotations(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "list_annotations").await?;
    let policy = require_read(&st, &p, &rid, "feed_annotation", "list").await?;
    let sec = sec_for(&st, &p);
    let me = sec.subject.id.clone();
    let tenant = p.tenant_id.as_uuid();
    let mut tx = begin(&st, &p, &rid).await?;
    let items = visible_items(&st, &p, &rid, tx.conn(), &sec, &q, ("feed_annotation", None, "list")).await?;
    let ids: Vec<String> = items.keys().cloned().collect();
    let visible_links: BTreeSet<(String, String)> = linkables(&items).into_keys().collect();

    let tag_rows = sqlx::query(
        "SELECT item_id, tag, tagged_by, item_markings, tagged_at FROM axiom.feed_tags
         WHERE item_id = ANY($1) ORDER BY item_id, tagged_at, tag LIMIT 5000",
    )
    .bind(&ids)
    .fetch_all(tx.conn())
    .await
    .map_err(|e| db(&rid, e))?;
    let mut tags = Vec::new();
    for r in &tag_rows {
        let item_id: String = r.try_get("item_id").map_err(|e| db(&rid, e))?;
        let marks: Vec<String> = r.try_get("item_markings").map_err(|e| db(&rid, e))?;
        if !items.contains_key(&item_id) || !markings_cover(&sec.markings, &marks) {
            continue;
        }
        let t = FeedTag {
            tenant_id: tenant,
            item: item_ref(&item_id),
            tag: r.try_get("tag").map_err(|e| db(&rid, e))?,
            tagged_by: r.try_get("tagged_by").map_err(|e| db(&rid, e))?,
            tagged_at: r.try_get("tagged_at").map_err(|e| db(&rid, e))?,
        };
        let by_me = t.tagged_by == me;
        tags.push(json!({"tag": t, "by_me": by_me}));
    }

    let note_rows = sqlx::query(
        "SELECT id, item_id, body, visibility, mentions, item_markings, author, created_at FROM axiom.feed_notes
         WHERE item_id = ANY($1) ORDER BY created_at, id LIMIT 2000",
    )
    .bind(&ids)
    .fetch_all(tx.conn())
    .await
    .map_err(|e| db(&rid, e))?;
    let mut notes = Vec::new();
    for r in &note_rows {
        let item_id: String = r.try_get("item_id").map_err(|e| db(&rid, e))?;
        let marks: Vec<String> = r.try_get("item_markings").map_err(|e| db(&rid, e))?;
        if !items.contains_key(&item_id) || !markings_cover(&sec.markings, &marks) {
            continue;
        }
        let author: String = r.try_get("author").map_err(|e| db(&rid, e))?;
        let vis: String = r.try_get("visibility").map_err(|e| db(&rid, e))?;
        let visibility = NoteVisibility::parse(&vis).ok_or_else(|| ApiError::internal(&rid, "corrupt note visibility"))?;
        let is_author = author == me;
        if visibility == NoteVisibility::Private && !is_author {
            // RLS already hides these rows; never rely on one layer.
            continue;
        }
        let raw: Value = r.try_get("mentions").map_err(|e| db(&rid, e))?;
        let mentions: Vec<Mention> = serde_json::from_value(raw).map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
        let body: String = r.try_get("body").map_err(|e| db(&rid, e))?;
        let (body, mention_views) = redact(&body, &mentions, &visible_links, is_author);
        let n = FeedNote {
            id: r.try_get("id").map_err(|e| db(&rid, e))?,
            tenant_id: tenant,
            item: item_ref(&item_id),
            body,
            visibility,
            author,
            created_at: r.try_get("created_at").map_err(|e| db(&rid, e))?,
            updated_at: None,
        };
        notes.push(json!({"note": n, "by_me": is_author, "mentions": mention_views}));
    }
    audit_and_commit(tx, &rid, allow("feed_annotation", None, "list", policy)).await?;
    Ok(Json(json!({"tags": tags, "notes": notes})))
}

async fn add_tag(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path((id, tag)): Path<(String, String)>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "add_tag").await?;
    let policy = require_read(&st, &p, &rid, "feed_tag", "add").await?;
    if !valid_item_id(&id) {
        return Err(not_found(&rid));
    }
    if !is_valid_tag(&tag) {
        return Err(invalid(&rid, "tag", "must match ^[a-z0-9][a-z0-9_-]{0,63}$"));
    }
    let sec = sec_for(&st, &p);
    let me = sec.subject.id.clone();
    let audit_id = Some(format!("{id}#{tag}"));
    let mut tx = begin(&st, &p, &rid).await?;
    let items = visible_items(&st, &p, &rid, tx.conn(), &sec, &q, ("feed_tag", audit_id.clone(), "add")).await?;
    let item = items.get(&id).ok_or_else(|| not_found(&rid))?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.feed_tags WHERE item_id = $1 AND tagged_by = $2 AND tag <> $3")
        .bind(&id)
        .bind(&me)
        .bind(&tag)
        .fetch_one(tx.conn())
        .await
        .map_err(|e| db(&rid, e))?;
    if count >= MAX_TAGS_PER_ITEM {
        return Err(invalid(&rid, "tag", "at most 20 tags per item"));
    }
    sqlx::query(
        "INSERT INTO axiom.feed_tags (item_id, tag, tagged_by, item_markings) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, item_id, tag, tagged_by) DO NOTHING",
    )
    .bind(&id)
    .bind(&tag)
    .bind(&me)
    .bind(markings_vec(item))
    .execute(tx.conn())
    .await
    .map_err(|e| db(&rid, e))?;
    let tagged_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT tagged_at FROM axiom.feed_tags WHERE item_id = $1 AND tag = $2 AND tagged_by = $3")
            .bind(&id)
            .bind(&tag)
            .bind(&me)
            .fetch_one(tx.conn())
            .await
            .map_err(|e| db(&rid, e))?;
    let t = FeedTag { tenant_id: p.tenant_id.as_uuid(), item: item_ref(&id), tag, tagged_by: me, tagged_at };
    audit_and_commit(tx, &rid, allow("feed_tag", audit_id, "add", policy)).await?;
    Ok(Json(json!({"tag": t, "by_me": true})))
}

async fn remove_tag(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path((id, tag)): Path<(String, String)>,
    Query(q): Query<Q>,
) -> Result<StatusCode, ApiError> {
    guard(&st, &p, &headers, &rid, "remove_tag").await?;
    let policy = require_read(&st, &p, &rid, "feed_tag", "remove").await?;
    if !valid_item_id(&id) || !is_valid_tag(&tag) {
        return Err(not_found(&rid));
    }
    let sec = sec_for(&st, &p);
    let audit_id = Some(format!("{id}#{tag}"));
    let mut tx = begin(&st, &p, &rid).await?;
    let items = visible_items(&st, &p, &rid, tx.conn(), &sec, &q, ("feed_tag", audit_id.clone(), "remove")).await?;
    if !items.contains_key(&id) {
        return Err(not_found(&rid));
    }
    // Only the caller's own tag row (RLS enforces the same).
    let n = sqlx::query("DELETE FROM axiom.feed_tags WHERE item_id = $1 AND tag = $2 AND tagged_by = $3")
        .bind(&id)
        .bind(&tag)
        .bind(&sec.subject.id)
        .execute(tx.conn())
        .await
        .map_err(|e| db(&rid, e))?
        .rows_affected();
    if n == 0 {
        return Err(not_found(&rid));
    }
    audit_and_commit(tx, &rid, allow("feed_tag", audit_id, "remove", policy)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MentionReq {
    kind: String,
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteReq {
    body: String,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    mentions: Vec<MentionReq>,
}

async fn add_note(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<Q>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "add_note").await?;
    let req: NoteReq = parse(&rid, &body)?;
    let visibility = match req.visibility.as_deref() {
        None => NoteVisibility::Private,
        Some(v) => NoteVisibility::parse(v).ok_or_else(|| invalid(&rid, "visibility", "must be private or tenant"))?,
    };
    // A note everyone in the tenant can read is a write for others: `list entity` + `create entity`.
    let policy = match visibility {
        NoteVisibility::Private => require_read(&st, &p, &rid, "feed_note", "create").await?,
        NoteVisibility::Tenant => require_write(&st, &p, &rid, "feed_note", "create").await?,
    };
    if !valid_item_id(&id) {
        return Err(not_found(&rid));
    }
    validate_body(&req.body).map_err(|m| invalid(&rid, "body", &m))?;
    if req.mentions.len() > MAX_MENTIONS {
        return Err(invalid(&rid, "mentions", "at most 20 mentions"));
    }
    let sec = sec_for(&st, &p);
    let me = sec.subject.id.clone();
    let mut tx = begin(&st, &p, &rid).await?;
    let items = visible_items(&st, &p, &rid, tx.conn(), &sec, &q, ("feed_note", Some(id.clone()), "create")).await?;
    let item = items.get(&id).ok_or_else(|| not_found(&rid))?;
    // A mention must be a link the author can see now; its label comes from the server, never the client.
    let links = linkables(&items);
    let mut mentions = Vec::with_capacity(req.mentions.len());
    let mut seen = BTreeSet::new();
    for m in &req.mentions {
        let key = (m.kind.clone(), m.id.clone());
        let label = links.get(&key).ok_or_else(|| invalid(&rid, "mentions", "each mention must be a link you can see in your feed"))?;
        if seen.insert(key) {
            mentions.push(Mention { kind: m.kind.clone(), id: m.id.clone(), label: label.clone() });
        }
    }
    let mentions_json = serde_json::to_value(&mentions).map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let row = sqlx::query(
        "INSERT INTO axiom.feed_notes (item_id, body, visibility, mentions, item_markings, author)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at",
    )
    .bind(&id)
    .bind(&req.body)
    .bind(visibility.as_str())
    .bind(&mentions_json)
    .bind(markings_vec(item))
    .bind(&me)
    .fetch_one(tx.conn())
    .await
    .map_err(|e| db(&rid, e))?;
    let note_id: Uuid = row.try_get("id").map_err(|e| db(&rid, e))?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(|e| db(&rid, e))?;
    let n = FeedNote {
        id: note_id,
        tenant_id: p.tenant_id.as_uuid(),
        item: item_ref(&id),
        body: req.body,
        visibility,
        author: me,
        created_at,
        updated_at: None,
    };
    let views: Vec<MentionView> =
        mentions.iter().map(|m| MentionView::Visible { kind: m.kind.clone(), id: m.id.clone(), label: m.label.clone() }).collect();
    audit_and_commit(tx, &rid, allow("feed_note", Some(note_id.to_string()), "create", policy)).await?;
    Ok((StatusCode::CREATED, Json(json!({"note": n, "by_me": true, "mentions": views}))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(kind: &str, id: &str, label: &str) -> Mention {
        Mention { kind: kind.into(), id: id.into(), label: label.into() }
    }

    #[test]
    fn tags_follow_the_contract_pattern() {
        assert!(is_valid_tag("q1-review"));
        assert!(is_valid_tag("a"));
        assert!(is_valid_tag("9_x"));
        assert!(!is_valid_tag(""));
        assert!(!is_valid_tag("-lead"));
        assert!(!is_valid_tag("Upper"));
        assert!(!is_valid_tag("has space"));
        assert!(!is_valid_tag(&"a".repeat(65)));
        assert!(is_valid_tag(&"a".repeat(64)));
    }

    #[test]
    fn note_body_rules() {
        assert!(validate_body("ok").is_ok());
        assert!(validate_body("").is_err());
        assert!(validate_body("   \n").is_err());
        assert!(validate_body(&"é".repeat(4000)).is_ok());
        assert!(validate_body(&"é".repeat(4001)).is_err());
    }

    #[test]
    fn markings_must_all_be_held() {
        let reader: BTreeSet<String> = ["finance".to_string()].into_iter().collect();
        assert!(markings_cover(&reader, &[]));
        assert!(markings_cover(&reader, &["finance".into()]));
        assert!(!markings_cover(&reader, &["finance".into(), "hr".into()]));
        assert!(!markings_cover(&BTreeSet::new(), &["finance".into()]));
    }

    #[test]
    fn hidden_mentions_are_redacted_for_other_readers_only() {
        let mentions = vec![m("entity", "e1", "Customer N"), m("evidence", "ev9", "Invoice ageing report")];
        let body = "see @Customer N and @Invoice ageing report";
        let visible: BTreeSet<(String, String)> = [("entity".to_string(), "e1".to_string())].into_iter().collect();
        let (b, v) = redact(body, &mentions, &visible, false);
        assert_eq!(b, "see @Customer N and @restricted item");
        assert!(!b.contains("Invoice ageing"));
        assert_eq!(v.len(), 2);
        assert_eq!(v[1], MentionView::Restricted { restricted: true });
        let (b, v) = redact(body, &mentions, &BTreeSet::new(), true);
        assert_eq!(b, body);
        assert!(v.iter().all(|x| matches!(x, MentionView::Visible { .. })));
    }

    #[test]
    fn longer_hidden_label_is_replaced_whole() {
        let mentions = vec![m("entity", "a", "Customer"), m("entity", "b", "Customer November")];
        let (b, _) = redact("@Customer November and @Customer", &mentions, &BTreeSet::new(), false);
        assert_eq!(b, "@restricted item and @restricted item");
    }

    #[test]
    fn item_refs_and_ids() {
        assert_eq!(item_ref("out_0123456789abcdef0123456789abcdef").kind, "outcome");
        assert_eq!(item_ref("ins_0123456789abcdef0123456789abcdef").kind, "insight");
        assert!(valid_item_id("ins_0123456789abcdef0123456789abcdef"));
        assert!(!valid_item_id("ins_0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_item_id("xyz_0123456789abcdef0123456789abcdef"));
        assert!(!valid_item_id("ins_short"));
    }
}
