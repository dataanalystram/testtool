//! Home feed tags and notes (Phase 2, M14 follow-up; contracts 0.3.0). Tags and notes annotate a
//! feed item the caller can already see; they never widen access to the item.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{PrincipalId, TenantId};

/// Maximum note body length in characters.
pub const FEED_NOTE_MAX_CHARS: usize = 4000;

/// The feed item an annotation is attached to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct FeedItemRef {
    /// `insight`, `recommendation`, `approval`, `agent_run`, `outcome`, `drift`, ...
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeedTag {
    pub tenant_id: TenantId,
    pub item: FeedItemRef,
    /// `^[a-z0-9][a-z0-9_-]{0,63}$`.
    pub tag: String,
    pub tagged_by: PrincipalId,
    pub tagged_at: DateTime<Utc>,
}

/// `true` when `tag` matches `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn is_valid_tag(tag: &str) -> bool {
    let b = tag.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NoteVisibility {
    /// Only the author.
    Private,
    /// Everyone in the tenant who can see the item.
    Tenant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeedNote {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub item: FeedItemRef,
    /// Plain text (rendered escaped), at most [`FEED_NOTE_MAX_CHARS`] characters.
    pub body: String,
    pub visibility: NoteVisibility,
    pub author: PrincipalId,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl FeedNote {
    pub fn validate(&self) -> Result<(), String> {
        let n = self.body.chars().count();
        if n == 0 || self.body.trim().is_empty() {
            return Err("note body must not be empty".into());
        }
        if n > FEED_NOTE_MAX_CHARS {
            return Err(format!("note body exceeds {FEED_NOTE_MAX_CHARS} characters"));
        }
        Ok(())
    }
}
