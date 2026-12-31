//! Prompt / response redaction. A segment is sent to a model only when the session may see it:
//! its classification is at or below the session clearance AND the session holds every marking
//! on it. Everything else is replaced by a placeholder before routing. Withheld text is kept in
//! memory for the duration of the call only, to scrub any echo of it from the response
//! (defence in depth: the provider should never have seen it).

use std::collections::BTreeSet;

use axiom_authorization::Classification;

use crate::types::{ChatResponse, Segment};

/// Placeholder sent instead of a withheld segment. Reveals neither content nor length.
pub const WITHHELD: &str = "[withheld: above this session's clearance]";
/// Withheld strings shorter than this are not scanned for in responses (too many false hits).
const MIN_SCAN_LEN: usize = 4;

#[derive(Debug, Default)]
pub struct Redaction {
    pub segments_redacted: u32,
    withheld: Vec<String>,
}

impl Redaction {
    /// Redact one segment in place.
    pub fn apply(&mut self, s: &mut Segment, clearance: Classification, held: &BTreeSet<String>) {
        if s.classification > clearance || !s.markings.is_subset(held) {
            let text = std::mem::replace(&mut s.text, WITHHELD.to_string());
            if text.chars().count() >= MIN_SCAN_LEN {
                self.withheld.push(text);
            }
            s.classification = Classification::Public;
            s.markings.clear();
            self.segments_redacted += 1;
        }
    }

    /// Scrub withheld text from a string; returns how many occurrences were replaced.
    pub fn scrub(&self, text: &mut String) -> u32 {
        let mut n = 0;
        for w in &self.withheld {
            if text.contains(w.as_str()) {
                n += u32::try_from(text.matches(w.as_str()).count()).unwrap_or(u32::MAX);
                *text = text.replace(w.as_str(), "[withheld]");
            }
        }
        n
    }

    /// Scrub a chat response (content and tool-call arguments).
    pub fn scrub_response(&self, r: &mut ChatResponse) -> u32 {
        let mut n = self.scrub(&mut r.content);
        for c in &mut r.tool_calls {
            let mut s = c.arguments.to_string();
            let k = self.scrub(&mut s);
            if k > 0 {
                n += k;
                c.arguments = serde_json::from_str(&s).unwrap_or(serde_json::Value::String("[withheld]".into()));
            }
        }
        n
    }
}
