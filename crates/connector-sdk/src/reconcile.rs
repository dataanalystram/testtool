//! Reconciliation: compare what the source holds with what was ingested, by count and by an
//! order-independent checksum over `(record id, content hash)` pairs.
//!
//! The checksum combines XOR and a wrapping sum of per-record digests: XOR alone cancels a
//! record that appears twice, the sum catches it.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checksum {
    pub count: u64,
    xor: u128,
    sum: u128,
}

impl Checksum {
    pub fn add(&mut self, record_id: &str, content_hash: &str) {
        let mut h = Sha256::new();
        h.update((record_id.len() as u64).to_be_bytes());
        h.update(record_id.as_bytes());
        h.update(content_hash.as_bytes());
        let d = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        let v = u128::from_be_bytes(b);
        self.count += 1;
        self.xor ^= v;
        self.sum = self.sum.wrapping_add(v);
    }

    pub fn merge(&mut self, other: &Checksum) {
        self.count += other.count;
        self.xor ^= other.xor;
        self.sum = self.sum.wrapping_add(other.sum);
    }

    pub fn digest(&self) -> String {
        format!("{:032x}{:032x}", self.xor, self.sum)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub object: String,
    pub source_count: Option<u64>,
    pub ingested_count: u64,
    pub source_digest: Option<String>,
    pub ingested_digest: String,
    pub counts_match: Option<bool>,
    pub digests_match: Option<bool>,
}

impl ReconciliationReport {
    /// `source` = what a full independent scan of the source produced (None when the vendor
    /// offers no cheap way to count; the report then says "not reconciled" rather than "ok").
    pub fn new(object: &str, source: Option<&Checksum>, source_count_only: Option<u64>, ingested: &Checksum) -> Self {
        let source_count = source.map(|c| c.count).or(source_count_only);
        Self {
            object: object.to_owned(),
            source_count,
            ingested_count: ingested.count,
            source_digest: source.map(Checksum::digest),
            ingested_digest: ingested.digest(),
            counts_match: source_count.map(|c| c == ingested.count),
            digests_match: source.map(|c| c.digest() == ingested.digest()),
        }
    }

    pub fn reconciled(&self) -> bool {
        self.counts_match == Some(true) && self.digests_match != Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_independent_and_detects_duplicates_and_changes() {
        let mut a = Checksum::default();
        let mut b = Checksum::default();
        for (id, h) in [("1", "x"), ("2", "y"), ("3", "z")] {
            a.add(id, h);
        }
        for (id, h) in [("3", "z"), ("1", "x"), ("2", "y")] {
            b.add(id, h);
        }
        assert_eq!(a, b);
        assert!(ReconciliationReport::new("o", Some(&a), None, &b).reconciled());

        let mut dup = b;
        dup.add("2", "y");
        dup.add("2", "y");
        dup.count -= 2;
        assert_ne!(a.digest(), dup.digest(), "a duplicated pair must not cancel out");

        let mut changed = Checksum::default();
        for (id, h) in [("1", "x"), ("2", "CHANGED"), ("3", "z")] {
            changed.add(id, h);
        }
        let r = ReconciliationReport::new("o", Some(&a), None, &changed);
        assert_eq!(r.counts_match, Some(true));
        assert_eq!(r.digests_match, Some(false));
        assert!(!r.reconciled());

        let unknown = ReconciliationReport::new("o", None, None, &a);
        assert!(!unknown.reconciled(), "no source figure means not reconciled");
    }
}
