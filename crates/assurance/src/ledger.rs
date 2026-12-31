//! Per-run evidence ledger: tamper-evident by hash chain, optionally sealed with HMAC-SHA256.
//!
//! Serialised as JSON Lines: one `{"header":…}`, then one `{"entry":…}` per record in order,
//! then one `{"seal":…}`.
//!
//! * `header_hash = SHA-256("axiom-assurance-ledger/v1\nheader\n" ‖ JSON(header))`
//! * `record_sha256 = SHA-256(JSON(record))` (typed record, fixed field order)
//! * `entry_hash = SHA-256("axiom-assurance-ledger/v1\nentry\n" ‖ seq ‖ "\n" ‖ prev ‖ "\n" ‖ record_sha256)`,
//!   `prev` of entry 0 is `header_hash`
//! * seal: `head` (last entry hash, or `header_hash` when empty), `count`, and when a key is
//!   configured `mac = HMAC-SHA256(key, "axiom-assurance-ledger/v1\nseal\n" ‖ header_hash ‖ "\n" ‖ head ‖ "\n" ‖ count
//!   [‖ "\nreport\n" ‖ report_sha256])`. `report_sha256` is the digest of the readiness report
//!   generated from this ledger ([`crate::report::Report::digest`]); binding it under the MAC means
//!   an edited report body (a promoted control, a reworded disclaimer) fails verification.
//!
//! Without a key the chain detects any edit, insertion, deletion, reordering or truncation that
//! leaves the seal in place, but NOT a forger who recomputes every hash: anchor the head
//! elsewhere (the CI job summary prints it) or configure a key. With a key, a recomputed chain
//! fails the MAC.

use aws_lc_rs::hmac;
use axiom_contracts::EvidenceRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ingest::SourceFile;

pub const LEDGER_FORMAT: &str = "axiom-assurance-ledger/v1";
pub const MAC_ALG: &str = "HMAC-SHA256";
/// Minimum ledger key length in bytes.
pub const MIN_KEY_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error("malformed ledger: {0}")]
    Malformed(String),
    #[error("unsupported ledger format {0}")]
    Format(String),
    #[error("entry {seq}: record hash mismatch (record altered)")]
    RecordHash { seq: u64 },
    #[error("entry {seq}: chain broken (prev does not match)")]
    Chain { seq: u64 },
    #[error("entry {seq}: entry hash mismatch")]
    EntryHash { seq: u64 },
    #[error("entry at position {pos} has seq {seq}")]
    Sequence { pos: u64, seq: u64 },
    #[error("seal does not match the chain (head or count differ: truncated or extended)")]
    Seal,
    #[error("seal MAC invalid")]
    Mac,
    #[error("ledger is not signed but a ledger key was supplied")]
    MissingSignature,
    #[error("ledger was signed with key id {found}, expected {expected}")]
    KeyId { found: String, expected: String },
    #[error("ledger key must be at least {MIN_KEY_LEN} bytes")]
    ShortKey,
}

/// An HMAC ledger key. Never printed: `Debug` shows the key id only.
pub struct SigningKey {
    key_id: String,
    key: hmac::Key,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey").field("key_id", &self.key_id).finish_non_exhaustive()
    }
}

impl SigningKey {
    pub fn new(secret: &[u8]) -> Result<Self, LedgerError> {
        if secret.len() < MIN_KEY_LEN {
            return Err(LedgerError::ShortKey);
        }
        let mut h = Sha256::new();
        h.update(b"axiom-assurance-key-id\n");
        h.update(secret);
        let key_id = hex::encode(&h.finalize()[..8]);
        Ok(Self { key_id, key: hmac::Key::new(hmac::HMAC_SHA256, secret) })
    }
    /// From `AXIOM_ASSURANCE_LEDGER_KEY` (absent or empty: `Ok(None)`).
    pub fn from_env() -> Result<Option<Self>, LedgerError> {
        match std::env::var("AXIOM_ASSURANCE_LEDGER_KEY") {
            Ok(v) if !v.is_empty() => Self::new(v.as_bytes()).map(Some),
            _ => Ok(None),
        }
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerHeader {
    pub format: String,
    pub run_id: String,
    pub git_commit: String,
    pub created_at: String,
    pub sources: Vec<SourceFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub prev: String,
    pub record_sha256: String,
    pub entry_hash: String,
    pub record: EvidenceRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub alg: String,
    pub key_id: String,
    pub mac: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerSeal {
    pub head: String,
    pub count: u64,
    /// Digest of the report generated from this ledger (covered by the MAC when signed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_sha256: Option<String>,
    pub signature: Option<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Line {
    Header(LedgerHeader),
    Entry(Box<LedgerEntry>),
    Seal(LedgerSeal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub header: LedgerHeader,
    pub entries: Vec<LedgerEntry>,
    pub seal: LedgerSeal,
}

/// Result of a successful verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureCheck {
    /// MAC verified with the supplied key.
    Verified,
    /// The ledger carries no MAC and no key was supplied: hash chain only.
    Unsigned,
    /// The ledger carries a MAC but no key was supplied to check it.
    NotChecked,
}

fn sha_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    hex::encode(h.finalize())
}

fn to_json(v: &impl Serialize) -> Result<Vec<u8>, LedgerError> {
    serde_json::to_vec(v).map_err(|e| LedgerError::Malformed(e.to_string()))
}

pub fn header_hash(h: &LedgerHeader) -> Result<String, LedgerError> {
    Ok(sha_hex(&[LEDGER_FORMAT.as_bytes(), b"\nheader\n", &to_json(h)?]))
}

pub fn record_hash(r: &EvidenceRecord) -> Result<String, LedgerError> {
    Ok(sha_hex(&[&to_json(r)?]))
}

pub fn entry_hash(seq: u64, prev: &str, record_sha256: &str) -> String {
    sha_hex(&[LEDGER_FORMAT.as_bytes(), b"\nentry\n", seq.to_string().as_bytes(), b"\n", prev.as_bytes(), b"\n", record_sha256.as_bytes()])
}

fn seal_message(header_hash: &str, head: &str, count: u64, report_sha256: Option<&str>) -> Vec<u8> {
    let mut m = format!("{LEDGER_FORMAT}\nseal\n{header_hash}\n{head}\n{count}");
    if let Some(r) = report_sha256 {
        m.push_str("\nreport\n");
        m.push_str(r);
    }
    m.into_bytes()
}

fn make_seal(header_hash: &str, head: String, count: u64, report_sha256: Option<String>, key: Option<&SigningKey>) -> LedgerSeal {
    let signature = key.map(|k| Signature {
        alg: MAC_ALG.to_string(),
        key_id: k.key_id.clone(),
        mac: hex::encode(hmac::sign(&k.key, &seal_message(header_hash, &head, count, report_sha256.as_deref())).as_ref()),
    });
    LedgerSeal { head, count, report_sha256, signature }
}

impl Ledger {
    /// Chain `records` in the given order under `header` and seal (signed when `key` is given).
    pub fn build(mut header: LedgerHeader, records: Vec<EvidenceRecord>, key: Option<&SigningKey>) -> Result<Self, LedgerError> {
        header.format = LEDGER_FORMAT.to_string();
        let hh = header_hash(&header)?;
        let mut prev = hh.clone();
        let mut entries = Vec::with_capacity(records.len());
        for (i, record) in records.into_iter().enumerate() {
            let seq = i as u64;
            let rs = record_hash(&record)?;
            let eh = entry_hash(seq, &prev, &rs);
            entries.push(LedgerEntry { seq, prev: prev.clone(), record_sha256: rs, entry_hash: eh.clone(), record });
            prev = eh;
        }
        let count = entries.len() as u64;
        let seal = make_seal(&hh, prev, count, None, key);
        Ok(Self { header, entries, seal })
    }

    /// Re-seal with the digest of the report generated from this ledger (signed when `key` is
    /// given). The chain is unchanged; only the seal (and its MAC) now also covers the report.
    pub fn bind_report(&mut self, report_sha256: &str, key: Option<&SigningKey>) -> Result<(), LedgerError> {
        if report_sha256.len() != 64 || !report_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(LedgerError::Malformed("report digest must be 64 hex characters".into()));
        }
        let hh = header_hash(&self.header)?;
        self.seal = make_seal(&hh, self.seal.head.clone(), self.seal.count, Some(report_sha256.to_ascii_lowercase()), key);
        Ok(())
    }

    /// Verify every hash, the chain, the seal and (with a key) the MAC.
    pub fn verify(&self, key: Option<&SigningKey>) -> Result<SignatureCheck, LedgerError> {
        if self.header.format != LEDGER_FORMAT {
            return Err(LedgerError::Format(self.header.format.clone()));
        }
        let hh = header_hash(&self.header)?;
        let mut prev = hh.clone();
        for (pos, e) in self.entries.iter().enumerate() {
            let pos = pos as u64;
            if e.seq != pos {
                return Err(LedgerError::Sequence { pos, seq: e.seq });
            }
            if record_hash(&e.record)? != e.record_sha256 {
                return Err(LedgerError::RecordHash { seq: e.seq });
            }
            if e.prev != prev {
                return Err(LedgerError::Chain { seq: e.seq });
            }
            if entry_hash(e.seq, &e.prev, &e.record_sha256) != e.entry_hash {
                return Err(LedgerError::EntryHash { seq: e.seq });
            }
            prev = e.entry_hash.clone();
        }
        if self.seal.head != prev || self.seal.count != self.entries.len() as u64 {
            return Err(LedgerError::Seal);
        }
        match (key, &self.seal.signature) {
            (None, None) => Ok(SignatureCheck::Unsigned),
            (None, Some(_)) => Ok(SignatureCheck::NotChecked),
            (Some(_), None) => Err(LedgerError::MissingSignature),
            (Some(k), Some(s)) => {
                if s.alg != MAC_ALG {
                    return Err(LedgerError::Mac);
                }
                if s.key_id != k.key_id {
                    return Err(LedgerError::KeyId { found: s.key_id.clone(), expected: k.key_id.clone() });
                }
                let mac = hex::decode(&s.mac).map_err(|_| LedgerError::Mac)?;
                let msg = seal_message(&hh, &self.seal.head, self.seal.count, self.seal.report_sha256.as_deref());
                hmac::verify(&k.key, &msg, &mac).map_err(|_| LedgerError::Mac)?;
                Ok(SignatureCheck::Verified)
            }
        }
    }

    pub fn to_jsonl(&self) -> Result<String, LedgerError> {
        let mut out = String::new();
        let mut push = |l: &Line| -> Result<(), LedgerError> {
            out.push_str(&serde_json::to_string(l).map_err(|e| LedgerError::Malformed(e.to_string()))?);
            out.push('\n');
            Ok(())
        };
        push(&Line::Header(self.header.clone()))?;
        for e in &self.entries {
            push(&Line::Entry(Box::new(e.clone())))?;
        }
        push(&Line::Seal(self.seal.clone()))?;
        Ok(out)
    }

    /// Parse the JSONL form. Structure only; call [`Ledger::verify`] before trusting it.
    pub fn from_jsonl(text: &str) -> Result<Self, LedgerError> {
        let mut header = None;
        let mut entries = Vec::new();
        let mut seal = None;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let l: Line = serde_json::from_str(line).map_err(|e| LedgerError::Malformed(format!("line {}: {e}", i + 1)))?;
            if seal.is_some() {
                return Err(LedgerError::Malformed(format!("line {}: content after the seal", i + 1)));
            }
            match l {
                Line::Header(h) if header.is_none() && entries.is_empty() => header = Some(h),
                Line::Header(_) => return Err(LedgerError::Malformed(format!("line {}: unexpected header", i + 1))),
                Line::Entry(_) if header.is_none() => return Err(LedgerError::Malformed("entry before header".into())),
                Line::Entry(e) => entries.push(*e),
                Line::Seal(s) => seal = Some(s),
            }
        }
        let header = header.ok_or_else(|| LedgerError::Malformed("no header".into()))?;
        let seal = seal.ok_or_else(|| LedgerError::Malformed("no seal".into()))?;
        Ok(Self { header, entries, seal })
    }
}
