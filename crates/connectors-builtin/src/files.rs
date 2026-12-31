//! CSV and JSON files from a local directory (read-only).
//!
//! * CSV per RFC 4180 (<https://www.rfc-editor.org/rfc/rfc4180>): comma separated, optional
//!   header line (required here), fields optionally enclosed in double quotes, `""` escapes a
//!   quote, quoted fields may contain commas and line breaks; CRLF or LF line ends; a UTF-8 BOM
//!   is ignored. Values are kept verbatim as strings; types are only *inferred* for the schema.
//! * JSON (RFC 8259, <https://www.rfc-editor.org/rfc/rfc8259>): a top-level array of objects.
//! * JSON Lines / NDJSON (<https://jsonlines.org/>): one JSON object per line.
//!
//! Objects are the files directly inside the configured directory; names are checked against
//! the directory listing, so no path outside it can be read. Files are opened with `O_NOFOLLOW`
//! and the opened handle is re-checked (regular file, same inode as the listed entry, size
//! cap), so a file swapped for a symlink or another file after listing is refused.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::idempotency::content_hash;
use axiom_connector_sdk::pagination::{Page, PageToken, next_offset};
use axiom_connector_sdk::schema::{ObjectKind, ObjectSchema};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use serde_json::{Map, Value, json};

use crate::common::{field, id_string};

/// Default cap on a single file (bytes).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Open `path` without following a symlink in its last component (`O_NOFOLLOW`), then check
/// the handle: a regular file, the same inode the directory entry had just before the open
/// (`lstat`), and no larger than `max_bytes`. Reads at most `max_bytes + 1` bytes.
pub fn read_regular_file(path: &Path, max_bytes: u64) -> Result<String, ConnectorError> {
    let io = |what: &str, e: std::io::Error| ConnectorError::Source(format!("{what}: {}", e.kind()));
    let before = std::fs::symlink_metadata(path).map_err(|e| io("stat", e))?;
    if !before.file_type().is_file() {
        return Err(ConnectorError::Source("not a regular file".into()));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| io("open (symlinks are refused)", e))?;
    let meta = file.metadata().map_err(|e| io("fstat", e))?;
    if !meta.file_type().is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(ConnectorError::Source("file changed between listing and open".into()));
    }
    if meta.len() > max_bytes {
        return Err(ConnectorError::Source(format!("larger than the {max_bytes} byte limit")));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf).map_err(|e| io("read", e))?;
    if buf.len() as u64 > max_bytes {
        return Err(ConnectorError::Source(format!("larger than the {max_bytes} byte limit")));
    }
    String::from_utf8(buf).map_err(|_| ConnectorError::Decode("file is not UTF-8".into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
    JsonLines,
}

impl Format {
    pub fn of(name: &str) -> Option<Format> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".csv") {
            Some(Format::Csv)
        } else if lower.ends_with(".json") {
            Some(Format::Json)
        } else if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
            Some(Format::JsonLines)
        } else {
            None
        }
    }
}

/// Parse RFC 4180 CSV into rows of fields.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, ConnectorError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut line = 1usize;
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cur.push('"');
                }
                '"' => {
                    in_quotes = false;
                    match chars.peek() {
                        None | Some(',') | Some('\n') | Some('\r') => {}
                        Some(_) => return Err(ConnectorError::Decode(format!("CSV line {line}: text after closing quote"))),
                    }
                }
                '\n' => {
                    line += 1;
                    cur.push(c);
                }
                _ => cur.push(c),
            }
            continue;
        }
        match c {
            '"' if !field_started && cur.is_empty() => {
                in_quotes = true;
                field_started = true;
            }
            '"' => return Err(ConnectorError::Decode(format!("CSV line {line}: quote inside an unquoted field"))),
            ',' => {
                row.push(std::mem::take(&mut cur));
                field_started = false;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                row.push(std::mem::take(&mut cur));
                rows.push(std::mem::take(&mut row));
                field_started = false;
                line += 1;
            }
            _ => {
                field_started = true;
                cur.push(c);
            }
        }
    }
    if in_quotes {
        return Err(ConnectorError::Decode("CSV: unterminated quoted field".into()));
    }
    if field_started || !cur.is_empty() || !row.is_empty() {
        row.push(cur);
        rows.push(row);
    }
    Ok(rows)
}

/// Write rows as RFC 4180 CSV (used by tests and fixtures).
pub fn write_csv(rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .map(|f| if f.contains([',', '"', '\n', '\r']) || f.is_empty() { format!("\"{}\"", f.replace('"', "\"\"")) } else { f.clone() })
            .collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

fn infer(v: &str) -> &'static str {
    if v.is_empty() {
        "null"
    } else if v.parse::<i64>().is_ok() {
        "integer"
    } else if v.parse::<f64>().is_ok_and(f64::is_finite) {
        "number"
    } else if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false") {
        "boolean"
    } else {
        "string"
    }
}

fn widen(a: &'static str, b: &'static str) -> &'static str {
    match (a, b) {
        (x, y) if x == y => x,
        ("null", y) => y,
        (x, "null") => x,
        ("integer", "number") | ("number", "integer") => "number",
        _ => "string",
    }
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[derive(Debug)]
pub struct FilesConnector {
    root: PathBuf,
    manifest: ConnectorManifest,
    max_bytes: u64,
    /// Optional key column per file name; without one, a record's id is its content hash.
    keys: HashMap<String, String>,
}

impl FilesConnector {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ConnectorError> {
        let root = root.into();
        if !root.is_dir() {
            return Err(ConnectorError::Config("files root is not a directory".into()));
        }
        Ok(Self {
            root,
            manifest: crate::manifests::load(crate::manifests::FILES)?,
            max_bytes: DEFAULT_MAX_FILE_BYTES,
            keys: HashMap::new(),
        })
    }

    pub fn with_key(mut self, file: &str, column: &str) -> Self {
        self.keys.insert(file.to_owned(), column.to_owned());
        self
    }

    pub fn with_max_bytes(mut self, max: u64) -> Self {
        self.max_bytes = max;
        self
    }

    fn listing(&self) -> Result<Vec<(String, Format)>, ConnectorError> {
        let mut out = Vec::new();
        let rd = std::fs::read_dir(&self.root).map_err(|e| ConnectorError::Source(format!("read dir: {}", e.kind())))?;
        for e in rd {
            let e = e.map_err(|e| ConnectorError::Source(format!("read dir: {}", e.kind())))?;
            let ft = e.file_type().map_err(|e| ConnectorError::Source(format!("stat: {}", e.kind())))?;
            if !ft.is_file() {
                continue; // symlinks and directories are not followed
            }
            let Some(name) = e.file_name().to_str().map(str::to_owned) else { continue };
            if let Some(f) = Format::of(&name) {
                out.push((name, f));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn path_of(&self, object: &str) -> Result<(PathBuf, Format), ConnectorError> {
        let (name, fmt) = self
            .listing()?
            .into_iter()
            .find(|(n, _)| n == object)
            .ok_or_else(|| ConnectorError::Config(format!("unknown file {object:?}")))?;
        Ok((self.root.join(Path::new(&name)), fmt))
    }

    /// Every row of `object` as a JSON object (CSV values stay strings).
    pub fn rows(&self, object: &str) -> Result<Vec<Value>, ConnectorError> {
        let (path, fmt) = self.path_of(object)?;
        let text = read_regular_file(&path, self.max_bytes).map_err(|e| match e {
            ConnectorError::Source(m) => ConnectorError::Source(format!("{object}: {m}")),
            other => other,
        })?;
        match fmt {
            Format::Csv => {
                let mut rows = parse_csv(&text)?.into_iter();
                let header = rows.next().ok_or_else(|| ConnectorError::Decode(format!("{object}: empty CSV")))?;
                let mut seen = std::collections::HashSet::new();
                for h in &header {
                    if h.is_empty() || !seen.insert(h.as_str()) {
                        return Err(ConnectorError::Decode(format!("{object}: empty or duplicate header {h:?}")));
                    }
                }
                rows.enumerate()
                    .filter(|(_, r)| !(r.len() == 1 && r[0].is_empty()))
                    .map(|(i, r)| {
                        if r.len() != header.len() {
                            return Err(ConnectorError::Decode(format!(
                                "{object}: row {} has {} fields, header has {}",
                                i + 2,
                                r.len(),
                                header.len()
                            )));
                        }
                        let mut m = Map::new();
                        for (h, v) in header.iter().zip(r) {
                            m.insert(h.clone(), Value::String(v));
                        }
                        Ok(Value::Object(m))
                    })
                    .collect()
            }
            Format::Json => {
                let v: Value = serde_json::from_str(&text)?;
                let arr = v.as_array().ok_or_else(|| ConnectorError::Decode(format!("{object}: top level must be an array of objects")))?;
                if arr.iter().any(|r| !r.is_object()) {
                    return Err(ConnectorError::Decode(format!("{object}: every element must be an object")));
                }
                Ok(arr.clone())
            }
            Format::JsonLines => text
                .lines()
                .enumerate()
                .filter(|(_, l)| !l.trim().is_empty())
                .map(|(i, l)| {
                    let v: Value = serde_json::from_str(l).map_err(|e| ConnectorError::Decode(format!("{object} line {}: {e}", i + 1)))?;
                    if v.is_object() { Ok(v) } else { Err(ConnectorError::Decode(format!("{object} line {}: not an object", i + 1))) }
                })
                .collect(),
        }
    }
}

#[async_trait]
impl Connector for FilesConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        Ok(self.listing()?.into_iter().map(|(n, _)| ObjectRef { name: n, label: None, kind: ObjectKind::Custom }).collect())
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let (_, fmt) = self.path_of(object)?;
        let rows = self.rows(object)?;
        let mut types: BTreeMap<String, (&'static str, bool, usize)> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for r in &rows {
            let Some(m) = r.as_object() else { continue };
            for (k, v) in m {
                let t = match (fmt, v) {
                    (Format::Csv, Value::String(s)) => infer(s),
                    _ => json_kind(v),
                };
                let e = types.entry(k.clone()).or_insert_with(|| {
                    order.push(k.clone());
                    ("null", false, 0)
                });
                e.0 = widen(e.0, t);
                e.1 |= t == "null";
                e.2 += 1;
            }
        }
        let fields = order
            .iter()
            .map(|k| {
                let (t, has_null, seen) = types[k];
                field(k, None, if t == "null" { "string" } else { t }, has_null || seen < rows.len(), true, vec![])
            })
            .collect();
        Ok(ObjectSchema {
            name: object.to_owned(),
            label: None,
            kind: ObjectKind::Custom,
            primary_key: self.keys.get(object).cloned().into_iter().collect(),
            cursor_field: None,
            fields,
            relationships: vec![],
            vendor_metadata: json!({"format": format!("{fmt:?}"), "rows": rows.len()}),
        })
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let offset = match &req.page {
            None => 0,
            Some(PageToken::Offset(o)) => *o,
            Some(other) => return Err(ConnectorError::Pagination(format!("unexpected page token {other:?}"))),
        };
        let rows = self.rows(&req.object)?;
        let key = self.keys.get(&req.object);
        let limit = req.page_size.max(1) as usize;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(rows.len());
        let slice = &rows[start..(start + limit).min(rows.len())];
        let items = slice
            .iter()
            .map(|r| {
                let id = match key {
                    Some(k) => r
                        .get(k)
                        .and_then(id_string)
                        .ok_or_else(|| ConnectorError::Decode(format!("{}: row without key {k}", req.object)))?,
                    None => content_hash(r),
                };
                Ok(Record { object: req.object.clone(), id, fields: r.clone(), modified_at: None, watermark: None, deleted: false })
            })
            .collect::<Result<Vec<_>, ConnectorError>>()?;
        Ok(Page { next: next_offset(offset, limit as u64, items.len()), items })
    }

    async fn count(&self, object: &str) -> Result<Option<u64>, ConnectorError> {
        Ok(Some(self.rows(object)?.len() as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_refuses_symlinks_and_enforces_the_cap() {
        let dir = std::env::temp_dir().join(format!("axiom-files-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        let outside = std::env::temp_dir().join(format!("axiom-outside-{}.csv", uuid::Uuid::new_v4().simple()));
        std::fs::write(&outside, "id\n1\n").unwrap();
        let real = dir.join("real.csv");
        std::fs::write(&real, "id\n1\n").unwrap();
        let link = dir.join("link.csv");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert_eq!(read_regular_file(&real, 1024).unwrap(), "id\n1\n");
        assert!(read_regular_file(&link, 1024).is_err(), "a symlink is never followed");
        assert!(read_regular_file(&real, 3).is_err(), "size cap");
        assert!(read_regular_file(&dir, 1024).is_err(), "directories are refused");

        // The connector never reads through a symlink, even one named like a data file.
        let fc = FilesConnector::new(&dir).unwrap();
        assert!(fc.rows("link.csv").is_err());
        assert_eq!(fc.rows("real.csv").unwrap().len(), 1);

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_file(&outside).unwrap();
    }

    #[test]
    fn rfc4180_quoting() {
        let rows = parse_csv("\u{feff}a,b,c\r\n1,\"x, y\",\"he said \"\"hi\"\"\"\r\n2,\"multi\nline\",\r\n").unwrap();
        assert_eq!(rows[0], vec!["a", "b", "c"]);
        assert_eq!(rows[1], vec!["1", "x, y", "he said \"hi\""]);
        assert_eq!(rows[2], vec!["2", "multi\nline", ""]);
        assert!(parse_csv("a,\"b").is_err());
        assert!(parse_csv("a,b\"c").is_err());
        assert!(parse_csv("\"a\"b,c").is_err());
    }

    #[test]
    fn type_widening() {
        assert_eq!(widen(widen("null", "integer"), "number"), "number");
        assert_eq!(widen("integer", "boolean"), "string");
        assert_eq!(infer("1e3"), "number");
        assert_eq!(infer("TRUE"), "boolean");
    }
}
