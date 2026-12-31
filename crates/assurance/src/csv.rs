//! Minimal RFC 4180 CSV reader (quoted fields, doubled quotes, embedded commas and newlines,
//! CRLF). Enough for the compliance matrix and the assurance mapping files; no dependency.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CsvError {
    #[error("unterminated quoted field starting on line {0}")]
    UnterminatedQuote(usize),
    #[error("unexpected character after closing quote on line {0}")]
    AfterQuote(usize),
    #[error("empty input (no header row)")]
    Empty,
    #[error("row {row} has {got} fields, header has {want}")]
    Width { row: usize, got: usize, want: usize },
    #[error("duplicate header column {0}")]
    DuplicateHeader(String),
}

/// Parse CSV text into rows of fields. A trailing newline does not create an empty row; blank
/// lines are skipped.
pub fn parse(input: &str) -> Result<Vec<Vec<String>>, CsvError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut line = 1usize;
    let mut in_quotes = false;
    let mut quote_line = 0usize;
    let mut after_quote = false;
    let mut field_started = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                        after_quote = true;
                    }
                }
                '\n' => {
                    line += 1;
                    field.push('\n');
                }
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                in_quotes = true;
                quote_line = line;
                field_started = true;
            }
            ',' => {
                row.push(std::mem::take(&mut field));
                after_quote = false;
                field_started = false;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                line += 1;
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty() && !after_quote) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                after_quote = false;
                field_started = false;
            }
            _ => {
                if after_quote {
                    return Err(CsvError::AfterQuote(line));
                }
                field.push(c);
                field_started = true;
            }
        }
    }
    if in_quotes {
        return Err(CsvError::UnterminatedQuote(quote_line));
    }
    if field_started || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// A CSV table addressed by header name.
#[derive(Debug, Clone)]
pub struct Table {
    pub header: Vec<String>,
    pub rows: Vec<BTreeMap<String, String>>,
}

impl Table {
    /// Parse with the first row as header; every row must have the header's width.
    pub fn parse(input: &str) -> Result<Self, CsvError> {
        let mut rows = parse(input)?.into_iter();
        let header: Vec<String> = rows.next().ok_or(CsvError::Empty)?.into_iter().map(|h| h.trim().to_string()).collect();
        let mut seen = std::collections::BTreeSet::new();
        for h in &header {
            if !seen.insert(h.clone()) {
                return Err(CsvError::DuplicateHeader(h.clone()));
            }
        }
        let mut out = Vec::new();
        for (i, r) in rows.enumerate() {
            if r.len() != header.len() {
                return Err(CsvError::Width { row: i + 2, got: r.len(), want: header.len() });
            }
            out.push(header.iter().cloned().zip(r).collect());
        }
        Ok(Self { header, rows: out })
    }

    pub fn has_column(&self, name: &str) -> bool {
        self.header.iter().any(|h| h == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_fields_commas_newlines_and_doubled_quotes() {
        let rows = parse("a,b,c\n\"x, y\",\"he said \"\"hi\"\"\",\"line1\nline2\"\r\nlast,,\n").unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1], vec!["x, y", "he said \"hi\"", "line1\nline2"]);
        assert_eq!(rows[2], vec!["last", "", ""]);
    }

    #[test]
    fn errors_are_reported() {
        assert_eq!(parse("a,\"b\n"), Err(CsvError::UnterminatedQuote(1)));
        assert_eq!(parse("\"a\"b\n"), Err(CsvError::AfterQuote(1)));
        assert!(matches!(Table::parse("a,b\n1\n"), Err(CsvError::Width { row: 2, got: 1, want: 2 })));
        assert!(matches!(Table::parse("a,a\n"), Err(CsvError::DuplicateHeader(_))));
        assert!(matches!(Table::parse(""), Err(CsvError::Empty)));
    }

    #[test]
    fn no_trailing_newline_and_blank_lines() {
        let t = Table::parse("k,v\n\n1,2").unwrap();
        assert_eq!(t.rows.len(), 1);
        assert_eq!(t.rows[0]["v"], "2");
    }
}
