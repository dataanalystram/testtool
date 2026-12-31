//! The restricted expression language of metric definitions.
//!
//! Grammar (case-insensitive keywords; identifiers are lower snake case):
//!
//! ```text
//! filter   := or
//! or       := and ("OR" and)*
//! and      := not ("AND" not)*
//! not      := "NOT" not | cmp
//! cmp      := operand ( op operand | "IN" "(" literal ("," literal)* ")" | "IS" ["NOT"] "NULL" )?
//! op       := "=" | "!=" | "<>" | "<" | "<=" | ">" | ">="
//! operand  := path | literal | "(" or ")"
//! path     := ident ("." ident)*          -- link navigation names, then a property
//! literal  := integer | decimal | 'string' | TRUE | FALSE | NULL
//! measure  := COUNT "(" ")" | (SUM|AVG|MIN|MAX|COUNT_DISTINCT) "(" path ")"
//! ```
//!
//! There is no SQL: no statements, no joins, no functions beyond the aggregates above, no
//! comments, no `;`. Text that looks like SQL is rejected with a message pointing at link paths.

use serde::{Deserialize, Serialize};

/// Longest accepted expression (characters).
pub const MAX_EXPR_LEN: usize = 1_024;
/// Most tokens in one expression.
pub const MAX_TOKENS: usize = 256;
/// Deepest nesting of parentheses / NOT.
pub const MAX_NESTING: usize = 32;

/// Words that only appear in SQL; their presence means raw SQL was submitted.
const SQL_WORDS: &[&str] = &[
    "select", "from", "where", "join", "inner", "outer", "left", "right", "cross", "union", "insert", "update", "delete", "drop", "alter",
    "create", "grant", "revoke", "truncate", "exec", "execute", "into", "values", "group", "order", "having", "limit", "offset", "with",
    "case", "when", "then", "cast", "copy", "call", "do", "pg_sleep",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Lit {
    Null,
    Bool(bool),
    Int(i64),
    Dec(f64),
    Str(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expr {
    Path { path: Vec<String> },
    Lit { lit: Lit },
    Cmp { left: Box<Expr>, cmp: CmpOp, right: Box<Expr> },
    In { expr: Box<Expr>, list: Vec<Lit> },
    IsNull { expr: Box<Expr>, negated: bool },
    And { args: Vec<Expr> },
    Or { args: Vec<Expr> },
    Not { arg: Box<Expr> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggFn {
    Count,
    CountDistinct,
    Sum,
    Avg,
    Min,
    Max,
}

/// A parsed measure: `COUNT()` has no path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Agg {
    pub func: AggFn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Kw(Kw),
    Int(i64),
    Dec(f64),
    Str(String),
    Dot,
    Comma,
    LParen,
    RParen,
    Op(CmpOp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kw {
    And,
    Or,
    Not,
    In,
    Is,
    Null,
    True,
    False,
}

fn kw(word: &str) -> Option<Kw> {
    Some(match word.to_ascii_lowercase().as_str() {
        "and" => Kw::And,
        "or" => Kw::Or,
        "not" => Kw::Not,
        "in" => Kw::In,
        "is" => Kw::Is,
        "null" => Kw::Null,
        "true" => Kw::True,
        "false" => Kw::False,
        _ => return None,
    })
}

const NO_SQL: &str = "raw SQL is not accepted; write a filter or measure in the restricted expression language and use link paths (e.g. contract.customer.segment) instead of joins";

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    if src.chars().count() > MAX_EXPR_LEN {
        return Err(format!("expression longer than {MAX_EXPR_LEN} characters"));
    }
    if src.contains(';') || src.contains("--") || src.contains("/*") || src.contains("*/") {
        return Err(NO_SQL.into());
    }
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if out.len() >= MAX_TOKENS {
            return Err(format!("expression has more than {MAX_TOKENS} tokens"));
        }
        match c {
            '.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '=' => {
                out.push(Tok::Op(CmpOp::Eq));
                i += 1;
            }
            '!' if chars.get(i + 1) == Some(&'=') => {
                out.push(Tok::Op(CmpOp::Ne));
                i += 2;
            }
            '<' => {
                let (op, n) = match chars.get(i + 1) {
                    Some('=') => (CmpOp::Le, 2),
                    Some('>') => (CmpOp::Ne, 2),
                    _ => (CmpOp::Lt, 1),
                };
                out.push(Tok::Op(op));
                i += n;
            }
            '>' => {
                let (op, n) = if chars.get(i + 1) == Some(&'=') { (CmpOp::Ge, 2) } else { (CmpOp::Gt, 1) };
                out.push(Tok::Op(op));
                i += n;
            }
            '\'' => {
                let mut s = String::new();
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err("unterminated string literal".into()),
                        Some('\'') if chars.get(i + 1) == Some(&'\'') => {
                            s.push('\'');
                            i += 2;
                        }
                        Some('\'') => {
                            i += 1;
                            break;
                        }
                        Some(ch) if ch.is_control() => return Err("control characters are not allowed in string literals".into()),
                        Some(ch) => {
                            s.push(*ch);
                            i += 1;
                        }
                    }
                }
                out.push(Tok::Str(s));
            }
            '-' | '0'..='9' => {
                let start = i;
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                if text == "-" {
                    return Err("unexpected '-'".into());
                }
                if text.contains('.') {
                    let v: f64 = text.parse().map_err(|_| format!("invalid number {text}"))?;
                    if !v.is_finite() {
                        return Err(format!("invalid number {text}"));
                    }
                    out.push(Tok::Dec(v));
                } else {
                    out.push(Tok::Int(text.parse().map_err(|_| format!("invalid or out-of-range integer {text}"))?));
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                if SQL_WORDS.contains(&word.to_ascii_lowercase().as_str()) {
                    return Err(NO_SQL.into());
                }
                match kw(&word) {
                    Some(k) => out.push(Tok::Kw(k)),
                    None => {
                        if word.chars().any(|c| c.is_ascii_uppercase()) && !is_agg_name(&word) {
                            return Err(format!("identifier {word}: identifiers are lower snake case"));
                        }
                        out.push(Tok::Ident(word));
                    }
                }
            }
            other => return Err(format!("unexpected character {other:?}; {NO_SQL}")),
        }
    }
    Ok(out)
}

fn is_agg_name(w: &str) -> bool {
    agg_fn(w).is_some()
}

fn agg_fn(w: &str) -> Option<AggFn> {
    Some(match w.to_ascii_lowercase().as_str() {
        "count" => AggFn::Count,
        "count_distinct" => AggFn::CountDistinct,
        "sum" => AggFn::Sum,
        "avg" => AggFn::Avg,
        "min" => AggFn::Min,
        "max" => AggFn::Max,
        _ => return None,
    })
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn eat_kw(&mut self, k: Kw) -> bool {
        if self.peek() == Some(&Tok::Kw(k)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, t: Tok, what: &str) -> Result<(), String> {
        match self.next() {
            Some(x) if x == t => Ok(()),
            _ => Err(format!("expected {what}")),
        }
    }
    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_NESTING { Err(format!("expression nested deeper than {MAX_NESTING}")) } else { Ok(()) }
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut args = vec![self.and()?];
        while self.eat_kw(Kw::Or) {
            args.push(self.and()?);
        }
        Ok(if args.len() == 1 { args.remove(0) } else { Expr::Or { args } })
    }
    fn and(&mut self) -> Result<Expr, String> {
        let mut args = vec![self.not()?];
        while self.eat_kw(Kw::And) {
            args.push(self.not()?);
        }
        Ok(if args.len() == 1 { args.remove(0) } else { Expr::And { args } })
    }
    fn not(&mut self) -> Result<Expr, String> {
        if self.eat_kw(Kw::Not) {
            self.enter()?;
            let arg = self.not()?;
            self.depth -= 1;
            return Ok(Expr::Not { arg: Box::new(arg) });
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, String> {
        let left = self.operand()?;
        match self.peek().cloned() {
            Some(Tok::Op(cmp)) => {
                self.pos += 1;
                let right = self.operand()?;
                Ok(Expr::Cmp { left: Box::new(left), cmp, right: Box::new(right) })
            }
            Some(Tok::Kw(Kw::In)) => {
                self.pos += 1;
                self.expect(Tok::LParen, "( after IN")?;
                let mut list = vec![self.literal()?];
                while self.peek() == Some(&Tok::Comma) {
                    self.pos += 1;
                    list.push(self.literal()?);
                }
                self.expect(Tok::RParen, ") closing IN list")?;
                Ok(Expr::In { expr: Box::new(left), list })
            }
            Some(Tok::Kw(Kw::Is)) => {
                self.pos += 1;
                let negated = self.eat_kw(Kw::Not);
                if !self.eat_kw(Kw::Null) {
                    return Err("expected NULL after IS".into());
                }
                Ok(Expr::IsNull { expr: Box::new(left), negated })
            }
            _ => Ok(left),
        }
    }
    fn literal(&mut self) -> Result<Lit, String> {
        match self.next() {
            Some(Tok::Int(v)) => Ok(Lit::Int(v)),
            Some(Tok::Dec(v)) => Ok(Lit::Dec(v)),
            Some(Tok::Str(s)) => Ok(Lit::Str(s)),
            Some(Tok::Kw(Kw::True)) => Ok(Lit::Bool(true)),
            Some(Tok::Kw(Kw::False)) => Ok(Lit::Bool(false)),
            Some(Tok::Kw(Kw::Null)) => Ok(Lit::Null),
            _ => Err("expected a literal".into()),
        }
    }
    fn path(&mut self, first: String) -> Result<Vec<String>, String> {
        let mut path = vec![first];
        while self.peek() == Some(&Tok::Dot) {
            self.pos += 1;
            match self.next() {
                Some(Tok::Ident(s)) => path.push(s),
                _ => return Err("expected a name after '.'".into()),
            }
        }
        Ok(path)
    }
    fn operand(&mut self) -> Result<Expr, String> {
        match self.peek().cloned() {
            Some(Tok::LParen) => {
                self.pos += 1;
                self.enter()?;
                let e = self.or()?;
                self.depth -= 1;
                self.expect(Tok::RParen, ")")?;
                Ok(e)
            }
            Some(Tok::Ident(s)) => {
                self.pos += 1;
                if self.peek() == Some(&Tok::LParen) {
                    return Err(format!("{s}(...) : functions are not allowed in filters and dimensions"));
                }
                Ok(Expr::Path { path: self.path(s)? })
            }
            _ => Ok(Expr::Lit { lit: self.literal()? }),
        }
    }
    fn done(&self) -> Result<(), String> {
        if self.pos < self.toks.len() { Err("unexpected text after the expression".into()) } else { Ok(()) }
    }
}

/// Parse a filter (boolean expression).
pub fn parse_filter(src: &str) -> Result<Expr, String> {
    let toks = lex(src)?;
    if toks.is_empty() {
        return Err("empty expression".into());
    }
    let mut p = Parser { toks, pos: 0, depth: 0 };
    let e = p.or()?;
    p.done()?;
    Ok(e)
}

/// Parse a dimension: a single path.
pub fn parse_dimension(src: &str) -> Result<Vec<String>, String> {
    match parse_filter(src)? {
        Expr::Path { path } => Ok(path),
        _ => Err("a dimension is a property path (e.g. contract.customer.segment)".into()),
    }
}

/// Parse a measure: `COUNT()` or `AGG(path)`.
pub fn parse_measure(src: &str) -> Result<Agg, String> {
    let toks = lex(src)?;
    let mut p = Parser { toks, pos: 0, depth: 0 };
    let func = match p.next() {
        Some(Tok::Ident(w)) => agg_fn(&w)
            .ok_or_else(|| format!("{w}: a measure is COUNT(), COUNT_DISTINCT(path), SUM(path), AVG(path), MIN(path) or MAX(path)"))?,
        _ => return Err("a measure is COUNT(), COUNT_DISTINCT(path), SUM(path), AVG(path), MIN(path) or MAX(path)".into()),
    };
    p.expect(Tok::LParen, "( after the aggregate")?;
    let path = if func == AggFn::Count {
        None
    } else {
        match p.next() {
            Some(Tok::Ident(s)) => Some(p.path(s)?),
            _ => return Err("the aggregate needs a property path".into()),
        }
    };
    p.expect(Tok::RParen, ") closing the aggregate")?;
    p.done()?;
    Ok(Agg { func, path })
}

/// Every path an expression references.
pub fn paths(e: &Expr, out: &mut Vec<Vec<String>>) {
    match e {
        Expr::Path { path } => out.push(path.clone()),
        Expr::Lit { .. } => {}
        Expr::Cmp { left, right, .. } => {
            paths(left, out);
            paths(right, out);
        }
        Expr::In { expr, .. } | Expr::IsNull { expr, .. } => paths(expr, out),
        Expr::And { args } | Expr::Or { args } => args.iter().for_each(|a| paths(a, out)),
        Expr::Not { arg } => paths(arg, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_documented_forms() {
        let e = parse_filter("paid = false AND days_overdue > 0 AND contract.customer.segment IN ('enterprise', 'smb')").expect("parse");
        let mut ps = Vec::new();
        paths(&e, &mut ps);
        assert_eq!(ps.len(), 3);
        assert!(matches!(parse_filter("NOT (status = 'closed' OR severity IS NOT NULL)"), Ok(Expr::Not { .. })));
        assert_eq!(parse_dimension("contract.currency").ok(), Some(vec!["contract".to_string(), "currency".to_string()]));
        assert_eq!(parse_measure("SUM(amount)").ok(), Some(Agg { func: AggFn::Sum, path: Some(vec!["amount".into()]) }));
        assert_eq!(parse_measure("count()").ok(), Some(Agg { func: AggFn::Count, path: None }));
        assert!(parse_filter("name = 'O''Brien'").is_ok());
        assert!(parse_filter("amount >= -5 AND amount < 10.5").is_ok());
    }

    #[test]
    fn rejects_sql_and_garbage() {
        for bad in [
            "SELECT amount FROM invoice",
            "amount > 0; DROP TABLE axiom.entities",
            "amount > 0 -- comment",
            "amount > 0 /* c */",
            "1 = 1 UNION SELECT 1",
            "invoice JOIN contract ON true",
            "pg_sleep(10) IS NULL",
            "amount > (SELECT max(amount) FROM x)",
            "lower(name) = 'x'",
            "amount @> 1",
            "amount = \"x\"",
            "'unterminated",
            "a.",
            "Amount > 1",
            "",
        ] {
            assert!(parse_filter(bad).is_err(), "accepted: {bad}");
        }
        let msg = parse_filter("select 1").err().unwrap_or_default();
        assert!(msg.contains("link paths"), "{msg}");
        assert!(parse_measure("SUM(amount) + 1").is_err());
        assert!(parse_measure("SUM()").is_err());
        assert!(parse_measure("median(amount)").is_err());
        assert!(parse_dimension("a = 1").is_err());
        assert!(parse_filter(&"(".repeat(40)).is_err());
        assert!(parse_filter(&format!("a = '{}'", "x".repeat(2000))).is_err());
    }
}
