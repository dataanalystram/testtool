//! The restricted condition language of `axiom.workflow/v1`.
//!
//! An expression is parsed once (at validation) into a small AST and evaluated against a JSON
//! scope built ONLY from data the run's principal may see (see [`crate::gate`]). There is no code
//! execution: no assignment, no loops, no user-defined functions, no access to anything outside
//! the scope, and a fixed set of pure built-ins. Size, token and nesting limits bound the cost.
//!
//! Semantics are total and fail closed: a missing path is `null`; a type mismatch makes a
//! comparison `false` and arithmetic `null`; division by zero is `null`; integer overflow is
//! `null`. A condition holds only when it evaluates to the boolean `true`.
//!
//! Grammar (lowest precedence first):
//! ```text
//! or   := and ('||' and)*
//! and  := not ('&&' not)*
//! not  := '!' not | cmp
//! cmp  := add (('=='|'!='|'<'|'<='|'>'|'>='|'in') add)?
//! add  := mul (('+'|'-') mul)*
//! mul  := neg (('*'|'/'|'%') neg)*
//! neg  := '-' neg | atom
//! atom := number | string | true | false | null | path | call | '(' or ')' | '[' (or (',' or)*)? ']'
//! path := ident ('.' ident)*         call := ident '(' (or (',' or)*)? ')'
//! ```
//! Built-ins: `len(x)`, `lower(s)`, `upper(s)`, `contains(a, b)`, `starts_with(s, p)`,
//! `ends_with(s, p)`, `is_null(x)`, `coalesce(a, b)`.

use serde_json::{Number, Value};

/// Maximum source length in bytes.
pub const MAX_SOURCE: usize = 2000;
/// Maximum number of tokens.
pub const MAX_TOKENS: usize = 400;
/// Maximum nesting depth of the AST.
pub const MAX_DEPTH: usize = 32;
/// Maximum length of a string a built-in may produce or a literal may hold.
pub const MAX_STRING: usize = 4096;

/// Roots a path may start with.
pub const ROOTS: [&str; 4] = ["trigger", "inputs", "steps", "run"];

const FUNCTIONS: [(&str, usize); 8] = [
    ("len", 1),
    ("lower", 1),
    ("upper", 1),
    ("contains", 2),
    ("starts_with", 2),
    ("ends_with", 2),
    ("is_null", 1),
    ("coalesce", 2),
];

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("expression error at {pos}: {message}")]
pub struct ExprError {
    pub pos: usize,
    pub message: String,
}

fn err<T>(pos: usize, m: impl Into<String>) -> Result<T, ExprError> {
    Err(ExprError { pos, message: m.into() })
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(Number),
    Str(String),
    Ident(String),
    Op(&'static str),
}

const OPS: [&str; 20] = ["==", "!=", "<=", ">=", "&&", "||", "<", ">", "!", "+", "-", "*", "/", "%", "(", ")", "[", "]", ",", "."];

fn lex(src: &str) -> Result<Vec<(usize, Tok)>, ExprError> {
    if src.len() > MAX_SOURCE {
        return err(0, format!("expression longer than {MAX_SOURCE} bytes"));
    }
    let b = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
            i += 1;
            continue;
        }
        if out.len() >= MAX_TOKENS {
            return err(i, format!("more than {MAX_TOKENS} tokens"));
        }
        let start = i;
        if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                i += 1;
            }
            let s = &src[start..i];
            let n = if s.contains('.') {
                s.parse::<f64>().ok().and_then(Number::from_f64)
            } else {
                s.parse::<i64>().ok().map(Number::from)
            };
            match n {
                Some(n) => out.push((start, Tok::Num(n))),
                None => return err(start, "invalid number"),
            }
            continue;
        }
        if c == b'\'' || c == b'"' {
            let q = c;
            i += 1;
            let mut s = String::new();
            loop {
                if i >= b.len() {
                    return err(start, "unterminated string");
                }
                let ch = src[i..].chars().next().unwrap_or('\0');
                if ch as u32 == u32::from(q) {
                    i += 1;
                    break;
                }
                if ch == '\\' {
                    let next = src[i + 1..].chars().next();
                    match next {
                        Some(n @ ('\\' | '\'' | '"')) => {
                            s.push(n);
                            i += 2;
                        }
                        _ => return err(i, "invalid escape"),
                    }
                    continue;
                }
                if ch.is_control() {
                    return err(i, "control character in string");
                }
                s.push(ch);
                i += ch.len_utf8();
            }
            if s.len() > MAX_STRING {
                return err(start, "string literal too long");
            }
            out.push((start, Tok::Str(s)));
            continue;
        }
        if c.is_ascii_lowercase() || c == b'_' {
            while i < b.len() && (b[i].is_ascii_lowercase() || b[i].is_ascii_digit() || b[i] == b'_') {
                i += 1;
            }
            out.push((start, Tok::Ident(src[start..i].to_string())));
            continue;
        }
        match OPS.iter().find(|op| src[i..].starts_with(**op)) {
            Some(op) => {
                out.push((start, Tok::Op(op)));
                i += op.len();
            }
            None => return err(i, format!("unexpected character {:?}", src[i..].chars().next().unwrap_or('?'))),
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Lit(Value),
    Path(Vec<String>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    List(Vec<Expr>),
}

struct Parser {
    toks: Vec<(usize, Tok)>,
    i: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i).map(|(_, t)| t)
    }
    fn pos(&self) -> usize {
        self.toks.get(self.i).map(|(p, _)| *p).unwrap_or(usize::MAX)
    }
    fn eat(&mut self, op: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Op(o)) if *o == op) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn enter(&mut self) -> Result<(), ExprError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH { err(self.pos(), format!("nesting deeper than {MAX_DEPTH}")) } else { Ok(()) }
    }
    fn or(&mut self) -> Result<Expr, ExprError> {
        self.enter()?;
        let mut l = self.and()?;
        while self.eat("||") {
            let r = self.and()?;
            l = Expr::Bin(BinOp::Or, Box::new(l), Box::new(r));
        }
        self.depth -= 1;
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, ExprError> {
        let mut l = self.not()?;
        while self.eat("&&") {
            let r = self.not()?;
            l = Expr::Bin(BinOp::And, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, ExprError> {
        if self.eat("!") {
            self.enter()?;
            let e = self.not()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(e)));
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, ExprError> {
        let l = self.add()?;
        let op = match self.peek() {
            Some(Tok::Op("==")) => BinOp::Eq,
            Some(Tok::Op("!=")) => BinOp::Ne,
            Some(Tok::Op("<")) => BinOp::Lt,
            Some(Tok::Op("<=")) => BinOp::Le,
            Some(Tok::Op(">")) => BinOp::Gt,
            Some(Tok::Op(">=")) => BinOp::Ge,
            Some(Tok::Ident(s)) if s == "in" => BinOp::In,
            _ => return Ok(l),
        };
        self.i += 1;
        let r = self.add()?;
        Ok(Expr::Bin(op, Box::new(l), Box::new(r)))
    }
    fn add(&mut self) -> Result<Expr, ExprError> {
        let mut l = self.mul()?;
        loop {
            let op = if self.eat("+") {
                BinOp::Add
            } else if self.eat("-") {
                BinOp::Sub
            } else {
                return Ok(l);
            };
            let r = self.mul()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
    }
    fn mul(&mut self) -> Result<Expr, ExprError> {
        let mut l = self.neg()?;
        loop {
            let op = if self.eat("*") {
                BinOp::Mul
            } else if self.eat("/") {
                BinOp::Div
            } else if self.eat("%") {
                BinOp::Rem
            } else {
                return Ok(l);
            };
            let r = self.neg()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
    }
    fn neg(&mut self) -> Result<Expr, ExprError> {
        if self.eat("-") {
            self.enter()?;
            let e = self.neg()?;
            self.depth -= 1;
            return Ok(Expr::Neg(Box::new(e)));
        }
        self.atom()
    }
    fn args(&mut self, close: &str) -> Result<Vec<Expr>, ExprError> {
        let mut out = Vec::new();
        if self.eat(close) {
            return Ok(out);
        }
        loop {
            out.push(self.or()?);
            if self.eat(close) {
                return Ok(out);
            }
            if !self.eat(",") {
                return err(self.pos(), format!("expected ',' or '{close}'"));
            }
        }
    }
    fn atom(&mut self) -> Result<Expr, ExprError> {
        let pos = self.pos();
        let Some(t) = self.peek().cloned() else { return err(pos, "unexpected end of expression") };
        self.i += 1;
        match t {
            Tok::Num(n) => Ok(Expr::Lit(Value::Number(n))),
            Tok::Str(s) => Ok(Expr::Lit(Value::String(s))),
            Tok::Op("(") => {
                let e = self.or()?;
                if !self.eat(")") {
                    return err(self.pos(), "expected ')'");
                }
                Ok(e)
            }
            Tok::Op("[") => {
                self.enter()?;
                let items = self.args("]")?;
                self.depth -= 1;
                Ok(Expr::List(items))
            }
            Tok::Ident(id) => match id.as_str() {
                "true" => Ok(Expr::Lit(Value::Bool(true))),
                "false" => Ok(Expr::Lit(Value::Bool(false))),
                "null" => Ok(Expr::Lit(Value::Null)),
                "in" => err(pos, "unexpected 'in'"),
                _ if self.eat("(") => {
                    let Some((_, arity)) = FUNCTIONS.iter().find(|(f, _)| *f == id) else {
                        return err(pos, format!("unknown function {id}"));
                    };
                    self.enter()?;
                    let args = self.args(")")?;
                    self.depth -= 1;
                    if args.len() != *arity {
                        return err(pos, format!("{id} takes {arity} argument(s)"));
                    }
                    Ok(Expr::Call(id, args))
                }
                _ => {
                    if !ROOTS.contains(&id.as_str()) {
                        return err(pos, format!("unknown name {id}; paths start with one of {}", ROOTS.join(", ")));
                    }
                    let mut path = vec![id];
                    while self.eat(".") {
                        match self.peek().cloned() {
                            Some(Tok::Ident(s)) => {
                                self.i += 1;
                                path.push(s);
                            }
                            _ => return err(self.pos(), "expected a name after '.'"),
                        }
                    }
                    if path.len() > 8 {
                        return err(pos, "path longer than 8 segments");
                    }
                    Ok(Expr::Path(path))
                }
            },
            Tok::Op(o) => err(pos, format!("unexpected '{o}'")),
        }
    }
}

/// Parse an expression (validates syntax, names, function arities and limits).
pub fn parse(src: &str) -> Result<Expr, ExprError> {
    let toks = lex(src)?;
    if toks.is_empty() {
        return err(0, "empty expression");
    }
    let mut p = Parser { toks, i: 0, depth: 0 };
    let e = p.or()?;
    if p.i != p.toks.len() {
        return err(p.pos(), "unexpected trailing input");
    }
    Ok(e)
}

impl Expr {
    /// Every path the expression reads (for validation and documentation).
    pub fn paths(&self) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        self.collect(&mut out);
        out
    }
    fn collect(&self, out: &mut Vec<Vec<String>>) {
        match self {
            Expr::Lit(_) => {}
            Expr::Path(p) => out.push(p.clone()),
            Expr::Not(e) | Expr::Neg(e) => e.collect(out),
            Expr::Bin(_, a, b) => {
                a.collect(out);
                b.collect(out);
            }
            Expr::Call(_, a) | Expr::List(a) => a.iter().for_each(|e| e.collect(out)),
        }
    }

    /// Evaluate against `scope` (an object whose keys are the roots). Total: never panics.
    pub fn eval(&self, scope: &Value) -> Value {
        match self {
            Expr::Lit(v) => v.clone(),
            Expr::Path(p) => {
                let mut cur = scope;
                for seg in p {
                    match cur.get(seg) {
                        Some(v) => cur = v,
                        None => return Value::Null,
                    }
                }
                cur.clone()
            }
            Expr::Not(e) => match e.eval(scope) {
                Value::Bool(b) => Value::Bool(!b),
                _ => Value::Null,
            },
            Expr::Neg(e) => match e.eval(scope) {
                Value::Number(n) => match n.as_i64() {
                    Some(i) => i.checked_neg().map(|x| Value::Number(x.into())).unwrap_or(Value::Null),
                    None => n.as_f64().and_then(|f| Number::from_f64(-f)).map(Value::Number).unwrap_or(Value::Null),
                },
                _ => Value::Null,
            },
            Expr::Bin(BinOp::And, a, b) => match a.eval(scope) {
                Value::Bool(false) => Value::Bool(false),
                Value::Bool(true) => match b.eval(scope) {
                    Value::Bool(x) => Value::Bool(x),
                    _ => Value::Null,
                },
                _ => Value::Null,
            },
            Expr::Bin(BinOp::Or, a, b) => match a.eval(scope) {
                Value::Bool(true) => Value::Bool(true),
                Value::Bool(false) => match b.eval(scope) {
                    Value::Bool(x) => Value::Bool(x),
                    _ => Value::Null,
                },
                _ => Value::Null,
            },
            Expr::Bin(op, a, b) => binary(*op, &a.eval(scope), &b.eval(scope)),
            Expr::Call(f, args) => {
                let v: Vec<Value> = args.iter().map(|a| a.eval(scope)).collect();
                call(f, &v)
            }
            Expr::List(items) => Value::Array(items.iter().map(|e| e.eval(scope)).collect()),
        }
    }

    /// A condition holds only when the expression is exactly `true` (fail closed).
    pub fn holds(&self, scope: &Value) -> bool {
        self.eval(scope) == Value::Bool(true)
    }
}

fn num(v: &Value) -> Option<&Number> {
    match v {
        Value::Number(n) => Some(n),
        _ => None,
    }
}

fn cmp_values(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(i), Some(j)) => Some(i.cmp(&j)),
            _ => x.as_f64()?.partial_cmp(&y.as_f64()?),
        },
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(_), Value::Number(_)) => cmp_values(a, b) == Some(std::cmp::Ordering::Equal),
        _ => a == b,
    }
}

fn arith(op: BinOp, x: &Number, y: &Number) -> Value {
    if let (Some(i), Some(j)) = (x.as_i64(), y.as_i64()) {
        let r = match op {
            BinOp::Add => i.checked_add(j),
            BinOp::Sub => i.checked_sub(j),
            BinOp::Mul => i.checked_mul(j),
            BinOp::Div => i.checked_div(j),
            BinOp::Rem => i.checked_rem(j),
            _ => None,
        };
        return r.map(|v| Value::Number(v.into())).unwrap_or(Value::Null);
    }
    let (Some(f), Some(g)) = (x.as_f64(), y.as_f64()) else { return Value::Null };
    let r = match op {
        BinOp::Add => f + g,
        BinOp::Sub => f - g,
        BinOp::Mul => f * g,
        BinOp::Div if g != 0.0 => f / g,
        BinOp::Rem if g != 0.0 => f % g,
        _ => return Value::Null,
    };
    Number::from_f64(r).map(Value::Number).unwrap_or(Value::Null)
}

fn binary(op: BinOp, a: &Value, b: &Value) -> Value {
    use std::cmp::Ordering::*;
    match op {
        BinOp::Eq => Value::Bool(equal(a, b)),
        BinOp::Ne => Value::Bool(!equal(a, b)),
        BinOp::Lt => Value::Bool(cmp_values(a, b) == Some(Less)),
        BinOp::Le => Value::Bool(matches!(cmp_values(a, b), Some(Less | Equal))),
        BinOp::Gt => Value::Bool(cmp_values(a, b) == Some(Greater)),
        BinOp::Ge => Value::Bool(matches!(cmp_values(a, b), Some(Greater | Equal))),
        BinOp::In => match b {
            Value::Array(items) => Value::Bool(items.iter().any(|x| equal(a, x))),
            Value::String(s) => match a {
                Value::String(n) => Value::Bool(s.contains(n.as_str())),
                _ => Value::Bool(false),
            },
            _ => Value::Bool(false),
        },
        BinOp::Add => match (a, b) {
            (Value::String(x), Value::String(y)) if x.len() + y.len() <= MAX_STRING => Value::String(format!("{x}{y}")),
            _ => match (num(a), num(b)) {
                (Some(x), Some(y)) => arith(op, x, y),
                _ => Value::Null,
            },
        },
        BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => match (num(a), num(b)) {
            (Some(x), Some(y)) => arith(op, x, y),
            _ => Value::Null,
        },
        BinOp::And | BinOp::Or => Value::Null,
    }
}

fn call(f: &str, a: &[Value]) -> Value {
    let s = |i: usize| a.get(i).and_then(Value::as_str);
    match f {
        "len" => match a.first() {
            Some(Value::String(x)) => Value::from(x.chars().count()),
            Some(Value::Array(x)) => Value::from(x.len()),
            Some(Value::Object(x)) => Value::from(x.len()),
            _ => Value::Null,
        },
        "lower" => s(0).map(|x| Value::String(x.to_lowercase())).unwrap_or(Value::Null),
        "upper" => s(0).map(|x| Value::String(x.to_uppercase())).unwrap_or(Value::Null),
        "contains" => match (a.first(), a.get(1)) {
            (Some(Value::String(x)), Some(Value::String(y))) => Value::Bool(x.contains(y.as_str())),
            (Some(Value::Array(x)), Some(y)) => Value::Bool(x.iter().any(|v| equal(v, y))),
            _ => Value::Bool(false),
        },
        "starts_with" => match (s(0), s(1)) {
            (Some(x), Some(y)) => Value::Bool(x.starts_with(y)),
            _ => Value::Bool(false),
        },
        "ends_with" => match (s(0), s(1)) {
            (Some(x), Some(y)) => Value::Bool(x.ends_with(y)),
            _ => Value::Bool(false),
        },
        "is_null" => Value::Bool(a.first().is_none_or(Value::is_null)),
        "coalesce" => match a.first() {
            Some(Value::Null) | None => a.get(1).cloned().unwrap_or(Value::Null),
            Some(v) => v.clone(),
        },
        _ => Value::Null,
    }
}
