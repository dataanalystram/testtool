//! Secure metric evaluation over the caller's [`Snapshot`](crate::snapshot::Snapshot).
//!
//! Rows are the VISIBLE objects of the source type; link paths follow only links whose two
//! endpoints are visible; a property withheld from the caller is "withheld", never read. A row
//! whose filter cannot be decided because an input is withheld is excluded and counted in
//! `incomplete_inputs` (the object itself is visible, so the count reveals nothing hidden).
//! Hidden objects therefore cannot change any group, count, sum, min, max or average.
//!
//! Link hops follow `fact` links only, unless the definition opts in with `include_inferred`
//! (then `inferred` links too, and the result is labelled INFERRED). `predicted` links are never
//! followed. A skipped non-fact link is counted in `non_fact_links_skipped`.
//!
//! The result's markings are the union over every object READ, including the objects (and link
//! hops) a filter examined on rows it then excluded, because those rows shape the counts.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use axiom_ontology::VisibleObject;
use serde::Serialize;
use serde_json::{Number, Value, json};
use uuid::Uuid;

use super::expr::{AggFn, CmpOp, Expr, Lit};
use super::{CompiledMetric, ResolvedPath};
use crate::IntelError;
use crate::calc::Ctx;
use crate::explain::{Explanation, InputRef};
use crate::label::Label;
use crate::snapshot::Props;

/// Most inputs listed in a metric explanation (the counts are always exact).
pub const MAX_EXPLAINED_INPUTS: usize = 500;

#[derive(Debug, Clone, PartialEq)]
enum Val {
    V(Value),
    Null,
    Withheld,
}

/// One output row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MetricRow {
    pub dimensions: BTreeMap<String, Value>,
    pub measures: BTreeMap<String, Value>,
}

/// The result of evaluating one metric version for one caller.
#[derive(Debug, Clone, Serialize)]
pub struct MetricResult {
    pub name: String,
    pub version: i32,
    pub certified: bool,
    pub spec_sha256: String,
    pub label: Label,
    pub rows: Vec<MetricRow>,
    /// Visible source objects examined.
    pub inputs_considered: usize,
    /// Rows that passed the filter.
    pub inputs_matched: usize,
    /// Visible rows whose filter, dimension or measure needed a withheld value.
    pub incomplete_inputs: usize,
    /// Link hops not followed because the link is not `fact` (or `inferred` without opt-in).
    pub non_fact_links_skipped: usize,
    /// Whether the definition opted in to inferred links.
    pub include_inferred: bool,
    pub markings: BTreeSet<String>,
    pub explanation: Explanation,
}

struct Row<'a> {
    obj: &'a VisibleObject,
    touched: BTreeSet<Uuid>,
    label: Label,
    withheld: bool,
    include_inferred: bool,
    skipped: BTreeSet<Uuid>,
}

impl<'a> Row<'a> {
    /// Whether a hop may follow a link with this assertion level.
    fn follows(&self, assertion: &str) -> bool {
        match Label::of_assertion(assertion) {
            Label::Fact => true,
            Label::Inferred => self.include_inferred,
            _ => false,
        }
    }

    fn get(&mut self, ctx: &Ctx<'a>, r: &ResolvedPath) -> Val {
        let mut cur = self.obj;
        for h in &r.hops {
            let candidates: Vec<_> = if h.forward {
                ctx.snap.outgoing(cur.object.id, &h.link_type).collect()
            } else {
                ctx.snap.incoming(cur.object.id, &h.link_type).collect()
            };
            let mut next = None;
            for (l, o) in candidates {
                // Every object a hop looks at is read, followed or not (markings are a union).
                self.touched.insert(o.object.id);
                if self.follows(&l.assertion) {
                    next = Some((l, o));
                    break;
                }
                self.skipped.insert(l.id);
            }
            // A missing link, a link to a hidden object and a non-fact link are the same: null.
            let Some((l, o)) = next else { return Val::Null };
            self.label = self.label.weakest(Label::of_assertion(&l.assertion));
            self.touched.insert(o.object.id);
            cur = o;
        }
        if cur.redacted(&r.property) {
            self.withheld = true;
            return Val::Withheld;
        }
        match cur.prop(&r.property) {
            None | Some(Value::Null) => Val::Null,
            Some(v) => Val::V(v.clone()),
        }
    }
}

fn lit_value(l: &Lit) -> Val {
    match l {
        Lit::Null => Val::Null,
        Lit::Bool(b) => Val::V(Value::Bool(*b)),
        Lit::Int(i) => Val::V(json!(i)),
        Lit::Dec(d) => Number::from_f64(*d).map_or(Val::Null, |n| Val::V(Value::Number(n))),
        Lit::Str(s) => Val::V(Value::String(s.clone())),
    }
}

fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(i), Some(j)) => Some(i.cmp(&j)),
            _ => x.as_f64()?.partial_cmp(&y.as_f64()?),
        },
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// Three-valued filter evaluation: `None` = unknown (null / withheld input).
fn truth<'a>(row: &mut Row<'a>, ctx: &Ctx<'a>, m: &CompiledMetric, e: &Expr) -> Option<bool> {
    let operand = |row: &mut Row<'a>, e: &Expr| -> Val {
        match e {
            Expr::Path { path } => m.paths.get(path).map_or(Val::Null, |r| row.get(ctx, r)),
            Expr::Lit { lit } => lit_value(lit),
            _ => Val::Null,
        }
    };
    match e {
        Expr::Lit { lit: Lit::Bool(b) } => Some(*b),
        Expr::Lit { .. } => None,
        Expr::Path { .. } => match operand(&mut *row, e) {
            Val::V(Value::Bool(b)) => Some(b),
            _ => None,
        },
        Expr::Not { arg } => truth(row, ctx, m, arg).map(|b| !b),
        Expr::And { args } => {
            let mut unknown = false;
            for a in args {
                match truth(row, ctx, m, a) {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    Some(true) => {}
                }
            }
            if unknown { None } else { Some(true) }
        }
        Expr::Or { args } => {
            let mut unknown = false;
            for a in args {
                match truth(row, ctx, m, a) {
                    Some(true) => return Some(true),
                    None => unknown = true,
                    Some(false) => {}
                }
            }
            if unknown { None } else { Some(false) }
        }
        Expr::IsNull { expr, negated } => match operand(&mut *row, expr) {
            Val::Withheld => None,
            Val::Null => Some(!negated),
            Val::V(_) => Some(*negated),
        },
        Expr::In { expr, list } => match operand(&mut *row, expr) {
            Val::V(v) => {
                let mut unknown = false;
                for l in list {
                    match lit_value(l) {
                        Val::V(x) if compare(&v, &x) == Some(Ordering::Equal) => return Some(true),
                        Val::V(_) => {}
                        _ => unknown = true,
                    }
                }
                if unknown { None } else { Some(false) }
            }
            _ => None,
        },
        Expr::Cmp { left, cmp, right } => {
            let (Val::V(a), Val::V(b)) = (operand(&mut *row, left), operand(&mut *row, right)) else { return None };
            let o = compare(&a, &b)?;
            Some(match cmp {
                CmpOp::Eq => o == Ordering::Equal,
                CmpOp::Ne => o != Ordering::Equal,
                CmpOp::Lt => o == Ordering::Less,
                CmpOp::Le => o != Ordering::Greater,
                CmpOp::Gt => o == Ordering::Greater,
                CmpOp::Ge => o != Ordering::Less,
            })
        }
    }
}

#[derive(Default)]
struct Acc {
    count: i64,
    int_sum: i128,
    dec_sum: f64,
    is_dec: bool,
    non_null: i64,
    distinct: BTreeSet<String>,
    best: Option<Value>,
}

/// Evaluate a compiled metric for the caller of `ctx`.
pub fn evaluate(m: &CompiledMetric, ctx: &Ctx<'_>, version: i32, certified: bool) -> Result<MetricResult, IntelError> {
    // group key (canonical JSON of the dimension values) -> (dimension values, accumulators)
    let mut groups: BTreeMap<String, (Vec<Value>, Vec<Acc>)> = BTreeMap::new();
    let mut considered = 0usize;
    let mut matched = 0usize;
    let mut incomplete = 0usize;
    let mut label = Label::Derived;
    let mut touched_all: BTreeSet<Uuid> = BTreeSet::new();
    let mut skipped_all: BTreeSet<Uuid> = BTreeSet::new();
    let mut exp = Explanation::new(&format!("metric:{}", m.spec.name), u32::try_from(version).unwrap_or(0), Label::Derived, "");
    let mut explained = 0usize;
    for obj in ctx.snap.of_type(&m.spec.source) {
        considered += 1;
        let mut row = Row {
            obj,
            touched: BTreeSet::from([obj.object.id]),
            label: Label::Derived,
            withheld: false,
            include_inferred: m.spec.include_inferred,
            skipped: BTreeSet::new(),
        };
        if let Some(f) = &m.filter
            && truth(&mut row, ctx, m, f) != Some(true)
        {
            if row.withheld {
                incomplete += 1;
            }
            // The excluded row was still read: it shaped the counts, so it marks the result.
            touched_all.extend(row.touched);
            skipped_all.extend(row.skipped);
            continue;
        }
        matched += 1;
        let dims: Vec<Value> = m
            .dimensions
            .iter()
            .map(|(_, r)| match row.get(ctx, r) {
                Val::V(v) => v,
                Val::Null | Val::Withheld => Value::Null,
            })
            .collect();
        let key = serde_json::to_string(&dims).unwrap_or_default();
        let entry = groups.entry(key).or_insert_with(|| (dims, m.measures.iter().map(|_| Acc::default()).collect()));
        for (cm, acc) in m.measures.iter().zip(entry.1.iter_mut()) {
            acc.count += 1;
            let Some(r) = &cm.path else { continue };
            let v = match row.get(ctx, r) {
                Val::V(v) => v,
                Val::Null | Val::Withheld => continue,
            };
            acc.non_null += 1;
            match cm.func {
                AggFn::Count => {}
                AggFn::CountDistinct => {
                    acc.distinct.insert(v.to_string());
                }
                AggFn::Sum | AggFn::Avg => match (v.as_i64(), v.as_f64()) {
                    (Some(i), _) if !acc.is_dec => {
                        acc.int_sum = acc
                            .int_sum
                            .checked_add(i128::from(i))
                            .ok_or_else(|| IntelError::Overflow(format!("metric {}", m.spec.name)))?;
                    }
                    (_, Some(f)) => {
                        if !acc.is_dec {
                            acc.is_dec = true;
                            acc.dec_sum = acc.int_sum as f64;
                        }
                        acc.dec_sum += f;
                    }
                    _ => acc.non_null -= 1,
                },
                AggFn::Min | AggFn::Max => {
                    let better = match &acc.best {
                        None => true,
                        Some(b) => match compare(&v, b) {
                            Some(Ordering::Less) => cm.func == AggFn::Min,
                            Some(Ordering::Greater) => cm.func == AggFn::Max,
                            _ => false,
                        },
                    };
                    if better {
                        acc.best = Some(v);
                    }
                }
            }
        }
        if row.withheld {
            incomplete += 1;
        }
        label = label.weakest(row.label);
        if explained < MAX_EXPLAINED_INPUTS {
            exp.inputs.push(InputRef {
                object_id: obj.object.id,
                object_type: obj.object.object_type.clone(),
                property: None,
                value: None,
                label: Label::Fact,
            });
            exp.evidence.extend(obj.evidence_ref());
            explained += 1;
        }
        touched_all.extend(row.touched);
        skipped_all.extend(row.skipped);
    }
    let mut rows = Vec::new();
    for (_, (dims, accs)) in groups {
        let dimensions = m.dimensions.iter().map(|(n, _)| n.clone()).zip(dims).collect();
        let mut measures = BTreeMap::new();
        for (cm, acc) in m.measures.iter().zip(accs) {
            let v = match cm.func {
                AggFn::Count => json!(acc.count),
                AggFn::CountDistinct => json!(acc.distinct.len()),
                // A sum over no visible value is unknown, not zero.
                AggFn::Sum if acc.non_null == 0 => Value::Null,
                AggFn::Sum if acc.is_dec => Number::from_f64(acc.dec_sum).map_or(Value::Null, Value::Number),
                AggFn::Sum => match i64::try_from(acc.int_sum) {
                    Ok(v) => json!(v),
                    Err(_) => return Err(IntelError::Overflow(format!("metric {}", m.spec.name))),
                },
                AggFn::Avg if acc.non_null == 0 => Value::Null,
                AggFn::Avg => {
                    let total = if acc.is_dec { acc.dec_sum } else { acc.int_sum as f64 };
                    let n = acc.non_null as f64;
                    Number::from_f64(total / n).map_or(Value::Null, Value::Number)
                }
                AggFn::Min | AggFn::Max => acc.best.unwrap_or(Value::Null),
            };
            measures.insert(cm.name.clone(), v);
        }
        rows.push(MetricRow { dimensions, measures });
    }
    exp.label = label;
    exp.statement = format!(
        "{}: {} row(s) from {matched} of {considered} visible {} object(s){}",
        m.spec.name,
        rows.len(),
        m.spec.source,
        if considered > explained && explained == MAX_EXPLAINED_INPUTS { " (inputs list truncated)" } else { "" }
    );
    exp.parameters.insert("spec_sha256".into(), Value::String(m.spec_sha256.clone()));
    exp.normalise();
    let markings = ctx.markings(&touched_all);
    Ok(MetricResult {
        name: m.spec.name.clone(),
        version,
        certified,
        spec_sha256: m.spec_sha256.clone(),
        label,
        rows,
        inputs_considered: considered,
        inputs_matched: matched,
        incomplete_inputs: incomplete,
        non_fact_links_skipped: skipped_all.len(),
        include_inferred: m.spec.include_inferred,
        markings,
        explanation: exp,
    })
}
