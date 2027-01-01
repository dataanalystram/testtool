//! Exact fixed-point decimal for every amount that crosses a workstream boundary (model cost,
//! data-quality ratios, identity-link confidence, expected outcome effect). Contracts 0.3.0,
//! register item CB-1.
//!
//! Shape follows the outcomes crate's value-ledger decimal: an `i128` scaled by 10^6 (PostgreSQL
//! `numeric(38, 6)`). The JSON wire form is a string with exactly six fractional digits
//! (`"960.000000"`); integers and decimal strings with up to six fractional digits are accepted on
//! input, JSON floats are always rejected. No `f32`/`f64` for any value that can reach a ledger.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Fractional digits held by [`Decimal`].
pub const DECIMAL_SCALE: u32 = 6;
/// At most this many integer digits (`numeric(38, 6)` leaves 32).
pub const DECIMAL_MAX_INT_DIGITS: usize = 32;
/// JSON Schema pattern of the wire string.
pub const DECIMAL_PATTERN: &str = r"^-?[0-9]{1,32}(\.[0-9]{1,6})?$";
const ONE: i128 = 1_000_000;
/// Largest magnitude of the raw scaled value: `numeric(38, 6)` holds at most 38 digits, so
/// `|raw| <= 10^38 - 1`. Every constructor and checked operation keeps a [`Decimal`] inside it, so
/// its wire string always parses back (at most [`DECIMAL_MAX_INT_DIGITS`] integer digits).
pub const DECIMAL_MAX_RAW: i128 = 99_999_999_999_999_999_999_999_999_999_999_999_999;

/// Parse or arithmetic error of [`Decimal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecimalError {
    Parse(String),
    Overflow,
}

impl fmt::Display for DecimalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecimalError::Parse(s) => write!(f, "not a decimal number: {s}"),
            DecimalError::Overflow => f.write_str("decimal overflow"),
        }
    }
}

impl std::error::Error for DecimalError {}

/// A fixed-point decimal with [`DECIMAL_SCALE`] fractional digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Decimal(i128);

impl Decimal {
    pub const ZERO: Decimal = Decimal(0);
    pub const ONE: Decimal = Decimal(ONE);

    pub fn from_int(v: i64) -> Self {
        Decimal(i128::from(v) * ONE)
    }

    /// The raw scaled value (value * 10^6).
    pub const fn raw(self) -> i128 {
        self.0
    }

    /// Largest representable value (`99999999999999999999999999999999.999999`).
    pub const MAX: Decimal = Decimal(DECIMAL_MAX_RAW);
    /// Smallest representable value.
    pub const MIN: Decimal = Decimal(-DECIMAL_MAX_RAW);

    /// Build from a raw scaled value (value * 10^6), rejecting one outside `numeric(38, 6)`.
    pub const fn try_from_raw(raw: i128) -> Result<Self, DecimalError> {
        if raw.unsigned_abs() > DECIMAL_MAX_RAW.unsigned_abs() {
            return Err(DecimalError::Overflow);
        }
        Ok(Decimal(raw))
    }

    /// Build from a raw scaled value (value * 10^6).
    ///
    /// # Panics
    /// When `|raw| > DECIMAL_MAX_RAW`; use [`Decimal::try_from_raw`] for untrusted input.
    pub const fn from_raw(raw: i128) -> Self {
        assert!(raw.unsigned_abs() <= DECIMAL_MAX_RAW.unsigned_abs(), "Decimal::from_raw: raw value outside numeric(38, 6)");
        Decimal(raw)
    }

    pub fn is_negative(self) -> bool {
        self.0 < 0
    }

    /// Checked addition: an overflow is an error, never a wrapped or saturated value.
    pub fn checked_add(self, other: Decimal) -> Result<Decimal, DecimalError> {
        self.0.checked_add(other.0).ok_or(DecimalError::Overflow).and_then(Decimal::try_from_raw)
    }

    pub fn checked_sub(self, other: Decimal) -> Result<Decimal, DecimalError> {
        self.0.checked_sub(other.0).ok_or(DecimalError::Overflow).and_then(Decimal::try_from_raw)
    }

    /// True when `0 <= self <= 1` (ratios, confidences).
    pub fn is_unit_interval(self) -> bool {
        self.0 >= 0 && self.0 <= ONE
    }
}

impl FromStr for Decimal {
    type Err = DecimalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || DecimalError::Parse(s.chars().take(64).collect());
        let (neg, body) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let (int_part, frac_part) = match body.split_once('.') {
            Some((i, f)) => (i, f),
            None => (body, ""),
        };
        if int_part.is_empty() || int_part.len() > DECIMAL_MAX_INT_DIGITS || !int_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err());
        }
        if body.contains('.') && (frac_part.is_empty() || frac_part.len() > DECIMAL_SCALE as usize) {
            return Err(err());
        }
        if !frac_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err());
        }
        let int_val: i128 = int_part.parse().map_err(|_| err())?;
        let mut frac_val: i128 = 0;
        if !frac_part.is_empty() {
            frac_val = frac_part.parse().map_err(|_| err())?;
            for _ in frac_part.len()..DECIMAL_SCALE as usize {
                frac_val *= 10;
            }
        }
        let raw = int_val.checked_mul(ONE).and_then(|v| v.checked_add(frac_val)).ok_or(DecimalError::Overflow)?;
        Ok(Decimal(if neg { -raw } else { raw }))
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let abs = self.0.unsigned_abs();
        let one = ONE.unsigned_abs();
        write!(f, "{sign}{}.{:06}", abs / one, abs % one)
    }
}

impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

struct DecimalVisitor;

impl Visitor<'_> for DecimalVisitor {
    type Value = Decimal;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a decimal string with at most 6 fractional digits, or an integer")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Decimal, E> {
        v.parse().map_err(E::custom)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Decimal, E> {
        Ok(Decimal::from_int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Decimal, E> {
        i128::from(v).checked_mul(ONE).map(Decimal).ok_or_else(|| E::custom(DecimalError::Overflow))
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Decimal, E> {
        Err(E::custom("floating-point numbers are not accepted for decimal amounts; send a string"))
    }
}

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(DecimalVisitor)
    }
}

impl JsonSchema for Decimal {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("Decimal")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": DECIMAL_PATTERN,
            "description": "Exact decimal, numeric(38, 6). Wire form is a string with six fractional digits; floats are rejected."
        })
    }
}
