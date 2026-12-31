//! Exact decimal amounts. No floating point anywhere in a value that can reach the ledger.
//!
//! [`Decimal`] is a fixed-point number with six fractional digits held in an `i128` (the
//! PostgreSQL column is `numeric(38, 6)`). Arithmetic is checked: an overflow is an error, never a
//! wrapped or saturated value. Multiplication and division truncate toward zero, so a computed
//! fee is never rounded up. On the wire a `Decimal` is a JSON string (`"960.000000"`); integers
//! are also accepted on input, floats never.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Fractional digits held by [`Decimal`].
pub const SCALE: u32 = 6;
const ONE: i128 = 1_000_000;
/// At most this many integer digits (keeps every product of two in-range values checkable).
pub const MAX_INT_DIGITS: usize = 24;

/// Errors of decimal parsing and arithmetic.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MoneyError {
    #[error("not a decimal number: {0}")]
    Parse(String),
    #[error("arithmetic overflow")]
    Overflow,
    #[error("unsupported currency: {0}")]
    Currency(String),
}

/// A fixed-point decimal with [`SCALE`] fractional digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Decimal(i128);

impl Decimal {
    pub const ZERO: Decimal = Decimal(0);

    /// An integer value.
    pub fn from_int(v: i64) -> Self {
        Decimal(i128::from(v) * ONE)
    }

    /// The raw scaled value (value * 10^6).
    pub fn raw(self) -> i128 {
        self.0
    }

    pub fn from_raw(raw: i128) -> Self {
        Decimal(raw)
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub fn is_positive(self) -> bool {
        self.0 > 0
    }

    pub fn is_negative(self) -> bool {
        self.0 < 0
    }

    pub fn checked_add(self, o: Decimal) -> Result<Decimal, MoneyError> {
        self.0.checked_add(o.0).map(Decimal).ok_or(MoneyError::Overflow)
    }

    pub fn checked_sub(self, o: Decimal) -> Result<Decimal, MoneyError> {
        self.0.checked_sub(o.0).map(Decimal).ok_or(MoneyError::Overflow)
    }

    pub fn checked_neg(self) -> Result<Decimal, MoneyError> {
        self.0.checked_neg().map(Decimal).ok_or(MoneyError::Overflow)
    }

    pub fn checked_abs(self) -> Result<Decimal, MoneyError> {
        self.0.checked_abs().map(Decimal).ok_or(MoneyError::Overflow)
    }

    /// Product, truncated toward zero to six fractional digits.
    pub fn checked_mul(self, o: Decimal) -> Result<Decimal, MoneyError> {
        self.0.checked_mul(o.0).map(|p| Decimal(p / ONE)).ok_or(MoneyError::Overflow)
    }

    /// Quotient by an integer, truncated toward zero. Division by zero is an error.
    pub fn checked_div_int(self, d: i128) -> Result<Decimal, MoneyError> {
        if d == 0 {
            return Err(MoneyError::Overflow);
        }
        self.0.checked_div(d).map(Decimal).ok_or(MoneyError::Overflow)
    }

    /// `self * 10_000 / denominator` as an integer number of basis points, truncated toward
    /// zero. `None` when the denominator is zero.
    pub fn ratio_bp(self, denominator: Decimal) -> Option<i64> {
        if denominator.0 == 0 {
            return None;
        }
        let n = self.0.checked_mul(10_000)?;
        i64::try_from(n / denominator.0).ok()
    }

    /// Truncate toward zero to `digits` fractional digits (`digits` <= 6).
    pub fn truncate_to(self, digits: u32) -> Decimal {
        if digits >= SCALE {
            return self;
        }
        let step = 10_i128.pow(SCALE - digits);
        Decimal(self.0 / step * step)
    }

    /// Whether the value has no digits below `digits` fractional digits (a whole number of
    /// minor units for a currency with that exponent).
    pub fn is_whole_in(self, digits: u32) -> bool {
        self.truncate_to(digits) == self
    }

    /// Parse an exact decimal string: `-?[0-9]{1,24}(\.[0-9]{1,6})?`.
    pub fn parse(s: &str) -> Result<Decimal, MoneyError> {
        let bad = || MoneyError::Parse(s.chars().take(40).collect());
        let (neg, body) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let (int, frac) = match body.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (body, None),
        };
        if int.is_empty() || int.len() > MAX_INT_DIGITS || !int.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let mut raw: i128 = int.parse::<i128>().map_err(|_| bad())?.checked_mul(ONE).ok_or_else(bad)?;
        if let Some(f) = frac {
            if f.is_empty() || f.len() > SCALE as usize || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            let padded = format!("{f:0<6}");
            raw = raw.checked_add(padded.parse::<i128>().map_err(|_| bad())?).ok_or_else(bad)?;
        }
        Ok(Decimal(if neg { -raw } else { raw }))
    }

    /// A JSON number from a metric result: integers exactly; a float only through its shortest
    /// round-trip decimal text (values beyond 24 integer digits are refused).
    pub fn from_json_number(v: &serde_json::Value) -> Option<Decimal> {
        if let Some(i) = v.as_i64() {
            return Some(Decimal::from_int(i));
        }
        if v.is_u64() {
            return None;
        }
        let f = v.as_f64()?;
        if !f.is_finite() {
            return None;
        }
        Decimal::parse(&format!("{f}")).ok()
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

impl FromStr for Decimal {
    type Err = MoneyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Decimal::parse(s)
    }
}

impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

struct DecimalVisitor;

impl Visitor<'_> for DecimalVisitor {
    type Value = Decimal;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a decimal string such as \"12.50\" or an integer")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Decimal, E> {
        Decimal::parse(v).map_err(E::custom)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Decimal, E> {
        Ok(Decimal::from_int(v))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Decimal, E> {
        i64::try_from(v).map(Decimal::from_int).map_err(|_| E::custom("integer out of range"))
    }
    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Decimal, E> {
        Err(E::custom("floating-point numbers are not accepted; send the amount as a decimal string"))
    }
}

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Decimal, D::Error> {
        d.deserialize_any(DecimalVisitor)
    }
}

/// ISO 4217 minor-unit exponent of the currencies this milestone accepts. Anything else is
/// refused rather than guessed.
pub fn currency_exponent(code: &str) -> Option<u32> {
    Some(match code {
        "EUR" | "USD" | "GBP" | "CHF" | "SEK" | "NOK" | "DKK" | "CAD" | "AUD" | "NZD" | "INR" | "SGD" | "PLN" => 2,
        "JPY" | "KRW" => 0,
        _ => return None,
    })
}

/// An amount in one currency.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Money {
    pub currency: String,
    pub amount: Decimal,
}

impl Money {
    pub fn new(currency: &str, amount: Decimal) -> Result<Money, MoneyError> {
        currency_exponent(currency).ok_or_else(|| MoneyError::Currency(currency.chars().take(8).collect()))?;
        Ok(Money { currency: currency.to_string(), amount })
    }

    /// From integer minor units (as M4 reports amounts): `4_800_000` EUR minor = `48000.000000`.
    pub fn from_minor(currency: &str, minor: i64) -> Result<Money, MoneyError> {
        let exp = currency_exponent(currency).ok_or_else(|| MoneyError::Currency(currency.chars().take(8).collect()))?;
        let raw = i128::from(minor).checked_mul(10_i128.pow(SCALE - exp)).ok_or(MoneyError::Overflow)?;
        Ok(Money { currency: currency.to_string(), amount: Decimal::from_raw(raw) })
    }

    /// Truncated toward zero to the currency's minor unit.
    pub fn to_minor_precision(&self) -> Money {
        let exp = currency_exponent(&self.currency).unwrap_or(SCALE);
        Money { currency: self.currency.clone(), amount: self.amount.truncate_to(exp) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display_round_trip() {
        for (s, out) in [("0", "0.000000"), ("12.5", "12.500000"), ("-0.000001", "-0.000001"), ("960", "960.000000")] {
            assert_eq!(Decimal::parse(s).map(|d| d.to_string()), Ok(out.to_string()));
        }
        for bad in ["", "-", "1.", ".5", "1.1234567", "1e3", "NaN", "+1", "1,0", "9999999999999999999999999"] {
            assert!(Decimal::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn arithmetic_is_checked_and_truncates() {
        let a = Decimal::parse("48000").unwrap_or_default();
        let r = Decimal::parse("0.02").unwrap_or_default();
        assert_eq!(a.checked_mul(r).map(|d| d.to_string()), Ok("960.000000".into()));
        let third = Decimal::from_int(1).checked_div_int(3).unwrap_or_default();
        assert_eq!(third.to_string(), "0.333333");
        assert_eq!(Decimal::from_raw(i128::MAX).checked_add(Decimal::from_raw(1)), Err(MoneyError::Overflow));
        assert_eq!(Decimal::parse("-1.239").unwrap_or_default().truncate_to(2).to_string(), "-1.230000");
    }

    #[test]
    fn money_from_minor_units() {
        assert_eq!(Money::from_minor("EUR", 4_800_000).map(|m| m.amount.to_string()), Ok("48000.000000".into()));
        assert_eq!(Money::from_minor("JPY", 5).map(|m| m.amount.to_string()), Ok("5.000000".into()));
        assert!(Money::from_minor("XXX", 1).is_err());
    }

    #[test]
    fn json_numbers() {
        assert_eq!(Decimal::from_json_number(&serde_json::json!(42)), Some(Decimal::from_int(42)));
        assert_eq!(Decimal::from_json_number(&serde_json::json!(1.5)).map(|d| d.to_string()), Some("1.500000".into()));
        assert_eq!(Decimal::from_json_number(&serde_json::json!("1")), None);
        let d: Result<Decimal, _> = serde_json::from_str("1.5");
        assert!(d.is_err(), "floats are refused on input");
        let d: Result<Decimal, _> = serde_json::from_str("\"1.5\"");
        assert_eq!(d.map(|d| d.to_string()).ok(), Some("1.500000".into()));
    }
}
