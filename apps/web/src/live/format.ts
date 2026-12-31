import type { CurrencyTotals, Label } from "@/api/live";

/** ISO 4217 minor-unit exponents for the currencies the synthetic data uses; anything else defaults to 2. */
const EXPONENT: Record<string, number> = { JPY: 0, KRW: 0, ISK: 0, BHD: 3, KWD: 3, OMR: 3 };

export function exponent(currency: string): number {
  return EXPONENT[currency.toUpperCase()] ?? 2;
}

/** Integer minor units -> display string, exact (no float division for the integer part). */
export function formatMinor(minor: number, currency: string): string {
  const e = exponent(currency);
  const neg = minor < 0;
  const abs = Math.abs(Math.trunc(minor));
  const s = String(abs).padStart(e + 1, "0");
  const whole = s.slice(0, s.length - e) || "0";
  const frac = e > 0 ? s.slice(s.length - e) : "";
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${neg ? "-" : ""}${currency.toUpperCase()} ${grouped}${frac ? `.${frac}` : ""}`;
}

/** A money map {EUR: 4800000} -> ["EUR 48,000.00"]; empty map -> []. */
export function moneyList(m: Record<string, number> | null | undefined): string[] {
  return Object.entries(m ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([c, v]) => formatMinor(v, c));
}

/**
 * Exact decimal string (M6 money / KPI values, e.g. "4800000.000000") -> display with grouping, trimmed to
 * `places` fractional digits by TRUNCATION (never rounds up a fee). Non-numeric input is returned unchanged.
 */
export function formatDecimal(v: string | null | undefined, places = 2): string {
  if (v === null || v === undefined) return "—";
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(v.trim());
  if (!m) return v;
  const [, sign, whole = "0", frac = ""] = m;
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const f = places > 0 ? `.${frac.padEnd(places, "0").slice(0, places)}` : "";
  return `${sign}${grouped}${f}`;
}

export function basisPoints(bp: number | null | undefined): string {
  if (bp === null || bp === undefined) return "—";
  return `${(bp / 100).toFixed(2)}%`;
}

export const LABEL_TEXT: Record<Label, string> = { FACT: "Fact", DERIVED: "Derived", INFERRED: "Inferred", PREDICTED: "Predicted" };

/** FACT / DERIVED are fact-based; INFERRED / PREDICTED never feed a fact-based total. */
export function isFactBased(l: Label | string | null | undefined): boolean {
  return l === "FACT" || l === "DERIVED";
}

export interface BucketRow {
  currency: string;
  factCertified: string;
  factUncertified: string;
  estimated: string;
  entries: number;
}

/** Ledger totals per currency in the three buckets the API keeps; never summed across buckets or currencies. */
export function bucketRows(totals: Record<string, CurrencyTotals> | null | undefined): BucketRow[] {
  return Object.entries(totals ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([currency, t]) => ({
      currency,
      factCertified: formatDecimal(t.fact_certified),
      factUncertified: formatDecimal(t.fact_uncertified),
      estimated: formatDecimal(t.estimated),
      entries: t.entries,
    }));
}

/** Default "remind me later": tomorrow 09:00 local time, as an ISO instant for the API. */
export function defaultRemindAt(now: Date): string {
  const d = new Date(now.getTime());
  d.setDate(d.getDate() + 1);
  d.setHours(9, 0, 0, 0);
  return d.toISOString();
}

/** Short JSON for parameter / diff display (stable key order, bounded length). */
export function compactJson(v: unknown, max = 4000): string {
  const s = JSON.stringify(v, null, 2) ?? "null";
  return s.length > max ? `${s.slice(0, max)}\n… (truncated)` : s;
}

export function statusText(s: string): string {
  return s.replace(/_/g, " ");
}
