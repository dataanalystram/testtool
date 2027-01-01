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

/** Machine status -> sentence case ("pending_approval" -> "Pending approval"). */
export function statusText(s: string): string {
  const t = s.replace(/_/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

/** Feed source without the module prefix the row already implies ("Intelligence: F-RISK-RENEWAL v1" -> "F-RISK-RENEWAL v1"). */
export function displaySource(s: string): string {
  return s.replace(/^(Intelligence|Outcomes|Agents):\s*/, "");
}

/** Summary text without the trailing "[DERIVED]" label the certainty mark already shows. */
export function displaySummary(s: string): string {
  return s.replace(/\s*\[(FACT|DERIVED|INFERRED|PREDICTED)\]\s*$/, "");
}

/** The synthetic dataset suffix is stated once in the top bar, never repeated in every name. */
export function displayName(s: string | null | undefined): string {
  if (!s) return "";
  return s.replace(/\s*\(synthetic\)/gi, "").trim() || s;
}

/** True when an instant is exactly midnight UTC (the API's way of saying "a date, not a time"). */
function isDateOnly(iso: string, d: Date): boolean {
  if (/^\d{4}-\d{2}-\d{2}$/.test(iso)) return true;
  return /T00:00:00(?:\.0+)?(?:Z|[+-]00:?00)$/.test(iso) && d.getUTCHours() === 0 && d.getUTCMinutes() === 0;
}

/** Absolute, locale-formatted time for titles and tooltips ("31 Dec 2026, 20:28"); date only for date-only instants. */
export function absoluteTime(iso: string | null | undefined, locale?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return isDateOnly(iso, d)
    ? new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone: "UTC" }).format(d)
    : new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(d);
}

/**
 * Relative time for lists ("just now", "5 min ago", "3 hr ago", "yesterday", "31 Dec"). Date-only instants
 * show the date. Dates more than 6 days away show the short date (with the year when it differs from now).
 */
export function relativeTime(iso: string | null | undefined, now: Date = new Date(), locale?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const shortDate = (utc: boolean) =>
    new Intl.DateTimeFormat(locale, { day: "numeric", month: "short", ...(d.getFullYear() !== now.getFullYear() ? { year: "numeric" } : {}), ...(utc ? { timeZone: "UTC" } : {}) }).format(d);
  if (isDateOnly(iso, d)) return shortDate(true);
  const sec = Math.round((d.getTime() - now.getTime()) / 1000);
  const abs = Math.abs(sec);
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: "auto", style: "short" });
  if (abs < 45) return rtf.format(0, "second");
  if (abs < 3600) return rtf.format(Math.round(sec / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(sec / 3600), "hour");
  if (abs < 7 * 86400) return rtf.format(Math.round(sec / 86400), "day");
  return shortDate(false);
}

/** First `n` characters of an id (UUIDs, tenant ids, run ids) for display; the full value goes in the title. */
export function shortId(id: string | null | undefined, n = 8): string {
  if (!id) return "—";
  return id.length <= n + 1 ? id : id.slice(0, n);
}
