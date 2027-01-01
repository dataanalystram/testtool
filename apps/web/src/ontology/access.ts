import type { ObjectTypeDef, OntologyObject } from "@/api/ontology";
import { absoluteTime, displayName, formatMinor as formatMinorExact } from "@/live/format";

/** Markings come only from Keycloak group paths /axiom-markings/<m> with a valid label (OD-10, crates/api `markings_from_principal`). UI hint only; the API decides. */
export function markingsFromGroups(groups: readonly string[]): string[] {
  const p = "/axiom-markings/";
  return groups.filter((g) => g.startsWith(p)).map((g) => g.slice(p.length)).filter((m) => /^[a-z0-9_-]{1,64}$/.test(m)).sort();
}

/** Roles the default policy lets draft and publish ontology versions (object_type create/update). UI hint only; the API decides. */
export function canAuthorOntology(roles: readonly string[]): boolean {
  return roles.includes("axiom-ontology-admin") || roles.includes("axiom-admin");
}

/** A type's instances are visible only to holders of every marking on the type (AND semantics). */
export function missingMarkings(t: Pick<ObjectTypeDef, "markings">, have: readonly string[]): string[] {
  return t.markings.filter((m) => !have.includes(m));
}

export function typeLabel(t: { api_name: string; display_name?: string } | undefined, fallback = ""): string {
  if (!t) return fallback;
  return t.display_name && t.display_name.trim() ? t.display_name : humanize(t.api_name);
}

export function humanize(api: string): string {
  const s = api.replace(/_/g, " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Display title: the type's title property, else `name`, else the id prefix. Hidden properties are never read. */
export function objectTitle(o: Pick<OntologyObject, "id" | "properties">, titleProperty?: string | null): string {
  const pick = (k: string | null | undefined) => (k && typeof o.properties[k] === "string" ? (o.properties[k] as string) : null);
  const t = pick(titleProperty) ?? pick("name");
  // The synthetic-dataset suffix is stated once in the top bar (design system §7), not in every name.
  return t ? displayName(t) : `${o.id.slice(0, 8)}…`;
}

/** Amounts are integer minor units: one money rendering across the console (ISO code, exact, grouped). */
export function formatMinor(amount: number, currency: string): string {
  return formatMinorExact(amount, currency);
}

export function formatValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(v) ? absoluteTime(v) : v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

export function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}
