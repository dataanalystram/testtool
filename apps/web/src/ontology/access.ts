import type { ObjectTypeDef, OntologyObject } from "@/api/ontology";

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
  return pick(titleProperty) ?? pick("name") ?? `${o.id.slice(0, 8)}…`;
}

/** Amounts are minor units (e.g. cents). */
export function formatMinor(amount: number, currency: string): string {
  try {
    return new Intl.NumberFormat("en-IE", { style: "currency", currency, maximumFractionDigits: 0 }).format(amount / 100);
  } catch {
    return `${(amount / 100).toFixed(0)} ${currency}`;
  }
}

export function formatValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

export function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}
