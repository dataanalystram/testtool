/**
 * Reads display claims from Keycloak tokens. Decode-only (no signature check): the browser never makes
 * authorization decisions from these. The API validates the token and binds the tenant server-side.
 * Claim names follow deployment/keycloak/axiom-realm.json: `axiom_tenant` (string), realm roles in `realm_access.roles`.
 */
export interface SessionClaims {
  subject: string;
  username: string | null;
  email: string | null;
  /** Tenant the token is bound to. */
  tenant: string | null;
  /** Tenants listed in the token (future multi-tenant claim `axiom_tenants`); always includes `tenant` when present. */
  tenants: string[];
  roles: string[];
  expiresAt: number | null;
  issuer: string | null;
}

export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const part = token.split(".")[1];
  if (!part) return null;
  try {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=");
    const json = new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
    const v: unknown = JSON.parse(json);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const strArr = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : []);

export function claimsFrom(profile: Record<string, unknown>, accessToken?: string): SessionClaims {
  const access = accessToken ? (decodeJwtPayload(accessToken) ?? {}) : {};
  const tenant = str(access.axiom_tenant) ?? str(profile.axiom_tenant);
  const listed = [...strArr(access.axiom_tenants), ...strArr(profile.axiom_tenants)];
  const tenants = [...new Set([...(tenant ? [tenant] : []), ...listed])];
  const realmAccess = access.realm_access as { roles?: unknown } | undefined;
  const exp = typeof access.exp === "number" ? access.exp : typeof profile.exp === "number" ? profile.exp : null;
  return {
    subject: str(profile.sub) ?? str(access.sub) ?? "unknown",
    username: str(profile.preferred_username),
    email: str(profile.email),
    tenant,
    tenants,
    roles: strArr(realmAccess?.roles).filter((r) => r.startsWith("axiom-")).sort(),
    expiresAt: exp,
    issuer: str(access.iss) ?? str(profile.iss),
  };
}
