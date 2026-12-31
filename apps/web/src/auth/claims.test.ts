import { claimsFrom, decodeJwtPayload } from "./claims";

function jwt(payload: object): string {
  const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${b64({ alg: "none" })}.${b64(payload)}.sig`;
}

test("reads tenant and axiom roles from the access token", () => {
  const at = jwt({ sub: "u1", axiom_tenant: "t-123", realm_access: { roles: ["axiom-analyst", "offline_access", "axiom-admin"] }, exp: 99, iss: "http://kc/realms/axiom" });
  const c = claimsFrom({ sub: "u1", preferred_username: "ana" }, at);
  expect(c.tenant).toBe("t-123");
  expect(c.tenants).toEqual(["t-123"]);
  expect(c.roles).toEqual(["axiom-admin", "axiom-analyst"]);
  expect(c.expiresAt).toBe(99);
  expect(c.username).toBe("ana");
});

test("falls back to ID-token profile and merges a multi-tenant claim without duplicates", () => {
  const c = claimsFrom({ sub: "u2", axiom_tenant: "a", axiom_tenants: ["a", "b", 7] });
  expect(c.tenant).toBe("a");
  expect(c.tenants).toEqual(["a", "b"]);
  expect(c.roles).toEqual([]);
});

test("no tenant claim means no tenant (never invented)", () => {
  const c = claimsFrom({ sub: "u3" });
  expect(c.tenant).toBeNull();
  expect(c.tenants).toEqual([]);
});

test("malformed tokens decode to null", () => {
  expect(decodeJwtPayload("garbage")).toBeNull();
  expect(decodeJwtPayload("a.!!!.c")).toBeNull();
});
