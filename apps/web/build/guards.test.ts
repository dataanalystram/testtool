import { describe, expect, it } from "vitest";
import { assertNoMocksInBuild, buildCsp, MockBuildError, mocksRequested } from "./guards";

describe("mock build guard", () => {
  it("fails a production build when mocks are enabled", () => {
    for (const v of ["1", "true", "YES", " on "]) {
      expect(() => assertNoMocksInBuild("build", { VITE_AXIOM_MOCKS: v })).toThrow(MockBuildError);
    }
  });
  it("allows a production build without mocks", () => {
    expect(() => assertNoMocksInBuild("build", {})).not.toThrow();
    expect(() => assertNoMocksInBuild("build", { VITE_AXIOM_MOCKS: "0" })).not.toThrow();
  });
  it("allows mocks on the dev server only", () => {
    expect(() => assertNoMocksInBuild("serve", { VITE_AXIOM_MOCKS: "1" })).not.toThrow();
    expect(mocksRequested(undefined)).toBe(false);
  });
});

describe("CSP", () => {
  it("has no unsafe script sources and scopes connect-src", () => {
    const csp = buildCsp({ VITE_OIDC_AUTHORITY: "http://127.0.0.1:8080/realms/axiom", VITE_API_BASE: "https://api.example.test/api/v1" });
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).toContain("connect-src 'self' http://127.0.0.1:8080 https://api.example.test");
    expect(csp).toContain("object-src 'none'");
  });
  it("ignores malformed origins", () => {
    expect(buildCsp({ VITE_API_BASE: "not a url" })).toContain("connect-src 'self';");
  });
});
