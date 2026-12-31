/**
 * Build-time guards for the Axiom web console.
 *
 * Mock APIs (MSW) are allowed only in isolated local development. A production
 * build with mocks enabled must fail, so mock behaviour can never ship as product
 * functionality (directive §14). This module is pure so it can be unit-tested.
 */

export class MockBuildError extends Error {
  override name = "MockBuildError";
}

const TRUTHY = new Set(["1", "true", "yes", "on"]);

export function mocksRequested(value: string | undefined): boolean {
  return value !== undefined && TRUTHY.has(value.trim().toLowerCase());
}

/** Throws when a `vite build` (always a production artefact) is asked to include mocks. */
export function assertNoMocksInBuild(command: "build" | "serve", env: Record<string, string | undefined>): void {
  if (command === "build" && mocksRequested(env.VITE_AXIOM_MOCKS)) {
    throw new MockBuildError(
      "VITE_AXIOM_MOCKS is enabled for a build. Mock APIs are dev-only; production builds must not include them.",
    );
  }
}

function originOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/**
 * Content-Security-Policy for the built app. No 'unsafe-inline' or 'unsafe-eval' for scripts;
 * connect-src limited to self, the OIDC authority and the API base.
 * frame-ancestors is ignored in <meta> and must be sent as a header by the serving tier.
 */
export function buildCsp(env: Record<string, string | undefined>): string {
  const connect = new Set<string>(["'self'"]);
  for (const o of [originOf(env.VITE_OIDC_AUTHORITY), originOf(env.VITE_API_BASE)]) {
    if (o) connect.add(o);
  }
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src ${[...connect].join(" ")}`,
    "frame-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");
}
