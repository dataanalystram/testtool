import { useMemo, type ReactNode } from "react";
import { AuthContext, type AuthState } from "./AuthContext";

/** DEV-ONLY synthetic session for VITE_AXIOM_MOCKS=1. Loaded via dynamic import, so it is absent from production bundles. */
export function MockAuthProvider({ children }: { children: ReactNode }) {
  const value = useMemo<AuthState>(
    () => ({
      status: "signed-in",
      mock: true,
      error: null,
      claims: {
        subject: "mock-user",
        username: "mock.analyst (synthetic)",
        email: null,
        tenant: "mock-tenant-synthetic",
        tenants: ["mock-tenant-synthetic"],
        roles: ["axiom-analyst"],
        expiresAt: null,
        issuer: "mock (no identity provider)",
      },
      getAccessToken: () => null,
      signIn: async () => undefined,
      signOut: async () => undefined,
    }),
    [],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
