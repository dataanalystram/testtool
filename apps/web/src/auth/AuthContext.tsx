import { createContext, useContext } from "react";
import type { SessionClaims } from "./claims";

export type AuthStatus = "loading" | "signed-out" | "signed-in" | "error";

export interface AuthState {
  status: AuthStatus;
  claims: SessionClaims | null;
  error: string | null;
  /** True when the session is a dev-only synthetic mock (never in production builds). */
  mock: boolean;
  /** Current access token from memory, or null. Tokens are never written to localStorage/sessionStorage. */
  getAccessToken: () => string | null;
  signIn: (returnTo?: string) => Promise<void>;
  signOut: () => Promise<void>;
}

export const AuthContext = createContext<AuthState | null>(null);

export function useAuth(): AuthState {
  const v = useContext(AuthContext);
  if (!v) throw new Error("useAuth must be used inside an auth provider");
  return v;
}
