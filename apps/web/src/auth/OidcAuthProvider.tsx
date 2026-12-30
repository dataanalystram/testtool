import type { User, UserManager } from "oidc-client-ts";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { AuthContext, type AuthState, type AuthStatus } from "./AuthContext";
import { claimsFrom, type SessionClaims } from "./claims";

interface ReturnState {
  returnTo?: string;
}

function safeReturnTo(v: unknown): string {
  // Only same-origin absolute paths; blocks open redirects such as "//evil.test" or "https://…".
  return typeof v === "string" && v.startsWith("/") && !v.startsWith("//") ? v : "/";
}

export function OidcAuthProvider({ manager, children }: { manager: UserManager; children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [claims, setClaims] = useState<SessionClaims | null>(null);
  const [error, setError] = useState<string | null>(null);
  const userRef = useRef<User | null>(null);

  useEffect(() => {
    let cancelled = false;
    const apply = (u: User | null) => {
      userRef.current = u && !u.expired ? u : null;
      if (cancelled) return;
      if (userRef.current) {
        setClaims(claimsFrom(userRef.current.profile as unknown as Record<string, unknown>, userRef.current.access_token));
        setStatus("signed-in");
      } else {
        setClaims(null);
        setStatus("signed-out");
      }
    };
    const onLoaded = (u: User) => apply(u);
    const onUnloaded = () => apply(null);
    const onRenewError = (e: Error) => {
      setError(`Session renewal failed: ${e.message}`);
      apply(null);
    };
    manager.events.addUserLoaded(onLoaded);
    manager.events.addUserUnloaded(onUnloaded);
    manager.events.addAccessTokenExpired(onUnloaded);
    manager.events.addSilentRenewError(onRenewError);

    (async () => {
      try {
        if (window.location.pathname === "/auth/callback") {
          const u = await manager.signinRedirectCallback();
          const target = safeReturnTo((u.state as ReturnState | undefined)?.returnTo);
          window.history.replaceState(null, "", target);
          apply(u);
        } else {
          apply(await manager.getUser());
        }
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : String(e));
          setStatus("error");
          window.history.replaceState(null, "", "/");
        }
      }
    })();

    return () => {
      cancelled = true;
      manager.events.removeUserLoaded(onLoaded);
      manager.events.removeUserUnloaded(onUnloaded);
      manager.events.removeAccessTokenExpired(onUnloaded);
      manager.events.removeSilentRenewError(onRenewError);
    };
  }, [manager]);

  const value = useMemo<AuthState>(
    () => ({
      status,
      claims,
      error,
      mock: false,
      getAccessToken: () => userRef.current?.access_token ?? null,
      signIn: (returnTo) => manager.signinRedirect({ state: { returnTo: safeReturnTo(returnTo) } satisfies ReturnState }),
      signOut: async () => {
        const idToken = userRef.current?.id_token;
        await manager.removeUser();
        await manager.signoutRedirect(idToken ? { id_token_hint: idToken } : undefined);
      },
    }),
    [status, claims, error, manager],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export { safeReturnTo };
