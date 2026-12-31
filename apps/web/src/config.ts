/** Runtime configuration from Vite env (inlined at build time). No secrets live here: axiom-web is a public PKCE client. */
export interface AppConfig {
  oidcAuthority: string;
  oidcClientId: string;
  apiBase: string;
  /** True only on the dev server with VITE_AXIOM_MOCKS=1. Always false in a production build (build fails otherwise). */
  mocks: boolean;
}

export function readConfig(env: Record<string, string | boolean | undefined>): AppConfig {
  const flag = String(env.VITE_AXIOM_MOCKS ?? "").trim().toLowerCase();
  return {
    oidcAuthority: String(env.VITE_OIDC_AUTHORITY ?? "http://127.0.0.1:8980/realms/axiom"),
    oidcClientId: String(env.VITE_OIDC_CLIENT_ID ?? "axiom-web"),
    apiBase: String(env.VITE_API_BASE ?? "/api/v1").replace(/\/+$/, ""),
    mocks: env.DEV === true && ["1", "true", "yes", "on"].includes(flag),
  };
}

export const config: AppConfig = readConfig(import.meta.env as unknown as Record<string, string | boolean | undefined>);
