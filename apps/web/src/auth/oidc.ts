import { InMemoryWebStorage, UserManager, WebStorageStateStore, type UserManagerSettings } from "oidc-client-ts";

/**
 * Authorization Code + PKCE (S256) against the Keycloak `axiom-web` public client.
 * - userStore is in-memory: access/refresh/ID tokens never touch localStorage or sessionStorage.
 * - stateStore uses sessionStorage only for the transient OIDC `state` + PKCE `code_verifier`
 *   that must survive the redirect; oidc-client-ts deletes the entry when the callback completes.
 * - Silent renew uses the refresh token (no hidden iframe, so CSP can keep frame-src 'self').
 */
export function oidcSettings(authority: string, clientId: string, origin: string): UserManagerSettings {
  return {
    authority,
    client_id: clientId,
    redirect_uri: `${origin}/auth/callback`,
    post_logout_redirect_uri: `${origin}/`,
    response_type: "code",
    scope: "openid profile email",
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: window.sessionStorage, prefix: "axiom.oidc." }),
    automaticSilentRenew: true,
    monitorSession: false,
    loadUserInfo: false,
    // Keycloak advertises S256; oidc-client-ts always uses PKCE for the code flow.
    disablePKCE: false,
  };
}

export function createUserManager(authority: string, clientId: string, origin = window.location.origin): UserManager {
  return new UserManager(oidcSettings(authority, clientId, origin));
}
