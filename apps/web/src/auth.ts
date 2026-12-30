// OIDC authorisation code + PKCE against Keycloak (public client, no secret in the browser).
const KC = import.meta.env.VITE_KEYCLOAK_URL ?? "http://127.0.0.1:8080";
const REALM = import.meta.env.VITE_KEYCLOAK_REALM ?? "axiom";
const CLIENT = import.meta.env.VITE_KEYCLOAK_CLIENT ?? "axiom-web";

function b64url(bytes: Uint8Array): string {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function login(): Promise<void> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  sessionStorage.setItem("axiom.pkce", JSON.stringify({ verifier, state }));
  const u = new URL(`${KC}/realms/${REALM}/protocol/openid-connect/auth`);
  u.search = new URLSearchParams({
    client_id: CLIENT,
    response_type: "code",
    scope: "openid",
    redirect_uri: window.location.origin + "/",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  window.location.assign(u.toString());
}

/** Completes a redirect back from Keycloak; returns the access token or null. */
export async function completeLogin(): Promise<string | null> {
  const q = new URLSearchParams(window.location.search);
  const code = q.get("code");
  const saved = sessionStorage.getItem("axiom.pkce");
  if (!code || !saved) return null;
  sessionStorage.removeItem("axiom.pkce");
  const { verifier, state } = JSON.parse(saved) as { verifier: string; state: string };
  if (q.get("state") !== state) throw new Error("OIDC state mismatch");
  const res = await fetch(`${KC}/realms/${REALM}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", client_id: CLIENT, code, redirect_uri: window.location.origin + "/", code_verifier: verifier }),
  });
  window.history.replaceState({}, "", "/");
  if (!res.ok) throw new Error(`token exchange failed (${res.status})`);
  const body = (await res.json()) as { access_token: string };
  return body.access_token;
}
