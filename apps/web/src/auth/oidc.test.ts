import { oidcSettings } from "./oidc";

test("uses code flow with PKCE and keeps tokens out of web storage", () => {
  const s = oidcSettings("http://127.0.0.1:8080/realms/axiom", "axiom-web", "http://127.0.0.1:3000");
  expect(s.response_type).toBe("code");
  expect(s.disablePKCE).toBe(false);
  expect(s.redirect_uri).toBe("http://127.0.0.1:3000/auth/callback");
  // userStore must not be backed by localStorage/sessionStorage
  const store = (s.userStore as unknown as { _store: unknown })._store;
  expect(store).not.toBe(window.localStorage);
  expect(store).not.toBe(window.sessionStorage);
  expect(s.monitorSession).toBe(false);
});
