# Production Keycloak realm (template)

`axiom-realm.prod.json` is the **production** realm configuration. It is deliberately separate from
`deployment/keycloak/axiom-realm.json` (development/CI, imported by CI, contains a CI-only client
secret) and from the synthetic test realms in `crates/identity/tests/fixtures/` (created by tests
through the admin API).

Production invariants, enforced in CI by `tools/ci/check_realms.py`:
- `sslRequired: all`; brute-force protection on; OTP codes not reusable; Configure-OTP is a
  default required action (MFA for humans).
- No users, no client secrets, no service-account test clients, no direct-access (password) grants,
  no implicit flow, no `localhost`/`127.0.0.1` redirect URIs.
- Customer identity providers use `private_key_jwt` with PKCE and are disabled until configured.
- `REPLACE-WITH-APP-HOST` placeholders are filled by the deployment pipeline; secrets come from the
  secret manager, never from this file.
