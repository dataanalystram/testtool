# ADR-002: Identity — Keycloak as OIDC broker, tenant from the token only

- Status: Accepted — confirmed by owner 2026-12-30 · Date: 2026-12-30

## Context
Directive §6.2 requires Keycloak, SSO with customer identity providers, MFA, and distinct
identities for humans, services, agents and workloads. The tenant must never come from client input.

## Decision
- **Keycloak 26.8.4** (pinned by digest; 26.8.3 fixed CVE-2026-127227, an identity-broker account
  takeover). One `axiom` realm per deployment; customers federate through **identity brokering**
  (OIDC/SAML IdP per customer, `private_key_jwt`, PKCE, FORCE sync) — template in
  `deployment/keycloak/axiom-realm.json` (`customer-idp`, disabled by default).
- **Tenant mapping**: the access token carries `axiom_tenant` (UUID). For federated users an IdP
  hard-coded-attribute mapper sets it per customer IdP; for service clients a hard-coded claim
  mapper. `Principal::resolve_tenant` rejects any client-supplied tenant that differs
  (ID-020), and the database re-checks via the binding token (ADR-005).
- **MFA**: `CONFIGURE_TOTP` is a default required action; WebAuthn registration enabled; the
  validator derives `mfa` from `amr`/`acr`. Step-up policy for sensitive actions is enforced by the
  authorization crate (`mfa` attribute) — real step-up flows are M1.
- **Token validation** (`crates/identity`): algorithm allow-list (RS/PS/ES/EdDSA, never `none`
  or HMAC), `kid` required, JWK `alg` and `kty` must match the header, issuer, audience, exp/nbf
  with 30 s leeway, `typ=Bearer`, 16 KiB size cap, revocation list hook, JWKS refresh rate-limited.
- Access tokens live 300 s; refresh tokens rotate (`revokeRefreshToken`).

## Evidence
`token_validation.rs` (alg none, HMAC key confusion, expired, not-yet-valid, wrong iss/aud,
tampered payload, foreign key, unknown kid, missing/invalid tenant, ID token as access token,
revoked session, principal kinds, oversized token, tenant from body) and `keycloak_live.rs`
(real Keycloak in CI: valid token, wrong aud/iss, tampered tenant claim).

## Open
Realm export is validated only by importing it into Keycloak in CI; a production realm needs
SMTP, real IdP metadata, admin-console hardening and HA — M1/M8.

## Owner decision 2026-12-30 (owner, directive M0_1_M1 §1)
Confirmed: **Keycloak is the identity broker**, including customer SSO federation. M0.1 adds:
- separate realm configurations for development (`deployment/keycloak/axiom-realm.json`, imported
  in CI, test-only secrets) and production (`deployment/keycloak/prod/axiom-realm.prod.json`: no
  direct-access grants, no static client secrets, MFA required, brute-force protection, no test users);
- live tests for human login, MFA (TOTP) enforcement, customer IdP federation (a second realm acts
  as the customer IdP), session revocation, membership change, offboarding, signing-key rotation and
  service-account restrictions (`crates/identity/tests/keycloak_m01.rs`).
