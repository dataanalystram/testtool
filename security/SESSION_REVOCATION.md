# Session revocation from Keycloak (M0.2, workstream A)

Status: implemented (PR #10). Code: `crates/identity/src/logout.rs`, `crates/api/src/revocation.rs`,
migration `20261231000009_session_revocations.sql`.

## Wiring (push, primary): OIDC Back-Channel Logout 1.0

Spec: <https://openid.net/specs/openid-connect-backchannel-1_0.html>.

1. Keycloak ends a session (user logout, admin "Sign out", session expiry or max lifespan, user
   disabled/deleted) and POSTs `logout_token=<JWT>` to the **back-channel logout URL** of every
   client that had the session.
2. `POST /api/v1/auth/backchannel-logout` (alias `/v1/...`; unauthenticated by design, the token is
   the credential; pre-auth rate limit applies) validates the token per §2.6: signature with the
   realm JWKS and the same algorithm allow-list as access tokens, `iss`, `aud` ∈ configured
   client ids, `exp`, `iat`, `jti`, `events` contains
   `http://schemas.openid.net/event/backchannel-logout`, `sid` and/or `sub`, and **no** `nonce`.
3. The receiving instance revokes immediately in its in-process `RevocationSet` and records the
   revocation in PostgreSQL (`axiom.record_session_revocation`, de-duplicated by (iss, jti)).
   If the record fails it answers 503 so Keycloak retries; applying a logout is idempotent.
4. Every instance runs `RevocationHub::spawn_poller(interval)` (recommended 5 s) and applies new
   rows from `axiom.session_revocations_since(last_id)`. A logged-out session is therefore refused
   by every instance within one poll interval; the in-process check is O(1) per request.
5. Semantics: a logout with `sid` revokes that session's tokens; a logout with only `sub` revokes
   every token of the subject issued at or before the logout (`iat` ≤ logout time). Entries are
   kept for the realm's longest access-token lifetime, after which the tokens have expired anyway.

Keycloak client configuration (the clients users sign in through, e.g. the web client):
Clients → *client* → Settings → Logout settings → **Backchannel logout URL** =
`https://<axiom host>/api/v1/auth/backchannel-logout`, **Backchannel logout session required** = On
(sends `sid`). Keycloak Server Administration Guide, section "OIDC logout": <https://www.keycloak.org/docs/latest/server_admin/>.
The API is constructed with `RevocationHub::new(set, vec!["<that client id>"], <max access-token lifespan>)
.with_store(<runtime pool>)`, the same `RevocationSet` passed to `TokenValidator::new`, and
`AppState::with_revocation_hub(hub)`.

Store: `axiom.session_revocations` is realm-level (a logout token has no tenant) and
**owner-locked**: RLS enabled + forced, restrictive guard admits only `axiom_migrator`; the runtime
role has no table privileges and reaches it only through the two SECURITY DEFINER functions. The
worst a compromised runtime credential can do through them is revoke sessions (fail-safe).

## Alternative (pull): admin-events poller

If an environment cannot let Keycloak reach the API (strict egress), a service account with
`view-events` can poll `GET /admin/realms/{realm}/events?type=LOGOUT&dateFrom=...` and
`/admin-events` (requires *Save events* / *Include representation* in the realm's event config) and
feed the same `RevocationHub::record`. Not implemented: back-channel logout covers the same
session endings with lower latency and no extra credential. Recorded as a deployment option.

## KCM-005 / OI-M01-2: introspection reported `active=false` for a fresh token (RESOLVED)

Root cause: since **Keycloak 26.6.2** the introspection endpoint returns `{"active": false}` unless
the *authenticated (introspecting) client* is in the token's `aud`
(<https://github.com/keycloak/keycloak/blob/main/docs/documentation/upgrading/topics/changes/changes-26_6_2.adoc>,
"Token introspection now validates audience claim"). Our CI runs 26.8.4; the test harness client
introspected tokens issued for `aud = axiom-api`, so every introspection was inactive, and the
`!active_after` assertions in KCM-005 / KCM-007 passed vacuously.

Fix: the resource server (`axiom-api`, the token audience) is now a confidential client with no
login flows and a local-only secret in the test realm, and it performs introspection. KCM-005 now
gates `active_before == true` as well as inactive-after, refresh failure and Axiom revocation.
Production note: if Axiom ever introspects, it must do so as the audience client; the deprecated
compatibility switch `allow-token-introspection-without-audience-check` must not be used.

## Tests

* `crates/identity/tests/backchannel_logout.rs`: BCL-001 sid logout, BCL-002 sub logout,
  BCL-003 eleven invalid-token cases (no/wrong events, nonce, no sid+sub, wrong aud/iss, expired,
  no jti/iat, unknown key, access token presented as logout token).
* `crates/api/tests/api_surface.rs` SURF-004: route end to end (200 no-store, then the session's
  access token gets 401; invalid token 400 problem+json; replay idempotent; 404 when unconfigured).
* `crates/api/tests/revocation_propagation.rs` REV-001/002 (real PostgreSQL): instance A's
  logout reaches instance B on its next poll; de-duplication; store owner-locked.
* `crates/identity/tests/keycloak_m01.rs` KCM-005 (real Keycloak): introspection before/after.
