#!/usr/bin/env python3
"""Fail if the production Keycloak realm template drifts towards development settings, or if the
development realm loses its CI-only labelling. Keeps dev and prod realm configurations separate."""
import json
import sys

errors = []
prod = json.load(open("deployment/keycloak-prod/axiom-realm.prod.json", encoding="utf-8"))
dev = json.load(open("deployment/keycloak/axiom-realm.json", encoding="utf-8"))

def need(cond, msg):
    if not cond:
        errors.append(msg)

need(prod.get("sslRequired") == "all", "prod: sslRequired must be 'all'")
need(prod.get("bruteForceProtected") is True, "prod: bruteForceProtected must be true")
need(prod.get("otpPolicyCodeReusable") is False, "prod: OTP codes must not be reusable")
need(not prod.get("users"), "prod: realm template must not contain users")
need(any(a.get("alias") == "CONFIGURE_TOTP" and a.get("defaultAction") for a in prod.get("requiredActions", [])), "prod: CONFIGURE_TOTP must be a default required action")
for c in prod.get("clients", []):
    cid = c.get("clientId")
    need(not c.get("secret"), f"prod client {cid}: no static secrets in the template")
    need(not c.get("directAccessGrantsEnabled"), f"prod client {cid}: direct access (password) grants forbidden")
    need(not c.get("implicitFlowEnabled"), f"prod client {cid}: implicit flow forbidden")
    need(not c.get("serviceAccountsEnabled"), f"prod client {cid}: service accounts are provisioned per deployment, not in the template")
    for u in c.get("redirectUris", []) + c.get("webOrigins", []):
        need("localhost" not in u and "127.0.0.1" not in u and u.startswith("https://"), f"prod client {cid}: non-https or loopback URI {u}")
    if c.get("publicClient"):
        need(c.get("attributes", {}).get("pkce.code.challenge.method") == "S256", f"prod client {cid}: public clients require PKCE S256")
for idp in prod.get("identityProviders", []):
    cfg = idp.get("config", {})
    need(cfg.get("clientAuthMethod") == "private_key_jwt", f"prod idp {idp.get('alias')}: private_key_jwt required")
    need(cfg.get("pkceEnabled") == "true", f"prod idp {idp.get('alias')}: PKCE required")
    need("clientSecret" not in cfg, f"prod idp {idp.get('alias')}: no client secrets in the template")
need("LOCAL/CI ONLY" in dev.get("displayName", ""), "dev: realm must stay labelled LOCAL/CI ONLY")

# OD-10: markings come only from the groups claim. Both realms define the /axiom-markings parent
# group and emit full group paths in the access token of the web client; no realm role may look
# like the pre-OD-10 role form (it would confer nothing and mislead administrators).
for name, realm in (("prod", prod), ("dev", dev)):
    need(any(g.get("name") == "axiom-markings" for g in realm.get("groups", [])), f"{name}: /axiom-markings parent group missing (OD-10)")
    need(not any(r.get("name", "").startswith("axiom-marking-") for r in realm.get("roles", {}).get("realm", [])),
         f"{name}: realm roles axiom-marking-* are not a marking source (OD-10: use /axiom-markings/<m> groups)")
    for cid in ("axiom-web", "axiom-api"):
        client = next((c for c in realm.get("clients", []) if c.get("clientId") == cid), None)
        mappers = [m for m in (client or {}).get("protocolMappers", []) if m.get("protocolMapper") == "oidc-group-membership-mapper"]
        need(any(m.get("config", {}).get("full.path") == "true" and m.get("config", {}).get("claim.name") == "groups"
                 and m.get("config", {}).get("access.token.claim") == "true" for m in mappers),
             f"{name} client {cid}: group-membership mapper (claim 'groups', full.path=true, access token) required (OD-10)")

if errors:
    for e in errors:
        print(f"::error::{e}")
    sys.exit(1)
print("realm configuration policy: OK (prod template clean, dev realm labelled CI-only)")
