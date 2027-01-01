# Repository secrets and code-security settings (owner: INT2)

Who: the repository owner (admin rights on `dataanalystram/testtool`). Nothing here changes the
repository's visibility: it stays **public**. No paid features are needed.

Status on 2027-01-01 (verified from main CI run 53058397395, commit b902d46):

| Item | State | Evidence |
|---|---|---|
| `AXIOM_ASSURANCE_LEDGER_KEY` | **not set** | readiness report: evidence ledger seal `unsigned` |
| `AXIOM_FORBIDDEN_NAMES_KEY` | **not set** | control check ACC-NAMES: `unkeyed fallback (AXIOM_FORBIDDEN_NAMES_KEY absent)` |
| `AXIOM_FORBIDDEN_NAMES` (optional) | not required | ACC-NAMES reads 1 committed list entry |
| Dependency graph | **disabled** | `dependency review` job: `Forbidden` from `GET /repos/{owner}/{repo}/dependency-graph/compare/...` (HTTP 403) |

## 1. What the two secrets do, and what happens without them

| Secret | Read by | Used for | Without it |
|---|---|---|---|
| `AXIOM_ASSURANCE_LEDGER_KEY` | `.github/workflows/assurance.yml` → `axiom-assurance report/verify` (`crates/assurance/src/ledger.rs`) | HMAC-SHA256 seal over the hash-chained evidence ledger of each CI run; `key_id` = first 8 bytes of SHA-256(`axiom-assurance-key-id\n` + key) | Reports are produced with seal **`unsigned`**: the hash chain still detects reordering/edits inside one ledger, but nobody can prove a ledger came from this repository's CI. CI stays green. A key shorter than 32 bytes **fails** the readiness-report job (refused by `SigningKey::new`). |
| `AXIOM_FORBIDDEN_NAMES_KEY` | `tools/assurance/control_checks.py` (`names`, `hash-name`) | Keyed HMAC-SHA256 matching of the forbidden-name list (`compliance/assurance/forbidden_name_hashes.txt`, lines `hmac:<len>:<hex>`), so committed list entries cannot be reversed by dictionary guessing | Guard runs in **unkeyed fallback** mode: only legacy `<len>:<sha256>` lines are checked, and those are dictionary-reversible. `hmac:` lines (none committed today) would be counted as *unchecked*. A key shorter than 32 bytes is reported as a problem by the check. CI stays green. |

Both secrets are passed only to the `assurance` reusable workflow (`ci.yml` → `assurance.yml`).
GitHub does not expose repository secrets to `pull_request` runs from forks, so fork PRs always
run in the unsigned / unkeyed mode; that is expected.

## 2. Generate and set a secret without it touching shell history or the clipboard

Requirements: each value is at least 32 bytes. Use 48 random bytes, base64-encoded (64 printable
characters); the tools use the value's bytes as the key, so the base64 text itself is the key.

### Option A — GitHub CLI, value never printed (recommended)

Run on a trusted machine with `gh` logged in as the repository owner (`gh auth status`):

```sh
# Each command generates a fresh value and pipes it straight into gh; nothing is echoed,
# nothing is stored in a variable, nothing lands in shell history except the command itself.
openssl rand -base64 48 | tr -d '\n' | gh secret set AXIOM_ASSURANCE_LEDGER_KEY --repo dataanalystram/testtool
openssl rand -base64 48 | tr -d '\n' | gh secret set AXIOM_FORBIDDEN_NAMES_KEY  --repo dataanalystram/testtool
gh secret list --repo dataanalystram/testtool     # shows names and update times only
```

`gh secret set NAME` with no `--body` reads the value from standard input
(https://cli.github.com/manual/gh_secret_set). The two keys must be **different** values.

Keep a copy of `AXIOM_FORBIDDEN_NAMES_KEY` only if you will add names to the list later (step 4);
store it in your password manager, never in the repository, an issue, a PR, a chat or a CI log.
`AXIOM_ASSURANCE_LEDGER_KEY` does not need to be kept outside GitHub unless you want to re-verify
old sealed ledgers offline (see rotation).

### Option B — GitHub web UI

1. Repository → **Settings** → **Secrets and variables** → **Actions** → **New repository secret**
   (https://docs.github.com/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions#creating-secrets-for-a-repository).
2. Name: `AXIOM_ASSURANCE_LEDGER_KEY`. Value: generate it in a password manager's generator
   (≥ 64 characters, letters+digits+symbols) and paste it directly. Do not generate it in a
   terminal and copy it from the screen.
3. Repeat for `AXIOM_FORBIDDEN_NAMES_KEY` with a different value.

### Never

- `echo "$KEY"`, `export KEY=...` typed on the command line, `--body "<value>"`, or a value inside a
  file in the repository.
- Printing the key in a workflow step. The workflows only pass it as an environment variable to
  the tool, and the tools never print it (`SigningKey` has no key in `Debug`; the names guard
  prints counts only).

## 3. Verify (after the next push to main or any PR)

- ci-stage-a → `assurance / readiness-report` job summary: seal is no longer `unsigned` and shows
  a `key_id` (8-byte hex). The `readiness-report` artifact's `readiness.json` carries the seal.
- `assurance / control-checks` → artifact `evidence-assurance-controls` → `ACC-NAMES` record
  `actual` says `keyed HMAC-SHA256` instead of `unkeyed fallback`.
- If the readiness-report job fails with `AXIOM_ASSURANCE_LEDGER_KEY: ...` the value is shorter
  than 32 bytes: set it again with step 2.

## 4. Convert the forbidden-name list to keyed entries (once the names key is set)

Run locally, with the key supplied from your password manager through an environment variable
that is read without echo, and names on standard input. Commit only the output lines.

```sh
read -rs AXIOM_FORBIDDEN_NAMES_KEY && export AXIOM_FORBIDDEN_NAMES_KEY   # paste, Enter; nothing shown
python3 tools/assurance/control_checks.py hash-name < /path/outside/repo/names.txt >> compliance/assurance/forbidden_name_hashes.txt
unset AXIOM_FORBIDDEN_NAMES_KEY
```

Then delete each legacy `<len>:<sha256>` line that now has a keyed replacement, and open a PR.
The names file stays outside the repository.

## 5. Rotation

Rotate at least every 12 months, when anyone with access to the value leaves, or immediately if a
value may have been exposed (it appeared in a log, a commit, a chat or a screen share).

`AXIOM_ASSURANCE_LEDGER_KEY`
1. Generate and set a new value (step 2). The next CI run seals with the new `key_id`.
2. Record the date and the old and new `key_id` (not the key) in
   `docs/assurance/M9_ASSURANCE.md` §9 or the change log of the PR that follows.
3. Ledgers already sealed keep their old seal; their hash chains still verify without any key.
   Re-verifying an old seal needs the old key: keep it in the password manager marked *retired*
   for the evidence-retention period, or destroy it if old seals need not be re-verified.
4. If the old key was exposed: treat seals made after the exposure time as unproven.

`AXIOM_FORBIDDEN_NAMES_KEY`
1. Generate and set the new value (step 2).
2. In the same change, regenerate every `hmac:` line with the new key (step 4) and replace the old
   lines; until the PR merges, CI reports the old lines as non-matching (no false pass: the guard
   counts listed names, and the PR review checks the count is unchanged).
3. Destroy the old value.

Also rotate `AXIOM_FORBIDDEN_NAMES` (if used) whenever its list changes; it is read only in CI.

## 6. Enable the dependency graph (so dependency review stops returning 403)

1. Repository → **Settings** → sidebar section *Security and quality* → **Advanced Security**
   (older UI labels: *Code security* / *Code security and analysis*) → next to **Dependency
   Graph** click **Enable**. Source (GitHub Docs, read 2027-01-01):
   https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/configuring-the-dependency-graph
   Enabling grants GitHub read-only access to manifest and lock files; it changes nothing about who
   can see the repository and needs no paid plan for a public repository.
2. Optional, same page: Dependabot alerts (free). Not required by CI.
3. Check from a terminal (expects HTTP 200 once enabled):
   `gh api repos/dataanalystram/testtool/dependency-graph/sbom --silent && echo enabled`
4. Lock the gate on: **Settings → Secrets and variables → Actions → Variables → New repository
   variable** `AXIOM_DEPENDENCY_GRAPH_ENABLED` = `true`
   (or `gh variable set AXIOM_DEPENDENCY_GRAPH_ENABLED --body true --repo dataanalystram/testtool`;
   this is a non-secret variable).

### How the dependency-review gate behaves (`.github/workflows/dependency-review.yml`)

| Dependency graph | `AXIOM_DEPENDENCY_GRAPH_ENABLED` | Result on a PR |
|---|---|---|
| enabled | any | `dependency review` runs `actions/dependency-review-action` with `fail-on-severity: high`; a finding **fails** the check (required automatically; no settings change needed) |
| disabled | unset | probe job reports `dependency graph disabled (HTTP 403)` in the summary and the review job is **skipped** (shown as skipped, never as passed) |
| disabled | `true` | probe job **fails**: the graph was switched off after it had been enabled |

Nothing is weakened by this: the earlier job in `frontend.yml` already failed with 403 on every
web PR and was not gating merges. Once the graph is on, the new check enforces on every PR, not
only on PRs that touch the web app.

If branch protection is configured later, add `dependency review` and `dependency graph probe` to
the required status checks.

## 7. Branch protection for `main` (owner decision; not enabled today)

Verified 2027-01-01: `GET /repos/dataanalystram/testtool/branches/main/protection` is not readable
with the CI token and the repository has no protection rule in use (merges are done by the agents
after green CI under the owner's standing authorisation). Recommended rule (free for public repos),
Settings → **Rules → Rulesets → New branch ruleset** (or *Branches → Add classic branch protection
rule*), target `main`:

1. Restrict deletions; block force pushes (keeps history un-rewritten).
2. Require a pull request before merging; required approvals: 0 while agents merge under the
   owner's authorisation, 1 once a second human is available. Dismiss stale approvals on push.
3. Require status checks to pass, branch up to date before merging. Required checks (job names as
   they appear on PRs): `lint`, `test`, `supply-chain`, `assurance / control-checks`,
   `assurance / readiness-report` (ci-stage-a); `migrations`, `test-impls`, `contracts`
   (integration-guards); `dependency graph probe` (dependency-review); and, because they are
   path-filtered, add `lint · typecheck · unit · build · audit`, the Playwright job and
   `results (passed / failed / skipped)` (frontend) and the stage-b / deploy-m8 jobs only if you
   accept that PRs not touching those paths will wait for them — otherwise keep them advisory and
   rely on the PR gate in `docs/integration/PHASE2_PLAN.md` §4.
4. Require conversation resolution; require linear history **off** (merge commits are used).
5. Do not allow bypass except for the owner account, used only for emergencies and recorded.

CLI equivalent (classic protection, review before running):
`gh api -X PUT repos/dataanalystram/testtool/branches/main/protection --input protection.json`
with `protection.json` written from the list above. Nothing in this runbook changes visibility.

## 8. Secret scanning and push protection

For public repositories both are free. Settings → **Advanced Security** (older UI: *Code security*):

1. **Secret Protection / Secret scanning** → Enable. Alerts appear under *Security → Secret
   scanning*.
2. **Push protection** → Enable. Pushes containing a recognised secret are blocked; a bypass needs
   a stated reason and is recorded. Agents must never bypass; a blocked push means the commit must
   be rewritten locally *before* it is pushed (never rewrite pushed history — rotate the secret
   instead).
3. Optional: *Dependabot alerts* and *Dependabot security updates*.

Check: `gh api repos/dataanalystram/testtool --jq .security_and_analysis` (returns the state of
each feature to an admin; it returned `null` to the CI token on 2027-01-01). CI already runs
gitleaks on every Stage A run (`assurance / control-checks`, redacted output); GitHub secret
scanning adds provider-verified patterns and push-time blocking.

If a secret is ever committed: revoke/rotate it at the provider first, then remove it from the
tip in a normal commit. Do not rewrite history without the owner's explicit authorisation.

## 9. Repository access review (quarterly, and when anyone leaves)

1. Settings → **Collaborators and teams**: list every person and their role; remove anyone who no
   longer needs access; nobody except the owner has Admin.
2. Settings → **Deploy keys**, **Webhooks**, **GitHub Apps** (*Integrations → Applications*):
   remove unused ones; webhooks must use HTTPS and a secret.
3. Your account → Settings → **Developer settings → Personal access tokens** and **Applications
   → Authorized OAuth Apps**: revoke tokens/apps that are unused or broader than needed; prefer
   fine-grained tokens limited to this repository with an expiry.
4. Settings → **Actions → General**: keep "Allow actions … pinned to a full-length commit SHA"
   policy (all third-party actions here are SHA-pinned); workflow permissions default
   **read-only**; "Allow GitHub Actions to create and approve pull requests" **off**.
5. Settings → **Secrets and variables → Actions**: every secret listed here has an owner and a
   rotation date (§5); delete unknown ones.
6. Record the review date and outcome (no names of people in the repository — use roles) in the
   PR or issue that closes the review.

## 10. Time-limited security exceptions (verified enforcement)

| Exception store | Current entries | Expiry enforced by CI? | How |
|---|---|---|---|
| `deny.toml` `[advisories].ignore` + `.cargo/audit.toml` | 1: `RUSTSEC-2026-0543` (chrono unmaintained, not a vulnerability), review by **2027-02-28**, tracked as OI-3 | **yes** | `tools/ci/check_exceptions.sh`, run in ci-stage-a `supply-chain` (`ci.yml` line ~148): fails after the date, and fails if any ignore is not listed with a date |
| `deployment/docker/trivyignore-distroless.yaml` | 0 (`vulnerabilities: []`) | **yes** (by trivy) | entries must carry `expired_at`; trivy re-reports expired entries and the deploy-m8 image scan fails |
| npm (`npm audit --audit-level=high`) | 0 exceptions | n/a | no exception mechanism in use; any high/critical fails the frontend job |
| checkov inline `#checkov:skip` (OpenTofu) | 10 inline justifications (key-policy resource, DR replication per tenant, log-sink versioning, …) | **no** | these are permanent, reviewed design decisions, not vulnerability waivers; review them in the quarterly access review. Follow-up: add a dated register if any becomes a risk acceptance |
| `.gitleaksignore` / `.gitleaks.toml` allowlist | fingerprints of synthetic test fixtures | **no** | allowlist entries must point at synthetic values only; reviewed in PRs |

Action for the chrono exception: it fails CI from **2027-03-01** unless the migration (OI-3) lands
or a new dated review is recorded in both files and in `check_exceptions.sh`.
