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
