#!/usr/bin/env python3
"""Continuous control checks for M9 assurance. Each check writes ONE evidence record (the
axiom_contracts::EvidenceRecord shape, suite `assurance-controls`) to <out>/assurance-controls.jsonl
and exits 0; `gate` fails the job when any record failed. A check that cannot run records
`skipped` with the reason, never `pass`.

  control_checks.py rls-static        --out DIR
  control_checks.py migrations        --out DIR
  control_checks.py names             --out DIR [--base SHA]
  control_checks.py secrets           --out DIR --gitleaks PATH
  control_checks.py deps-cargo        --out DIR
  control_checks.py deps-npm          --out DIR
  control_checks.py licenses-cargo    --out DIR
  control_checks.py licenses-npm      --out DIR
  control_checks.py sbom              --out DIR --file sbom.cdx.json
  control_checks.py gate              --out DIR
  control_checks.py hash-name         < names   (needs AXIOM_FORBIDDEN_NAMES_KEY; prints keyed list lines)

Readiness evidence only; not a certification.
"""
import argparse
import datetime
import glob
import hashlib
import hmac
import json
import os
import pathlib
import re
import subprocess
import sys

SUITE = "assurance-controls"
VERSION = "assurance-control-checks/1"
REPO = pathlib.Path(__file__).resolve().parents[2]


def git_commit():
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    r = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=REPO)
    return r.stdout.strip() if r.returncode == 0 else "uncommitted"


def record(out, test_id, controls, expected, ok, actual, status=None, limitations=None, artifact=None):
    rec = {
        "test_id": test_id,
        "suite": SUITE,
        "controls": controls,
        "environment": os.environ.get("AXIOM_EVIDENCE_ENV", "ci" if os.environ.get("CI") else "dev"),
        "provider": "local",
        "target": "local",
        "component_version": VERSION,
        "git_commit": git_commit(),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "expected": expected,
        "actual": actual[:2000],
        "status": status or ("pass" if ok else "fail"),
        "artifact": artifact,
        "limitations": limitations,
    }
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "assurance-controls.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"{rec['status'].upper():8} {test_id}: {rec['actual'][:300]}")


def strip_sql_comments(s):
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"--[^\n]*", "", s)


def rls_static(a):
    """Every table created in a migration with a tenant_id column has RLS forced, either directly
    (ALTER TABLE ... FORCE ROW LEVEL SECURITY / apply_tenant_rls('t')) or through a loop calling
    apply_tenant_rls over a list naming it. Static complement of the live SC-001 check."""
    files = sorted((REPO / "migrations").glob("*.sql"))
    sql = strip_sql_comments("\n".join(f.read_text(encoding="utf-8") for f in files))
    tables = {}
    for m in re.finditer(r"CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*\.)?([a-z_][a-z0-9_]*)\s*\(", sql, re.I):
        i, depth = m.end(), 1
        while depth and i < len(sql):
            depth += {"(": 1, ")": -1}.get(sql[i], 0)
            i += 1
        q = ((m.group(1) or "public.") + m.group(2)).lower()
        tables[q] = bool(re.search(r"\btenant_id\b", sql[m.end():i]))
    loop = re.search(r"apply_tenant_rls\(\s*[a-z_][a-z0-9_]*\s*\)", sql, re.I) is not None
    missing = []
    tenant_tables = [q for q, has in sorted(tables.items()) if has]
    for q in tenant_tables:
        s, n = q.split(".")
        direct = re.search(rf"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:{s}\.)?{n}\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", sql, re.I) or re.search(
            rf"apply_tenant_rls\(\s*'(?:{s}\.)?{n}'", sql, re.I
        )
        listed = loop and re.search(rf"'(?:{s}\.)?{n}'", sql)
        if not (direct or listed):
            missing.append(q)
    record(
        a.out,
        "ACC-RLS-STATIC",
        ["SOC2-CC6.1", "ISO27001-A.8.3"],
        "every migration table with a tenant_id column has RLS enabled and forced",
        not missing and bool(tenant_tables),
        f"{len(files)} migrations, {len(tables)} tables, {len(tenant_tables)} with tenant_id, missing RLS: {missing or 'none'}",
        limitations="static heuristic; the live catalog check SC-001 (schema-conformance) is authoritative",
    )


BLOCKS = {
    "A": (20261230000000, 20261231999999),
    "INT": (20270101000000, 20270101009999),
    "C": (20270102000000, 20270102009999),
    "D": (20270103000000, 20270103009999),
    "E": (20270104000000, 20270104009999),
    "F": (20270105000000, 20270105009999),
    "G": (20270106000000, 20270106009999),
    "H": (20270107000000, 20270107009999),
    "I": (20270108000000, 20270108009999),
    "I-b": (20270108100000, 20270108199999),
    "K": (20270109000000, 20270109009999),
    "B": (20270110000000, 20270110009999),
    # Phase 2 (2027-01-01); keep in sync with docs/integration/MIGRATION_REGISTER.md and integration-guards.
    "INT2": (20270111000000, 20270111009999),
    "M10": (20270112000000, 20270112009999),
    "M11": (20270113000000, 20270113009999),
    "M12": (20270114000000, 20270114009999),
    "M13": (20270115000000, 20270115009999),
    "M14": (20270116000000, 20270116009999),
    "M16": (20270117000000, 20270117009999),
    "M17": (20270118000000, 20270118009999),
    "M18": (20270119000000, 20270119009999),
    "M19": (20270120000000, 20270120009999),
    "M20": (20270121000000, 20270121009999),
}


def migrations(a):
    reg = REPO / "docs/integration/MIGRATION_REGISTER.md"
    registered = reg.read_text(encoding="utf-8") if reg.exists() else ""
    errors, seen = [], {}
    files = sorted((REPO / "migrations").glob("*.sql"))
    for f in files:
        m = re.fullmatch(r"(\d{14})_[a-z0-9_]+\.sql", f.name)
        if not m:
            errors.append(f"{f.name}: bad name")
            continue
        v = int(m.group(1))
        if v in seen:
            errors.append(f"{f.name}: duplicate version")
        seen[v] = f.name
        if not any(lo <= v <= hi for lo, hi in BLOCKS.values()):
            errors.append(f"{f.name}: outside reserved blocks")
        if m.group(1) not in registered:
            errors.append(f"{f.name}: not in register")
    if not reg.exists():
        errors.append("register missing")
    record(
        a.out,
        "ACC-MIGRATION-REGISTER",
        ["SOC2-CC8.1", "ISO27001-A.8.32"],
        "migration versions unique, inside a reserved block and recorded in docs/integration/MIGRATION_REGISTER.md",
        not errors,
        f"{len(files)} migrations checked; problems: {errors or 'none'}",
    )


NAMES_FILE = "compliance/assurance/forbidden_name_hashes.txt"
PREFIX_V1 = "axiom-names-guard/v1:"
PREFIX_V2 = b"axiom-names-guard/v2:"
MIN_NAMES_KEY = 32


def norm_name(name):
    return re.sub(r"[^a-z0-9]", "", name.strip().lower())


def names_key():
    """(key bytes or None, problem or None) from AXIOM_FORBIDDEN_NAMES_KEY (>= 32 bytes)."""
    k = os.environ.get("AXIOM_FORBIDDEN_NAMES_KEY", "")
    if not k:
        return None, None
    if len(k.encode()) < MIN_NAMES_KEY:
        return None, f"AXIOM_FORBIDDEN_NAMES_KEY is shorter than {MIN_NAMES_KEY} bytes"
    return k.encode(), None


def keyed_digest(key, name):
    return hmac.new(key, PREFIX_V2 + name.encode(), hashlib.sha256).hexdigest()


class NameMatcher:
    """Matches listed names without holding or printing them in clear text.

    Keyed mode (AXIOM_FORBIDDEN_NAMES_KEY set): `hmac:<len>:<hex>` lines of the committed list and
    names from the AXIOM_FORBIDDEN_NAMES secret are compared as HMAC-SHA256(key, "axiom-names-guard/v2:"
    + name), which cannot be reversed by guessing words without the key. Legacy `<len>:<hex>` lines
    (unkeyed SHA-256) are still checked so coverage never drops; delete them once their keyed
    replacements are committed (`control_checks.py hash-name`).
    Fallback (no key): the legacy unkeyed check; `hmac:` lines cannot be checked and are counted.
    Callers report only counts, file paths and line numbers, never a matched name."""

    def __init__(self, text, secret_names, key):
        self.key = key
        self.v1, self.v2 = {}, {}
        self.unchecked = 0
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("hmac:"):
                _, n, h = line.split(":", 2)
                if key is None:
                    self.unchecked += 1
                else:
                    self.v2.setdefault(int(n), set()).add(h.strip().lower())
            else:
                n, h = line.split(":", 1)
                self.v1.setdefault(int(n), set()).add(h.strip().lower())
        for name in secret_names.splitlines():
            name = norm_name(name)
            if not name:
                continue
            if key is not None:
                self.v2.setdefault(len(name), set()).add(keyed_digest(key, name))
            else:
                self.v1.setdefault(len(name), set()).add(hashlib.sha256((PREFIX_V1 + name).encode()).hexdigest())
        self._mac = hmac.new(key, PREFIX_V2, hashlib.sha256) if key is not None else None

    def count(self):
        return sum(len(v) for v in self.v1.values()) + sum(len(v) for v in self.v2.values())

    def hits(self, text):
        """Number of windows of alphanumeric runs whose digest is listed."""
        n_hits = 0
        for tok in re.findall(r"[a-z0-9]+", text.lower()):
            for n, wanted in self.v1.items():
                for i in range(0, len(tok) - n + 1):
                    if hashlib.sha256((PREFIX_V1 + tok[i : i + n]).encode()).hexdigest() in wanted:
                        n_hits += 1
            for n, wanted in self.v2.items():
                for i in range(0, len(tok) - n + 1):
                    m = self._mac.copy()
                    m.update(tok[i : i + n].encode())
                    if m.hexdigest() in wanted:
                        n_hits += 1
        return n_hits


def name_matcher():
    key, problem = names_key()
    text = (REPO / NAMES_FILE).read_text(encoding="utf-8")
    return NameMatcher(text, os.environ.get("AXIOM_FORBIDDEN_NAMES", ""), key), problem


def scan_diff(diff_text, matcher):
    """Hits in ADDED lines and new file paths of a `git diff --unified=0`. Returns (hits, where):
    `where` names `path:line` (or `path (file path)`); a path that itself contains a listed name is
    shown as `<redacted path #k>`, so no listed name is ever printed."""
    hits, where, files = 0, [], 0
    current, label, lineno, in_hunk = None, None, 0, False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            continue
        if not in_hunk and line.startswith("+++ "):
            files += 1
            current = line[6:] if line.startswith("+++ b/") else line[4:]
            h = matcher.hits(current) if current != "/dev/null" else 0
            label = f"<redacted path #{files}>" if h else current
            if h:
                hits += h
                where.append(f"{label} (file path)")
            continue
        if line.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)(?:,\d+)? @@", line)
            lineno = int(m.group(1)) if m else 0
            in_hunk = True
            continue
        if in_hunk and line.startswith("+"):
            h = matcher.hits(line[1:])
            if h:
                hits += h
                where.append(f"{label}:{lineno}")
            lineno += 1
        elif in_hunk and line.startswith(" "):
            lineno += 1
    return hits, where


def names(a):
    """Fail when lines ADDED by this change contain a listed name (code, docs, file paths). The
    existing tree is counted as known debt (scrubbed in a coordinated pass), not failed. Output
    carries counts, file paths and line numbers only, never a matched name."""
    matcher, problem = name_matcher()
    if problem:
        record(a.out, "ACC-NAMES", ["SOC2-CC6.7"], "no listed name in added lines", False, problem)
        return
    secret = bool(os.environ.get("AXIOM_FORBIDDEN_NAMES"))
    base = a.base if a.base and set(a.base) != {"0"} else None
    added_hits, where = 0, []
    if base:
        r = subprocess.run(["git", "diff", "--unified=0", "--no-color", f"{base}...HEAD"], capture_output=True, text=True, cwd=REPO)
        if r.returncode != 0:
            r = subprocess.run(["git", "diff", "--unified=0", "--no-color", base, "HEAD"], capture_output=True, text=True, cwd=REPO)
        if r.returncode != 0:
            record(a.out, "ACC-NAMES", ["SOC2-CC6.7"], "no listed name in added lines", False, "", status="skipped",
                   limitations=f"git diff against {base} failed: {r.stderr.strip()[:200]}")
            return
        added_hits, where = scan_diff(r.stdout, matcher)
    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, cwd=REPO).stdout.splitlines()
    debt_files = 0
    for f in tracked:
        p = REPO / f
        try:
            if p.stat().st_size > 2_000_000:
                continue
            t = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if matcher.hits(f + "\n" + t):
            debt_files += 1
    mode = "keyed HMAC-SHA256" if matcher.key is not None else "unkeyed fallback (AXIOM_FORBIDDEN_NAMES_KEY absent)"
    scope = f"added lines vs {base[:12]}" if base else "no base commit (tree count only)"
    actual = (
        f"{matcher.count()} listed names, {mode}{', incl. CI secret list' if secret else ''}"
        f"{f', {matcher.unchecked} keyed entries not checkable without the key' if matcher.unchecked else ''}; {scope}: {added_hits} hits"
        f"{' at ' + ', '.join(sorted(set(where))[:20]) if where else ''}; existing tree debt: {debt_files} files (coordinated scrub pending)"
    )
    if base:
        record(a.out, "ACC-NAMES", ["SOC2-CC6.7"], "no listed company/customer/person name in lines added by this change", added_hits == 0, actual)
    else:
        record(a.out, "ACC-NAMES", ["SOC2-CC6.7"], "no listed name in added lines", False, actual, status="skipped",
               limitations="no base commit to diff against")


def hash_name(a):
    """Print keyed list lines (`hmac:<len>:<hex>`) for names read from stdin, one per line. Needs
    AXIOM_FORBIDDEN_NAMES_KEY; run it locally, never in CI logs, and commit only the output."""
    key, problem = names_key()
    if key is None:
        print(problem or "AXIOM_FORBIDDEN_NAMES_KEY is not set", file=sys.stderr)
        return 2
    for name in sys.stdin.read().splitlines():
        name = norm_name(name)
        if name:
            print(f"hmac:{len(name)}:{keyed_digest(key, name)}")
    return 0


def run(cmd, cwd=REPO):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    return r.returncode, r.stdout, r.stderr


def secrets(a):
    if not a.gitleaks or not os.path.exists(a.gitleaks):
        record(a.out, "ACC-SECRETS", ["SOC2-CC6.1", "ISO27001-A.8.4"], "gitleaks finds no secret", False, "", status="skipped",
               limitations="gitleaks binary not available")
        return
    report = os.path.join(a.out, "gitleaks.json")
    rc, _, err = run([a.gitleaks, "git", "--redact", "--no-banner", "--exit-code", "1", "--log-opts=HEAD", "--report-format", "json", "--report-path", report, "."])
    findings = []
    try:
        findings = json.load(open(report, encoding="utf-8")) or []
    except (OSError, ValueError):
        pass
    summary = sorted({f"{f.get('RuleID')}@{f.get('File')}" for f in findings})[:50]
    record(
        a.out,
        "ACC-SECRETS",
        ["SOC2-CC6.1", "ISO27001-A.8.4"],
        "gitleaks (redacted) finds no secret in the history reachable from HEAD",
        rc == 0 and not findings,
        f"exit {rc}; {len(findings)} findings {summary if summary else ''}; {err.strip()[-300:] if rc not in (0, 1) else ''}",
        artifact="gitleaks.json (redacted)",
    )


def deps_cargo(a):
    rc, out, err = run(["cargo", "audit", "--json"])
    try:
        d = json.loads(out)
        vulns = d.get("vulnerabilities", {}).get("count", "?")
        warns = {k: len(v) for k, v in (d.get("warnings") or {}).items()}
    except ValueError:
        vulns, warns = "?", {}
    record(a.out, "ACC-DEPS-CARGO", ["SOC2-CC7.1", "ISO27001-A.8.8"],
           "cargo audit: no unignored RustSec vulnerability (time-boxed ignores in .cargo/audit.toml)",
           rc == 0, f"exit {rc}; vulnerabilities {vulns}; warnings {warns}; {err.strip()[-200:] if rc else ''}")


def deps_npm(a):
    web = REPO / "apps/web"
    if not (web / "package-lock.json").exists():
        record(a.out, "ACC-DEPS-NPM", ["SOC2-CC7.1"], "npm audit clean", False, "", status="skipped", limitations="no package-lock.json")
        return
    rc, out, err = run(["npm", "audit", "--package-lock-only", "--audit-level=high", "--json"], cwd=web)
    try:
        meta = json.loads(out).get("metadata", {}).get("vulnerabilities", {})
    except ValueError:
        meta = {}
    high = int(meta.get("high", 0) or 0) + int(meta.get("critical", 0) or 0)
    ok = rc == 0 and high == 0
    record(a.out, "ACC-DEPS-NPM", ["SOC2-CC7.1", "ISO27001-A.8.8"], "npm audit (lockfile): no high or critical advisory",
           ok, f"exit {rc}; {meta or err.strip()[-200:]}")


def licenses_cargo(a):
    rc, out, err = run(["cargo", "deny", "--locked", "check", "licenses"])
    record(a.out, "ACC-LICENSE-CARGO", ["SOC2-CC8.1", "ISO27001-A.5.32"], "cargo deny: every crate licence is on the deny.toml allow list",
           rc == 0, f"exit {rc}; {(err or out).strip()[-400:]}")


def licenses_npm(a):
    pol = json.loads((REPO / "compliance/assurance/license_policy.json").read_text(encoding="utf-8"))
    lock = json.loads((REPO / "apps/web/package-lock.json").read_text(encoding="utf-8"))
    allow, review, deny = set(pol["allow"]), set(pol["review"]), pol["deny_patterns"]
    bad, reviewed = [], []
    for path, meta in sorted(lock.get("packages", {}).items()):
        if not path or meta.get("link"):
            continue
        lic = meta.get("license")
        name = path.split("node_modules/")[-1]
        if not isinstance(lic, str) or not lic.strip():
            bad.append(f"{name}: no licence")
            continue
        ids = [x for x in re.split(r"\s+(?:OR|AND)\s+|[()]", lic) if x.strip()]
        disj = " OR " in lic and " AND " not in lic
        if any(any(p.lower() in i.lower() for p in deny) for i in ids) and not (disj and any(i in allow for i in ids)):
            bad.append(f"{name}: {lic}")
        elif (disj and any(i in allow for i in ids)) or all(i in allow for i in ids):
            continue
        elif all(i in allow or i in review for i in ids):
            reviewed.append(f"{name}: {lic}")
        else:
            bad.append(f"{name}: {lic} (not on the allow or review list)")
    record(a.out, "ACC-LICENSE-NPM", ["SOC2-CC8.1", "ISO27001-A.5.32"],
           "every npm package in apps/web/package-lock.json has an allowed (or listed-for-review) licence",
           not bad, f"{len(lock.get('packages', {})) - 1} packages; disallowed {bad[:30] or 'none'}; review-listed {reviewed[:30]}")


def sbom(a):
    try:
        d = json.load(open(a.file, encoding="utf-8"))
    except (OSError, ValueError) as e:
        for tid in ("ACC-SBOM-CARGO", "ACC-SBOM-NPM"):
            record(a.out, tid, ["SOC2-CC8.1"], "CycloneDX SBOM generated", False, f"cannot read SBOM: {e}")
        return
    comps = d.get("components", [])
    spec = d.get("specVersion")
    fmt_ok = d.get("bomFormat") == "CycloneDX" and bool(spec)
    for tid, eco in (("ACC-SBOM-CARGO", "pkg:cargo/"), ("ACC-SBOM-NPM", "pkg:npm/")):
        n = sum(1 for c in comps if str(c.get("purl", "")).startswith(eco))
        record(a.out, tid, ["SOC2-CC8.1", "ISO27001-A.8.28"], f"CycloneDX SBOM lists {eco} components",
               fmt_ok and n > 0, f"bomFormat={d.get('bomFormat')} specVersion={spec}; {n} {eco} components of {len(comps)}",
               artifact=os.path.basename(a.file))


def gate(a):
    failed, counts = [], {"pass": 0, "fail": 0, "skipped": 0}
    for f in glob.glob(os.path.join(a.out, "assurance-controls.jsonl")):
        for line in open(f, encoding="utf-8"):
            if line.strip():
                r = json.loads(line)
                counts[r["status"]] = counts.get(r["status"], 0) + 1
                if r["status"] == "fail":
                    failed.append(r["test_id"])
    print(f"control checks: {counts}")
    for t in failed:
        print(f"::error::control check failed: {t}")
    return 1 if failed else 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("check")
    p.add_argument("--out")
    p.add_argument("--base")
    p.add_argument("--gitleaks")
    p.add_argument("--file")
    a = p.parse_args()
    fns = {
        "rls-static": rls_static, "migrations": migrations, "names": names, "secrets": secrets,
        "deps-cargo": deps_cargo, "deps-npm": deps_npm, "licenses-cargo": licenses_cargo,
        "licenses-npm": licenses_npm, "sbom": sbom, "gate": gate, "hash-name": hash_name,
    }
    if a.check not in fns:
        p.error(f"unknown check {a.check}")
    if a.check != "hash-name" and not a.out:
        p.error("--out is required")
    return fns[a.check](a) or 0


if __name__ == "__main__":
    sys.exit(main())
