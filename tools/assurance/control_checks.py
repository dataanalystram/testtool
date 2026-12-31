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

Readiness evidence only; not a certification.
"""
import argparse
import datetime
import glob
import hashlib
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


def name_hashes():
    out = []
    p = REPO / "compliance/assurance/forbidden_name_hashes.txt"
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            n, h = line.split(":", 1)
            out.append((int(n), h.strip().lower()))
    extra = os.environ.get("AXIOM_FORBIDDEN_NAMES", "")
    for name in extra.splitlines():
        name = re.sub(r"[^a-z0-9]", "", name.strip().lower())
        if name:
            out.append((len(name), hashlib.sha256(("axiom-names-guard/v1:" + name).encode()).hexdigest()))
    return out


def find_names(text, hashes):
    """Hash every window of each alphanumeric run whose length matches a listed name."""
    lengths = {n for n, _ in hashes}
    wanted = {h for _, h in hashes}
    hits = 0
    for tok in re.findall(r"[a-z0-9]+", text.lower()):
        for n in lengths:
            for i in range(0, len(tok) - n + 1):
                if hashlib.sha256(("axiom-names-guard/v1:" + tok[i : i + n]).encode()).hexdigest() in wanted:
                    hits += 1
    return hits


def names(a):
    """Fail when lines ADDED by this change contain a listed name (code, docs, file paths). The
    existing tree is counted as known debt (scrubbed in a coordinated pass), not failed."""
    hashes = name_hashes()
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
        current = None
        for line in r.stdout.splitlines():
            if line.startswith("+++ "):
                current = line[6:] if line.startswith("+++ b/") else line[4:]
                h = find_names(current, hashes)
                if h:
                    added_hits += h
                    where.append(f"path {current}")
            elif line.startswith("+") and not line.startswith("+++"):
                h = find_names(line[1:], hashes)
                if h:
                    added_hits += h
                    where.append(str(current))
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
        if find_names(f + "\n" + t, hashes):
            debt_files += 1
    scope = f"added lines vs {base[:12]}" if base else "no base commit (tree count only)"
    actual = (
        f"{len(hashes)} listed names ({'incl. CI secret list' if secret else 'hashed list only'}); {scope}: {added_hits} hits"
        f"{' in ' + ', '.join(sorted(set(where))[:20]) if where else ''}; existing tree debt: {debt_files} files (coordinated scrub pending)"
    )
    if base:
        record(a.out, "ACC-NAMES", ["SOC2-CC6.7"], "no listed company/customer/person name in lines added by this change", added_hits == 0, actual)
    else:
        record(a.out, "ACC-NAMES", ["SOC2-CC6.7"], "no listed name in added lines", False, actual, status="skipped",
               limitations="no base commit to diff against")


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
    p.add_argument("--out", required=True)
    p.add_argument("--base")
    p.add_argument("--gitleaks")
    p.add_argument("--file")
    a = p.parse_args()
    fns = {
        "rls-static": rls_static, "migrations": migrations, "names": names, "secrets": secrets,
        "deps-cargo": deps_cargo, "deps-npm": deps_npm, "licenses-cargo": licenses_cargo,
        "licenses-npm": licenses_npm, "sbom": sbom, "gate": gate,
    }
    if a.check not in fns:
        p.error(f"unknown check {a.check}")
    return fns[a.check](a) or 0


if __name__ == "__main__":
    sys.exit(main())
