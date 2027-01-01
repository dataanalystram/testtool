#!/usr/bin/env python3
"""Summarise test results so skips are reported separately from genuine passes.

Reads nextest JUnit XML and the evidence JSONL records written by axiom-evidence.
Writes a Markdown table to $GITHUB_STEP_SUMMARY (when set) and <evidence dir>/summary.json.
Exit status 1 when:
  * any evidence record has status "fail";
  * AXIOM_REQUIRE_INTEGRATION=1 and any LOCAL (database / Keycloak / PgBouncer) record is
    "skipped" - required integration checks must execute, not skip.
Emulator / real-cloud skips are listed separately and never counted as passes.
"""
import glob
import json
import os
import sys
import xml.etree.ElementTree as ET


MARKER = "AXIOM-EVIDENCE"


def evidence_markers(tc):
    """Statuses of the evidence records a test function wrote (marker lines on its stdout)."""
    out = []
    for tag in ("system-out", "system-err"):
        el = tc.find(tag)
        if el is not None and el.text:
            for line in el.text.splitlines():
                parts = line.strip().split(" ", 2)
                if len(parts) >= 2 and parts[0] == MARKER:
                    out.append(parts[1])
    return out


def junit_counts(paths):
    """Count JUnit test functions. A test function that did not fail and whose evidence records
    were ALL skipped (no pass/fail record) did not execute its checks: it is counted as skipped
    rather than passed, and marked so in junit-effective.xml (a copy; junit.xml is left as nextest wrote it). The required-skip guard is unaffected: it reads
    the evidence records themselves (a skipped local record still fails the job)."""
    c = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0, "reclassified_skipped": 0}
    for p in paths:
        if not os.path.exists(p):
            continue
        tree = ET.parse(p)
        root = tree.getroot()
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        changed = False
        for s in suites:
            suite_reclassified = 0
            for tc in s.findall("testcase"):
                c["tests"] += 1
                if tc.find("failure") is not None:
                    c["failures"] += 1
                elif tc.find("error") is not None:
                    c["errors"] += 1
                elif tc.find("skipped") is not None:
                    c["skipped"] += 1
                else:
                    m = evidence_markers(tc)
                    if m and all(x == "skipped" for x in m):
                        sk = ET.SubElement(tc, "skipped")
                        sk.set("message", f"all {len(m)} evidence record(s) skipped: checks not executed in this job")
                        c["skipped"] += 1
                        c["reclassified_skipped"] += 1
                        suite_reclassified += 1
                        changed = True
            if suite_reclassified:
                s.set("skipped", str(int(s.get("skipped", "0")) + suite_reclassified))
        if changed:
            # The raw nextest report stays untouched (downstream guards parse it); the annotated copy
            # sits next to it as junit-effective.xml and is uploaded with the evidence artifact.
            tree.write(os.path.join(os.path.dirname(p) or ".", "junit-effective.xml"), encoding="utf-8", xml_declaration=True)
    c["passed"] = c["tests"] - c["failures"] - c["errors"] - c["skipped"]
    return c


def main():
    evidence_dir = os.environ.get("AXIOM_EVIDENCE_DIR", "evidence-out")
    junit = sys.argv[1:] or ["target/nextest/ci/junit.xml"]
    records = []
    for f in sorted(glob.glob(os.path.join(evidence_dir, "*.jsonl"))):
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    by = {"pass": [], "fail": [], "skipped": []}
    # The evidence crate's own self-test writes deliberate sample records; they are not checks.
    records = [r for r in records if r.get("suite") != "selftest"]
    for r in records:
        by.setdefault(r["status"], []).append(r)
    required = os.environ.get("AXIOM_REQUIRE_INTEGRATION") == "1"
    local_skips = [r for r in by["skipped"] if r.get("target") == "local"]
    other_skips = [r for r in by["skipped"] if r.get("target") != "local"]
    j = junit_counts(junit)
    summary = {
        "junit": j,
        "evidence": {"pass": len(by["pass"]), "fail": len(by["fail"]), "skipped_local": len(local_skips), "skipped_emulator_or_real": len(other_skips)},
        "failed_checks": [f'{r["suite"]}/{r["test_id"]}' for r in by["fail"]],
        "skipped_checks": [{"check": f'{r["suite"]}/{r["test_id"]}', "target": r.get("target"), "reason": r.get("limitations")} for r in by["skipped"]],
        "integration_required": required,
    }
    os.makedirs(evidence_dir, exist_ok=True)
    with open(os.path.join(evidence_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    md = [
        "## Test results (skips reported separately)",
        "",
        "| source | passed | failed | skipped |",
        "|---|---|---|---|",
        f'| nextest test functions | {j["passed"]} | {j["failures"] + j["errors"]} | {j["skipped"]} |',
        f'| (of which skipped because every evidence record was skipped) | - | - | {j["reclassified_skipped"]} |',
        f'| evidence checks (local) | {len(by["pass"])} | {len(by["fail"])} | {len(local_skips)} |',
        f'| evidence checks (emulator/real, skipped) | - | - | {len(other_skips)} |',
        "",
    ]
    for s in summary["skipped_checks"]:
        md.append(f'- SKIPPED `{s["check"]}` ({s["target"]}): {s["reason"]}')
    for f in summary["failed_checks"]:
        md.append(f"- FAILED `{f}`")
    text = "\n".join(md) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(text)
    rc = 0
    if by["fail"]:
        print(f'::error::{len(by["fail"])} evidence checks failed')
        rc = 1
    if required and local_skips:
        print(f"::error::{len(local_skips)} required local integration checks were skipped (AXIOM_REQUIRE_INTEGRATION=1)")
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
