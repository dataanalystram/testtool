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


def junit_counts(paths):
    c = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for p in paths:
        if not os.path.exists(p):
            continue
        root = ET.parse(p).getroot()
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        for s in suites:
            for tc in s.findall("testcase"):
                c["tests"] += 1
                if tc.find("failure") is not None:
                    c["failures"] += 1
                elif tc.find("error") is not None:
                    c["errors"] += 1
                elif tc.find("skipped") is not None:
                    c["skipped"] += 1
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
