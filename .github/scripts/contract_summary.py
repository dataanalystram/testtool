#!/usr/bin/env python3
"""Summarise evidence JSONL records (crates/evidence) from an emulator job as Markdown.

Every contract check writes one evidence record (pass / fail / skipped). A check that failed
but is listed as a known emulator capability gap is re-recorded as `skipped` with a reason
starting "emulator capability gap"; that record supersedes the raw fail. Passed, failed and
skipped are counted separately and a skip is never a pass. Exit code is always 0: the test step
itself carries the verdict."""
import glob
import json
import os
import sys
from collections import defaultdict

root = sys.argv[1] if len(sys.argv) > 1 else "evidence-out"
records = {}
for path in sorted(glob.glob(os.path.join(root, "*.jsonl"))):
    if path.endswith("contract-summary.jsonl"):
        continue
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            key = (r.get("suite"), r.get("test_id"), r.get("provider"))
            prev = records.get(key)
            gap = r["status"] == "skipped" and (r.get("limitations") or "").startswith("emulator capability gap")
            if prev is None or gap or (prev["status"] == "fail" and r["status"] == "pass"):
                records[key] = r

per = defaultdict(lambda: {"pass": 0, "fail": 0, "skipped": 0, "failed": [], "skipped_ids": []})
for (suite, test_id, provider), r in records.items():
    row = per[(suite, provider, r.get("target"))]
    row[r["status"]] += 1
    if r["status"] == "fail":
        row["failed"].append(test_id)
    if r["status"] == "skipped":
        row["skipped_ids"].append(f"{test_id} ({(r.get('limitations') or '')[:80]})")

print("### Contract summary\n\nEmulator results are functional evidence only: not proof of IAM, network isolation or key custody.\n")
if not per:
    print(f"No evidence records under `{root}`: the suite did not run.")
    sys.exit(0)
print("| suite | provider | target | passed | failed | skipped | failed ids | skipped (reason) |")
print("|---|---|---|---:|---:|---:|---|---|")
for (suite, provider, target), v in sorted(per.items(), key=lambda kv: (kv[0][1], kv[0][0])):
    print(f"| {suite} | {provider} | {target} | {v['pass']} | {v['fail']} | {v['skipped']} | "
          f"{', '.join(sorted(v['failed']))} | {'; '.join(sorted(v['skipped_ids']))} |")
tot = [sum(v[k] for v in per.values()) for k in ("pass", "fail", "skipped")]
print(f"\n**Total: {tot[0]} passed, {tot[1]} failed, {tot[2]} skipped**")
