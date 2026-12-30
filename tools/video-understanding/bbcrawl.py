#!/usr/bin/env python3
"""Breadth-first public-docs crawler on top of Blood Browser (pre-alpha; PUBLIC DOCS ONLY,
never with credentials or customer data). Output is a local JSONL corpus for grep/notes and is
NOT committed to any repo (vendor copyright).

usage: bbcrawl.py NAME SEED_URL PREFIX MAX_PAGES [JOBS]
"""
import json, os, re, subprocess, sys, tempfile, time
from urllib.parse import urljoin, urldefrag

BB = os.environ.get("BLOOD_BROWSER", os.path.expanduser("~/bin/blood-browser"))
name, seed, prefix, maxp = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
jobs = sys.argv[5] if len(sys.argv) > 5 else "16"
out = f"crawl/{name}.jsonl"
seen, frontier, n = set(), [seed], 0
link_re = re.compile(r"\]\((https?://[^)\s]+)\)")
skip = re.compile(r"\.(png|jpe?g|gif|svg|pdf|zip|mp4|webp)(\?|$)|/api-reference/|[?&](filters|lang)=", re.I)
t0 = time.time()
with open(out, "w") as fo:
    while frontier and n < maxp:
        batch = []
        for u in frontier:
            u = urldefrag(u)[0]
            if u not in seen and any(u.startswith(p) for p in prefix.split(",")) and not skip.search(u):
                seen.add(u); batch.append(u)
            if len(batch) + n >= maxp: break
        frontier = []
        if not batch: break
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("\n".join(batch)); lst = tf.name
        # full markdown (keeps sidebar nav -> link discovery); content is trimmed later by readers
        r = subprocess.run([BB, "markdown", "--urls-file", lst, "-j", jobs], capture_output=True, text=True, timeout=900)
        lines = r.stdout.splitlines()
        if len(batch) == 1:  # single URL -> plain markdown on stdout, not JSONL
            lines = [json.dumps({"url": batch[0], "status": 200 if r.returncode == 0 else 0, "content": r.stdout})]
        for line in lines:
            try: d = json.loads(line)
            except Exception: continue
            if d.get("status") != 200: continue
            c = d.get("content", "")
            fo.write(json.dumps({"url": d["url"], "title": d.get("title"), "content": c}) + "\n"); n += 1
            frontier += [urljoin(d["url"], l) for l in link_re.findall(c)]
        print(f"{name}: {n} pages, frontier {len(frontier)}, {time.time()-t0:.0f}s", flush=True)
print("done", name, n, out)
