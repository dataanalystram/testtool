# tools/video-understanding

Research helpers used for `docs/research/UX_PATTERNS_FROM_VIDEOS.md`. Internal research use only.

## vu.py — product-demo video → keyframe walkthrough
Turns a demo video (MP4, or YouTube storyboard sprites as a fallback) into deduplicated keyframes
(PySceneDetect content detection + perceptual-hash dedupe), optional OCR, transcript-aligned windows,
4x3 contact sheets and a `walkthrough_draft.md` for a human or vision model to read.

```
pip install -r requirements.txt
python vu.py --mp4 demo.mp4 --srt demo.en.srt --out out/demo
python vu.py --youtube <ID> --specs storyboard_specs.json --srt <ID>.en.srt --no-ocr
```
Status: written 30 Dec 2026, **never completed a full run** in the shared sandbox (heavy jobs were
avoided there). Treat as untested. Storyboard spec URLs are signed and expire.

Rules
- Never commit videos, full transcripts, or contact sheets of vendor content. Keep at most a few
  attributed frames (<300 KB) and paraphrased notes.
- Respect the source site's terms; do not bypass bot checks.

## bbcrawl.py — public-docs crawler (WARNING: PUBLIC DOCS ONLY)
Breadth-first crawler on top of **Blood Browser** (pre-alpha, unaudited — tech radar: *assess*).
- Use only on public documentation. **Never** with credentials, cookies, customer data or internal URLs.
- Output (`crawl/*.jsonl`) is a local grep corpus of vendor-copyrighted text: **never commit it**,
  never redistribute it; quote nothing verbatim in docs — paraphrase and cite the URL.
- Keep page counts small and polite (it runs many parallel fetches); honour robots.txt.
```
BLOOD_BROWSER=/path/to/blood-browser python bbcrawl.py NAME SEED_URL PREFIX MAX_PAGES [JOBS]
```
