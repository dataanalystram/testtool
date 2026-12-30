#!/usr/bin/env python3
"""video-understanding: turn a product-demo video into deduplicated, OCR'd, transcript-aligned
keyframes plus contact sheets that a human (or a vision model) can read as a workflow.

Sources (pick one):
  --mp4 PATH_OR_URL           a downloadable video (vendor-hosted MP4, or yt-dlp output <=720p)
  --youtube ID --specs FILE   YouTube storyboard sprites (fallback when the video stream is
                              bot-blocked; frames are 160x90..320x180, every 2-10 s)
Optional:
  --srt FILE                  transcript (analyze_video / yt-dlp subs / faster-whisper output)
  --out DIR                   output directory (default out/<name>)
  --threshold 27              PySceneDetect ContentDetector threshold (mp4 mode)
  --phash 6                   max Hamming distance treated as a duplicate frame
Outputs in DIR: frames/*.jpg (deduped keyframes), index.json (t, ocr, transcript window),
                sheet_XX.jpg (4x3 contact sheets with timestamps), walkthrough_draft.md
Internal research use only: never commit full videos or transcripts; keep a few attributed
frames (<300 KB each) and paraphrased notes.
"""
import argparse, json, os, re, subprocess, sys, urllib.request
from PIL import Image, ImageDraw, ImageOps
import imagehash

def sh(*a, **k): return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout

def parse_srt(path):
    if not path or not os.path.exists(path): return []
    cues, txt = [], open(path, encoding="utf-8", errors="ignore").read()
    for m in re.finditer(r"(\d+):(\d+):(\d+)[,.](\d+)\s*-->\s*(\d+):(\d+):(\d+)[,.](\d+)\s*\n(.*?)(?:\n\n|\Z)", txt, re.S):
        g = m.groups(); s = int(g[0])*3600+int(g[1])*60+int(g[2])+int(g[3])/1000
        t = " ".join(l.strip() for l in g[8].splitlines() if l.strip())
        if t and (not cues or cues[-1][1] != t): cues.append((s, t))
    return cues

def window(cues, a, b):
    seen, out = set(), []
    for s, t in cues:
        if a - 2 <= s < b:
            for w in [t]:
                if w not in seen: seen.add(w); out.append(w)
    return re.sub(r"\s+", " ", " ".join(out))[:600]

def ocr(img_path, upscale):
    p = img_path
    if upscale > 1:
        im = Image.open(img_path); im = im.resize((im.width*upscale, im.height*upscale), Image.LANCZOS)
        p = img_path + ".ocr.png"; ImageOps.grayscale(im).save(p)
    try: t = sh("tesseract", p, "-", "--psm", "11")
    finally:
        if p != img_path and os.path.exists(p): os.remove(p)
    words = [w for w in re.split(r"\s+", t) if len(w) > 2 and re.search(r"[A-Za-z]{3}", w)]
    return " ".join(words)[:500]

def frames_from_mp4(src, out, threshold):
    from scenedetect import detect, ContentDetector
    if src.startswith("http"):
        local = os.path.join(out, "video.mp4")
        if not os.path.exists(local): urllib.request.urlretrieve(src, local)
        src = local
    scenes = detect(src, ContentDetector(threshold=threshold))
    pts = [(s.get_seconds() + e.get_seconds()) / 2 for s, e in scenes] or [1.0]
    res = []
    for t in pts:
        f = os.path.join(out, "frames", f"t{int(t):05d}.jpg")
        sh("ffmpeg", "-loglevel", "error", "-y", "-ss", f"{t:.2f}", "-i", src, "-frames:v", "1",
           "-vf", "scale='min(1280,iw)':-2", "-q:v", "4", f)
        res.append((t, f))
    return res, 1

def frames_from_storyboard(vid, specs, out):
    s = json.load(open(specs))[vid]
    per = s["cols"] * s["rows"]; sheets = -(-s["count"] // per); res = []
    for n in range(sheets):
        p = os.path.join(out, f"sprite_{n}.jpg")
        if not os.path.exists(p): urllib.request.urlretrieve(s["base"].format(n=n), p)
        im = Image.open(p); w, h = im.width // s["cols"], im.height // s["rows"]
        for k in range(per):
            idx = n * per + k
            if idx >= s["count"]: break
            r, c = divmod(k, s["cols"]); t = idx * s["interval_ms"] / 1000
            tile = im.crop((c*w, r*h, c*w+w, r*h+h))
            if tile.getbbox() is None: continue
            f = os.path.join(out, "frames", f"t{int(t):05d}.jpg"); tile.save(f, quality=90)
            res.append((t, f))
    return res, 3

def dedupe(frames, maxd):
    keep, last = [], None
    for t, f in frames:
        h = imagehash.phash(Image.open(f))
        if last is not None and h - last <= maxd: os.remove(f); continue
        keep.append((t, f)); last = h
    return keep

def sheets(items, out, cols=4, rows=3, tw=480):
    paths = []
    for i in range(0, len(items), cols*rows):
        chunk = items[i:i+cols*rows]
        th = int(tw * 9 / 16) + 22
        sheet = Image.new("RGB", (cols*tw, rows*th), "white"); d = ImageDraw.Draw(sheet)
        for j, it in enumerate(chunk):
            im = Image.open(it["frame"]).convert("RGB"); im.thumbnail((tw, th-22))
            x, y = (j % cols)*tw, (j // cols)*th
            sheet.paste(im, (x, y+22)); d.text((x+4, y+4), f"{it['t_hms']}  #{i+j}", fill="black")
        p = os.path.join(out, f"sheet_{i//(cols*rows):02d}.jpg"); sheet.save(p, quality=80); paths.append(p)
    return paths

def hms(t): t = int(t); return f"{t//3600:d}:{t%3600//60:02d}:{t%60:02d}" if t >= 3600 else f"{t//60:d}:{t%60:02d}"

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--mp4"); ap.add_argument("--youtube"); ap.add_argument("--specs")
    ap.add_argument("--srt"); ap.add_argument("--out"); ap.add_argument("--name"); ap.add_argument("--threshold", type=float, default=27)
    ap.add_argument("--phash", type=int, default=6); ap.add_argument("--no-ocr", action="store_true"); a = ap.parse_args()
    name = a.name or a.youtube or os.path.splitext(os.path.basename(a.mp4 or "video"))[0]
    out = a.out or os.path.join("out", name); os.makedirs(os.path.join(out, "frames"), exist_ok=True)
    frames, up = frames_from_mp4(a.mp4, out, a.threshold) if a.mp4 else frames_from_storyboard(a.youtube, a.specs, out)
    frames = dedupe(sorted(frames), a.phash)
    cues = parse_srt(a.srt); items = []
    for i, (t, f) in enumerate(frames):
        nxt = frames[i+1][0] if i+1 < len(frames) else t + 30
        items.append({"t": round(t, 1), "t_hms": hms(t), "frame": f,
                      "ocr": "" if a.no_ocr else ocr(f, up), "transcript": window(cues, t, nxt)})
    json.dump({"name": name, "source": a.mp4 or f"https://www.youtube.com/watch?v={a.youtube}", "frames": items},
              open(os.path.join(out, "index.json"), "w"), indent=1)
    sp = sheets(items, out)
    with open(os.path.join(out, "walkthrough_draft.md"), "w") as fo:
        fo.write(f"# {name}\n\n| # | t | on-screen text (OCR) | narration |\n|---|---|---|---|\n")
        for i, it in enumerate(items):
            fo.write(f"| {i} | {it['t_hms']} | {it['ocr'][:160]} | {it['transcript'][:220]} |\n")
    print(json.dumps({"name": name, "keyframes": len(items), "sheets": sp}))

if __name__ == "__main__": main()
