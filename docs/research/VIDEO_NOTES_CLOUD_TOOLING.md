# Video Notes: Cloud Test Tooling (Floci, Testcontainers, Toxiproxy, OpenTofu)

**Date reviewed:** 2026-12-30. The goal was to learn how the tool authors themselves use the tools, then check that what the videos show still holds for the versions we pin.

## 1. Access notes (blockers)

- **YouTube video download was blocked.** `yt-dlp` returned "Sign in to confirm you're not a bot" for the default, `web_safari` and `mweb` clients. Transcripts were still obtained for the YouTube talks below. Frames could not be pulled from YouTube.
- Frame analysis was therefore run on two videos hosted elsewhere:
  - the official **Floci CLI demo** (a README asset in the floci-cli GitHub repo)
  - the **Toxiproxy @Scale 2017** talk (38 min, hosted at archive.sirupsen.com)

## 2. Transcripts learned (YouTube)

| Video | ID | Key takeaways for Wigmore Axiom |
|---|---|---|
| Quarkus Insights #256, the Floci creator | `VFYZUZbjzd4` | Floci is a Quarkus-native, fast-start emulator. Container-backed services (RDS, EKS, Lambda) use real engines through the Docker socket, which is why the socket is needed and why fidelity is high for those services. |
| Better Stack, Floci demo | `7s462S-qRY4` | Typical flow is `floci start` → `floci env` → point the SDK/CLI at the endpoint. This confirms the endpoint-override pattern our Rust adapters must support through validated env config. |
| Testcontainers, Jfokus 2023 | `m6JBOrsg5q4` | One throwaway container per test or suite, pinned images, and the library handles cleanup. This is the model for testcontainers-rs with `GenericImage` pinned by digest. |
| Toxiproxy, LISA17 | `XMj8BmNZD4c` | Inject faults at the TCP layer between the app and its dependencies, and write one test per cell of the resiliency matrix. Not for production. |
| OpenTofu state encryption (official) | `rR4IbhlRSkI` | Encrypt state client-side with a key provider. This applies to the real-cloud OpenTofu backends in staging and BYOC. |

## 3. Frame pipeline

The scripts are kept in the project scratch area and are not part of this branch:
- `frames.py`: ffmpeg scene-change keyframes → imagehash pHash dedupe → tesseract OCR → `frames.json` + 4×3 contact sheets
- `dedupe.py`: the fixed-rate variant

1. **Sampling.** Scene detection (`select='gt(scene,0.3)'`) found only **2 frames** in the terminal-heavy Floci demo. Typing changes few pixels, so both videos were re-sampled at a **fixed rate**: every 2 s for the Floci demo and every 15 s for the 38-min talk.
2. **Dedupe.** Perceptual hash (pHash) with a Hamming distance threshold. The Floci demo went down to 12 distinct frames and the Toxiproxy talk to 51.
3. **OCR.** `tesseract --psm 6` on each kept frame, to locate the frames where commands appear.
4. **Review.** 4×3 contact sheets were viewed by eye. Representative frames were exported as the screenshots below.

## 4. Walkthrough: Floci CLI demo

![Floci CLI demo at 0:02: floci-cli README quick-start](media/floci/floci-cli-demo-t0m02s.jpg)
*Source: floci-io/floci-cli README demo video (Floci project, MIT), recorded 17 May 2026 with floci-cli 0.1.2. Frame at ~0:02: the README quick-start (`floci start`, `eval $(floci env)`, `floci az start`).*

![Floci CLI demo at 0:26: floci start pulls floci/floci:latest, then floci status](media/floci/floci-cli-demo-t0m26s.jpg)
*Same source. Frame at ~0:26: `floci start` pulls **`docker.io/floci/floci:latest`**, waits for readiness on `http://localhost:4566`, then `floci status` shows the image, ports, endpoint and version (Floci 1.5.16 at the time).*

- The demo shows the README quick-start, then `floci start`, `floci status` and `floci doctor`. It exports the AWS environment with `floci env` and makes SDK/CLI calls (a DynamoDB table description is visible at ~0:44).
- **The frame at 0:26 is direct visual evidence of the risk we pin against:** with no `--image`, the CLI pulls the floating `:latest` tag and publishes port 4566 (`4566->4566/tcp`, with no 127.0.0.1 bind shown).
- **Re-checked against floci-cli 1.1.5 at commit `c3b5f7b`:** `start`, `env`, `az`, `gcp`, `doctor` and `--image` all still exist.
- What we change from the demo:
  - always pass `--endpoint http://127.0.0.1:4566`, because the 1.1.5 default `localhost.floci.io` depends on public DNS
  - always pass `--image=<ref@sha256>`
  - publish ports on 127.0.0.1 only

## 5. Walkthrough: Toxiproxy @Scale 2017 (Simon Eskildsen, Shopify)

| Time | What happens |
|---|---|
| 18:15 | The HTTP API slide: `POST /proxies`, `POST /proxies/{proxy}/toxics`, … |
| 20:45 | Starts `redis-server` and `toxiproxy-server` |
| 22:00 | `toxiproxy-cli create` a proxy for Redis (listen `127.0.0.1:20000` → upstream `localhost:6379`) |
| 23:00 | `toxiproxy-cli toxic add redis --type latency --attribute latency=1000` |
| 24:00 | `redis-cli -p 20000` shows each command taking **(1.00s)** |
| 24:30 | Ruby test `Toxiproxy[:carts].down do … end`, asserting the page still renders when the carts service is down |

![Toxiproxy HTTP API slide](media/floci/toxiproxy-atscale-t18m15s-http-api.jpg)
*Source: "Resiliency testing with Toxiproxy", Simon Eskildsen, @Scale 2017 (Shopify), archive.sirupsen.com. Frame at 18:15.*

![Creating a proxy with toxiproxy-cli](media/floci/toxiproxy-atscale-t22m00s-create-proxy.jpg)
*Same source. Frame at 22:00.*

![Adding a 1000 ms latency toxic](media/floci/toxiproxy-atscale-t23m00s-add-latency-toxic.jpg)
*Same source. Frame at 23:00.*

![redis-cli observing 1.00 s latency](media/floci/toxiproxy-atscale-t24m00s-redis-latency-observed.jpg)
*Same source. Frame at 24:00.*

![Ruby test using Toxiproxy[:carts].down](media/floci/toxiproxy-atscale-t24m30s-ruby-test.jpg)
*Same source. Frame at 24:30.*

Other lessons from the talk:
- build a **resiliency matrix** (service × dependency → Up / Degraded / Down) and give every cell, and every incident, a test
- prefer systems-level fault injection over mocking for infrastructure faults
- Toxiproxy is not meant for production and is not protocol-aware

### Re-run against Toxiproxy 2.13.0

The binary's checksum was verified against the release `checksums.txt` before running.

| Scenario | Result |
|---|---|
| Baseline through the proxy | **0.01 s** |
| `latency=1000` toxic | **1.01 s** |
| Proxy disabled (the equivalent of `.down`) | **connection refused** |
| `timeout` toxic | cut off at **0.51 s**, as configured |

- **Syntax drift:** the video's `toxiproxy-cli create redis --listen …` is outdated. Version 2.13 takes `toxiproxy-cli create --listen <addr> --upstream <addr> <name>`, with the name last.
- **What we adopt:** put Toxiproxy (pinned by digest) between the app and Postgres, the emulators and the brokers in `tests/recovery`. Each resiliency-matrix cell becomes a test that records evidence in the spec's compliance schema.

## 6. Not done

- No live Floci emulator calls, because there was no Docker daemon.
- No frames from the YouTube talks (download blocked). Their transcripts only.
