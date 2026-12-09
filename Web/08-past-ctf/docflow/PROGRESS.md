# Document Flow Optimizer — Challenge Progress Writeup

**Status:** In progress. Cache-traversal-escape blocked on live. Active direction: local memory-corruption fuzzing of `html2pdf`.
**Date:** 2026-08-30

---

## 1. Challenge Overview

**App:** "Document Flow Optimizer" — a Flask web app (`app/main.py`, `app/converter.py`) that converts a
user-supplied URL to a PDF using a **custom-built `html2pdf` binary** (`/app/tools/html2pdf`), which is
**PlutoBook 0.19.0** (open-source C++ HTML→PDF renderer) with a custom `--cache` feature added.

**Goal (RCE):** Execute the setuid binary `/readflag please` as uid `app` so it prints/reads `/flag.txt`
(root-owned, mode `0400`). `/readflag` is setuid `4111`. We must return the flag.

**Key layout (from `Dockerfile`):**
- `/flag.txt` (root, `0400`), `/readflag` (setuid `4111`).
- **Entire `/app` is `chown -R app:app /app`** — the `app` user can write anywhere under `/app`
  (including `/app/tools/html2pdf`).
- Gunicorn, 3 workers, `app.main:app`. Cache dir: `/app/work/.cache`.
- **Child-process limits** (`converter._apply_child_limits`):
  `RLIMIT_AS=100MB`, `RLIMIT_FSIZE=51MB`, `RLIMIT_NOFILE=256`, `RLIMIT_NPROC=64`, `RLIMIT_CORE=0`.

**The only sink (app invocation):**
```
cmd = [html2pdf, URL, output_path, "--cache", "/app/work/.cache"]
```
`URL` (the `url=` form field) is fully attacker-controlled → **SSRF**: the app fetches the URL and renders
it to a PDF. No JS engine, no `exec`/`system`, `file://` unsupported.
**Reachable attack surface: the HTML / CSS / SVG / image parsers inside `html2pdf`.**

---

## 2. Infrastructure / Tooling

| Tool | Purpose |
|---|---|
| Attacker HTTP server | `server.py` on `127.0.0.1:8899`, serves `/tmp/opencode/atsrv/www`, returns 200 for all paths, logs to `requests.log`. |
| Public exposure | cloudflared quick tunnel → `https://healthy-ste-supervisors-components.trycloudflare.com`. |
| Local rig | docker container **`dfdbg`** (image `docflow-html2pdf-web`, gdb + root) serving `/w` via `http.server:9000`. Unlimited fast local testing/fuzzing. |
| Binary analysis | Ghidra project (`/tmp/opencode/gproj_loc`); decompiled `cachefn.c` (=`FUN_001cb3e0`, cache path builder), `cachewrite.c` (=`FUN_001ce940`, cache read/write), `main_dec.txt`, etc. |
| Live targets | Old: `https://90d5cc283a3a4afeaf74.kit.sasc.tf` → **New: `https://963b67c058b740e79b68.kit.sasc.tf`** (fresh, empty cache). |

---

## 3. Phase 1 — The Custom Cache Feature

The custom `--cache` flag makes `html2pdf` cache **rendered iframe/subdocument PNGs**.

**Cache key / filename** — built by `FUN_001cb3e0`:
1. **Sanitizer** whitelists `A-Z a-z 0-9 - _ % .`; every other char → `-`.
2. **Percent-decode** `%XX` → raw byte (`%` survives pass 1, so `%2e` → `.`).
3. `.`/`..` segments normalized; **`.png` is ALWAYS appended** (immutable — verified locally:
   `probe.css`→`probe.css.png`, `probe.png`→`probe.png.png`).
4. `last_write_time` age check (~1h) on read.

- **Cache WRITE** (miss): writes the rendered cairo 600×400 RGBA PNG to `cache_dir/<urlpath>.png`.
- **Cache HIT READ** (later conversions): reads `cache_dir/<urlpath>.png`, decodes as image, serves it
  without refetching. Persists across conversions.

**Traversal idea:** `%2e%2e%2f`-style encoding bypasses the sanitizer (it keeps `%`). A path like
`/a/b/c/%2e%2e/%2e%2e/%2e%2e/NAME` would decode to a path that climbs out of the cache dir — potentially
letting us **overwrite `/app/tools/html2pdf`** with `#!/bin/sh` + `/readflag please > "$2"` to exfiltrate
the flag as a returned "PDF".

---

## 4. Phase 2 — Cache primitive CONFIRMED on live

Live fingerprint (attacker-server logs + PDF-size heuristics, repeated conversions):

- **Confirmed cache WRITE + HIT persistence live:** conversion #1 fetched the iframe (miss); conversion #2
  fetched only the parent page, NOT the iframe (hit → persisted).
- **Confirmed in-cache traversal URL** `/a/b/c/%2e%2e/%2e%2e/%2e%2e/NAME` is fetched verbatim and cached at
  `cache/NAME.png`.
- Cache hits persist across conversions on **both** old and new instances.

---

## 5. Phase 3 — BLOCKER: cache escape is impossible on live

Deterministic live testing (fresh unique random paths to dodge cache interference):

- iframe `/a/b/c/%2e%2e/%2e%2e/%2e%2e/up` → **fetched** (normalizes cleanly to `/up`).
- **All leading/excess `..` forms** — `/%2e%2e/%2e%2e/...`, `/x/%2e%2e/%2e%2e/...`, etc. — are **DROPPED at
  the fetch stage** (never reach the attacker server).

**Rule:** remote `html2pdf` fetches an iframe **only if its decoded path normalizes to a valid absolute
path** (no leading `..`). Escaping the cache dir **requires** excess `..`, which is rejected.

**Consequences:**
- Cache writes/reads are **confined to `/app/work/.cache`** (controllable in-cache subdirs + filename only).
- Content is always a **rendered PNG**; extension always one **`.png`**.
- `/app/work/.cache` is **never executed or imported** by the app.
- ⇒ **In-cache is a DEAD END for RCE on the live deployment.** Confirmed identically on the new instance.

**Critical discrepancy:** the **local `dfdbg` binary DOES fetch leading-`..` iframes** (locally escaped cache,
writing `/tmp/scap2/marker.png`), but the **deployed remote binary rejects them** → local copy ≠ deployed
build. Trust live-verified behavior for exploitation.

---

## 6. Phase 4 — Where this leaves the exploit

With cache-file escape blocked and no code execution from the cache dir, the realistic RCE path is a
**memory-corruption bug in the `html2pdf` parsers** (HTML/CSS/SVG/image), turned into `exec /readflag please`.

### Audited so far (all DoS/leak, NO clean RCE):
- HTML parser adoption-agency OOB insert → **assert abort (SIGABRT) = DoS only**.
- foreign-content `at(-1)` → throw/abort; base64/dataURL bounded; error buffer bounded.
- Image ARGB32 stride loop → cairo stride==width*4 ⇒ no OOB; **stb v2.29 patched**.
- Custom `url.cpp` path-normalize: bounded. counters/pad → OOM DoS. `qrcode()`: bounded. `lowerName[64]`: bounded.
- SVG path/transform `parseNumberList(values[6],off,cnt)`: all callers ≤6, bounded.

### Local fuzzing rig (active direction)
- Corpus in `/cor` (22 HTML seeds: tables, SVG, gradients, math, counters, transforms…); image seeds in `/seed`.
- Fuzzer scripts: `sfuzz.py` (HTML/CSS/SVG splice), `imgfuzz.py` (image-byte mutation), `fuzz.py` (generic).
  Each spawns `html2pdf` and flags any `rc<0` except SIGABRT(6)/timeout → saves trigger to `/crash`.
- Rig verified working: ~13–50 iters/s/worker; `http.server:9000` confirmed serving.
- **Looking for SIGSEGV (rc=11).** No clean SEGV found yet; earlier campaign produced only assert aborts.

### Next steps
1. Run longer `sfuzz`/`imgfuzz` parallel campaigns in `dfdbg` hunting SIGSEGV.
2. On any `rc=11`, capture the trigger, root-cause in gdb/Ghidra, and build an RCE primitive.
3. Reconcile the local-vs-remote binary difference before delivering anything against live.

---

## Reference

- Challenge source: `/home/rassim/ctf/docflow/` (`app/`, `tools/html2pdf`, `Dockerfile`, `readflag.c`, `requirements.txt`).
- Live notes: `NOTES.md`.
- Attacker server + logs: `/tmp/opencode/atsrv/`.
- Binary working copy: `/tmp/opencode/html2pdf`; deployed copy: `/tmp/opencode/html2pdf_deployed`.
