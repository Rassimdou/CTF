# Field workflow

## Target worksheet

| Field | Capture |
| --- | --- |
| Scope | Program URL, asset, excluded paths, test limits |
| Actors | Anonymous, low privilege, elevated test account, attacker origin |
| Entry | Shareable route or attacker-owned object and required click |
| Parser | URL decoding, router, JSON parsing, HTML parser, framework rendering |
| Boundary | Same origin to cross origin; untrusted data to DOM; client route to authenticated API |
| Evidence | HAR, console, exact browser build, source location, before/after state |

If the program provides a scope CSV, read each asset's submission and bounty fields separately; they can differ. Record named exclusions and account/header rules before requests. A 403 or login gate is a reachability result: record it, make at most one normal-browser comparison if useful, then move to an accessible route. Do not treat an error page or blocked route as application behavior.

## Efficient loop

1. Capture a clean baseline request and UI state.
2. Introduce a distinct canary in one input at a time. Avoid noisy broad fuzzing until a source is shown to influence a meaningful sink.
3. Trace the canary in the browser: Sources search/breakpoints, network initiator, DOM change, and security-policy console messages.
4. Form one falsifiable hypothesis. Specify the expected browser effect and an observation that would disprove it.
5. Verify with an attacker-origin page or attacker-owned content and a separate victim-role session. Reopen a fresh tab or profile to rule out console modifications and stale state.
6. Save the smallest reproducer and write down what the attacker actually controls. Escalate impact only through capabilities demonstrated using your own accounts.

## JavaScript triage when bundles are available

Search fetched bundles and source maps for a boundary pair, then inspect the surrounding function and trigger. Useful first-pass searches are `addEventListener('message'`, `postMessage(`, `new MessageChannel`, `window.open(`, `fetch(`, `axios.`, `dangerouslySetInnerHTML`, `innerHTML`, `insertAdjacentHTML`, `importScripts(`, `serviceWorker.register(`, `location.hash`, `URLSearchParams`, and `Object.assign(`. Minified matches are leads; use DevTools pretty-printing and breakpoints to identify the runtime value. Favor a source-to-sink pair over a high count of sink matches.

Download only a few route-relevant scripts first. Separate application chunks from bundled frameworks, SDKs, workers, and documentation renderers before ranking matches. An empty index result means no pair met that tool's distance and scope heuristics; it does not mean the route has no client-side input. Widen the window only after checking which source and sink families are actually present.

The [asset inventory](../scripts/asset_inventory.py) reads saved HTML and lists scripts and module preloads on the page host or explicitly named hosts. It makes no requests and does not infer that a CDN is in scope. For example:

```bash
python3 skills/client-side-hunt/scripts/asset_inventory.py saved-page.html \
  --page-url https://app.example.test/feature --allowed-host cdn.example.test
```

Review ownership and program scope before fetching a listed CDN script. The output's `same_origin` flag is a URL comparison, not an ownership assertion.

The inventory resolves each reference against the `<base>` URL in effect at that point in the saved HTML and omits scripts inside inert `<template>`/`<noscript>` content and non-JavaScript script types. It remains an offline approximation: confirm which assets load in the real browser, especially when scripts are added at runtime ([HTML script processing](https://html.spec.whatwg.org/multipage/scripting.html), [JavaScript MIME types](https://mimesniff.spec.whatwg.org/#javascript-mime-type)).

For a promising route, preserve three browser artifacts: the attacker-controlled input before parsing, the value at the relevant JavaScript call, and the outgoing request or DOM effect. This distinguishes a true chain from a source that merely appears in the same bundle as a sink.

The optional offline index accepts only local files and emits JSON lines. From the repository root: `python3 skills/client-side-hunt/scripts/js_surface_index.py path/to/downloaded-js --distance 1800`. A short distance is useful for minified bundles; a long distance raises noise. The index does not resolve data flow, check reachability, or make network requests. Inspect one lead in the browser, then record the result before expanding the search.

It recognizes code inside JavaScript template expressions while ignoring template text, but its block matching is still a lexer heuristic rather than a full JavaScript parse.

For a single URL candidate, the optional [browser canary helper](../scripts/browser_canary.py) compares a baseline with a same-origin probe in fresh Chromium contexts. It requires the `playwright` Python package and Chromium. The marker should be inert and unique; it may naturally appear in analytics that record the page URL.

```bash
python3 skills/client-side-hunt/scripts/browser_canary.py \
  --baseline 'https://app.example.test/feature' \
  --probe 'https://app.example.test/feature?item=CSH_7f2' \
  --marker CSH_7f2 --target-host app.example.test \
  --researcher YOUR_H1_USERNAME --chromium /usr/bin/chromium
```

The helper does not crawl, store response bodies, or persist cookies. It blocks non-GET/HEAD requests to every host and top-level navigation away from the baseline origin by default; the output labels blocked requests as **attempts**. A GET can still change state on a flawed application, so inspect the route before use. The `other_host` label only means a host was not declared, not that it is out of scope or third-party. Focus on `new_target_client_requests` and `marker_target_client_requests`, which exclude the inevitable probe page load; treat analytics copies of the page URL separately. If the feature requires other methods, inspect those operations first, then opt into `--allow-non-get`. `--storage-state` can load an own-account Playwright session; keep that file and output private. The research header is added only to same-origin requests so it does not change cross-origin subresource behavior. A marker in the DOM or request attempt is a lead; trace the code and apply the five validation gates before reporting.

For a real attacker-origin check, run `python3 skills/client-side-hunt/scripts/attacker_probe.py --port 8765` and open its loopback URL in a separate browser profile. It can send an observed `postMessage` sequence, transfer a `MessagePort` with the first message and send a follow-up through that port, attempt a CORS read, or open a WebSocket after a click. A transfer log is only an attempt; a reply on the port or target-side effect is the observation. It keeps observations in the page. Loopback is cross-origin from a remote target, but it does not reproduce every same-site cookie or sibling-subdomain condition; host the [HTML asset](../assets/attacker_probe.html) on an origin you own for those cases. The bundled server accepts only its `127.0.0.1` Host header.

## Decision loop for each candidate

1. Write the expected effect and the earliest observation that would disprove it.
2. Use a marker to confirm attacker control at the source. If control fails, close the candidate.
3. Trace the marker to the sink or request in DevTools. If it dies at a parser or guard, record the exact barrier and test only variants that target that barrier.
4. Replay from a clean victim session through the attacker-deliverable path. If it works only after a console edit or disabled browser policy, close or downgrade it.
5. Compare the result with an unmodified control run, then apply [`validate-client-finding`](../../validate-client-finding/SKILL.md).

Keep at most a few active hypotheses per feature. Move on once an input is unreachable, a critical request property is fixed incompatibly with the target endpoint, or two well-chosen parser variants show the same blocking behavior. This prevents a payload list from consuming the engagement without improving the evidence.

## High-yield pivots

- A reflected token inside a CSS selector, template, or URL may need context-specific parsing before it reaches HTML or script. Trace each parser boundary.
- A script bundle with many dangerous sinks is useful only after identifying a victim-reachable source and execution path.
- A protected API request built from route data may produce a stronger chain than a cosmetic HTML injection.
- Cross-origin messaging often fails on relationship constraints: test whether the attacker can actually obtain the required iframe or popup reference.
