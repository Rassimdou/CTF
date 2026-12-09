# Client-side bug bounty skills

Fourteen Codex-compatible skills for finding and validating client-side vulnerabilities in authorized web targets. This edition includes context-bound payload workbenches, local parser-library research, worker boundaries, CSP and CSS validation, and attack chains from original research, with browser proof required before a finding is claimed. Research reviewed through 2026-09-25.

| Skill | Use when |
| --- | --- |
| [`client-side-hunt`](skills/client-side-hunt/SKILL.md) | Starting an engagement, mapping flows, and choosing promising hypotheses |
| [`dom-xss`](skills/dom-xss/SKILL.md) | Tracing browser-controlled input to an execution sink |
| [`csp-bypass-validation`](skills/csp-bypass-validation/SKILL.md) | Checking whether an injection has a real effect under enforced CSP, including script gadgets and form actions |
| [`css-injection`](skills/css-injection/SKILL.md) | Testing attacker-controlled CSS for attribute-dependent requests or trusted-UI effects |
| [`client-parser-zero-day`](skills/client-parser-zero-day/SKILL.md) | Researching new parser or sanitizer library flaws locally, then proving target-specific impact |
| [`web-message-boundaries`](skills/web-message-boundaries/SKILL.md) | Reviewing `postMessage`, popups, iframes, or cross-origin message leaks |
| [`browser-channel-hijack`](skills/browser-channel-hijack/SKILL.md) | Testing named OAuth popups and transferred MessagePorts |
| [`client-side-path-traversal`](skills/client-side-path-traversal/SKILL.md) | Testing client-built request paths and same-origin request forgery |
| [`client-navigation-boundaries`](skills/client-navigation-boundaries/SKILL.md) | Testing URL normalization, redirects, and script-capable navigation targets |
| [`prototype-and-clobbering`](skills/prototype-and-clobbering/SKILL.md) | Chaining prototype pollution or HTML injection to a real gadget |
| [`service-worker-boundaries`](skills/service-worker-boundaries/SKILL.md) | Testing registration, imports, worker messages, request policy, and cache isolation |
| [`browser-state-leaks`](skills/browser-state-leaks/SKILL.md) | Testing XS-Leaks and cross-site state inference |
| [`cross-origin-browser-actions`](skills/cross-origin-browser-actions/SKILL.md) | Testing CORS reads, WebSocket hijacking, executable subresources, local HTTP actions, and clickjacking |
| [`validate-client-finding`](skills/validate-client-finding/SKILL.md) | Converting a candidate into a reproducible, reportable finding |

Start with `client-side-hunt`, create a [session sheet](skills/client-side-hunt/assets/session.md) for the target, and load only the specialist skill needed for the current hypothesis. Each skill is a standalone `SKILL.md` with focused references. The payloads are probes with explicit preconditions and expected observations. They are not universal bypasses, and the repository does not claim that a target is vulnerable without a live, in-scope reproduction.

For local JavaScript bundles, the offline index surfaces nearby input and sink candidates:

```bash
python3 skills/client-side-hunt/scripts/js_surface_index.py path/to/downloaded-js > leads.jsonl
```

The [asset inventory](skills/client-side-hunt/scripts/asset_inventory.py) lists relevant scripts from saved HTML without making requests. The optional [browser canary helper](skills/client-side-hunt/scripts/browser_canary.py) compares one baseline URL with one inert-marker URL in fresh Chromium contexts, recording only marker locations and request shapes. It requires Playwright and Chromium; non-GET requests are blocked by default. Both are discovery aids, not vulnerability verdicts. See the [field workflow](skills/client-side-hunt/references/workflow.md) for commands and interpretation.

For a suspected new flaw in a parser or sanitizer library, [`client-parser-zero-day`](skills/client-parser-zero-day/SKILL.md) gives a pinned-version local research loop. Its optional [parser matrix](skills/client-parser-zero-day/scripts/parser_matrix.py) compares string output across browser insertion contexts; the [DOM mode matrix](skills/client-parser-zero-day/scripts/dom_mode_matrix.py) compares live-node return paths with node movement and serialization. Both run with browser network access disabled. Neither establishes a bug in an application by itself.

For an attacker-influenced redirect or browser navigation, [`client-navigation-boundaries`](skills/client-navigation-boundaries/SKILL.md) compares the URL that code validates with the string it ultimately navigates to. Its optional [offline navigation matrix](skills/client-navigation-boundaries/scripts/navigation_matrix.mjs) shows whether reusing a normalized pathname changes origin; the [local exercise](labs/EXERCISES.md) checks that behavior in Chromium.

For a browser proof from a separate loopback origin, start the click-driven page and enter the target URL and observed message schema:

```bash
python3 skills/client-side-hunt/scripts/attacker_probe.py --port 8765
```

Open `http://127.0.0.1:8765/`. It can send a web-message sequence, transfer a `MessagePort` with the first message and send a separate port message, attempt a credentialed CORS read, or open a WebSocket. Tests require a button click. When sibling-subdomain or cookie-site behavior matters, host the [HTML page](skills/client-side-hunt/assets/attacker_probe.html) on a domain you control; the bundled server accepts only its `127.0.0.1` Host header. These tools are inside `client-side-hunt`, so that skill remains usable when its folder is copied alone.

To use with Codex, copy or symlink the individual folders from `skills/` into `~/.codex/skills/`, or point your agent at a skill's `SKILL.md`. Other agents that understand `SKILL.md` can use the same files. Keep this repository as the editable source of truth.

The research ledger in [`research/SOURCES.md`](research/SOURCES.md) records the source and date behind each technique. [`research/CASE_STUDIES.md`](research/CASE_STUDIES.md) extracts huntable lessons from publicly disclosed findings. The [`report template`](templates/finding.md) keeps evidence and limitations visible.

Run the fast checks with `python3 -m unittest discover -s tests -v`. With Playwright and Chromium installed, `python3 tests/browser_smoke.py` verifies click-driven cross-origin message delivery, local probe guards, a CSPT-to-DOM-XSS chain, URL normalization, and a current browser parser technique. `python3 tests/navigation_smoke.py` checks a navigation-origin change against two controls, while `python3 tests/message_port_smoke.py` checks a transferred port and an origin-bound rejection. `python3 tests/browser_canary_smoke.py` checks benign DOM/request marker propagation, `python3 tests/parser_matrix_smoke.py` checks active versus escaped string output, and `python3 tests/dom_mode_matrix_smoke.py` checks node movement versus rawtext reparse. Browser tests may need permission in restricted environments.

The [local exercises](labs/EXERCISES.md) cover a client-side path traversal to DOM XSS chain, a cross-origin message sequence, transferred ports, and navigation reparsing. They use a deliberately vulnerable loopback target and require no external service.

The separate [cross-origin lab](labs/cross_origin_lab.py) compares credentialed CORS reads, HTTP Basic authentication, an unreadable GET side effect, media fallback, classic script execution versus CORP, and a service-worker ORB signal. It binds two loopback ports and uses only inert marker data. Its [browser smoke test](tests/cross_origin_smoke.py) checks positive and negative controls; the ports share a cookie site, so live cross-site cookie and local-network behavior still need target-browser validation.

The [CSS/CSP lab](labs/css_csp_lab.py) uses two loopback origins and only fixed own-data markers. Its [browser smoke test](tests/css_csp_smoke.py) checks attribute selectors, `:has()`, `style-src` and `img-src` gates, multiple enforced policies, report-only policy, missing versus enforced `form-action`, and a trusted-script gadget under `strict-dynamic`. It also prints a browser-specific observation for the historical inline `attr()`/`if()` technique; an accepted CSS syntax is not proof of a network request.

Use only in scope assets and accounts. Prefer canaries and your own data, stop before accessing another person's data, and follow the program's test rules. A source, sink, tool alert, CSP warning, or theoretical chain is a lead until the browser reproduces a concrete attacker-controlled outcome.
