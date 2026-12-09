# Local browser exercises

Run `python3 labs/local_target.py --port 8766` and, in another terminal, `python3 skills/client-side-hunt/scripts/attacker_probe.py --port 8765`. Both bind to `127.0.0.1` and keep test data local.

1. Open `http://127.0.0.1:8766/cspt?id=123`. Trace the query value through `URLSearchParams`, the constructed `fetch` URL, and `innerHTML`. Find a query value that makes the browser request `/api/html` and sets `data-proof` on the document. Write down the raw query, decoded value, constructed request, and final Network URL. The [CSPT workbench](../skills/client-side-path-traversal/references/payload-workbench.md) gives parser-stage probes.
2. Open the browser proof page at `http://127.0.0.1:8765/`. Set the target to `http://127.0.0.1:8766/message` and use two messages to set, then commit, a `CSH_7f2` marker. Confirm the reply appears on the attacker origin. Then explain why changing the message listener to require an exact origin would stop that delivery. The [web-message workbench](../skills/web-message-boundaries/references/payload-workbench.md) shows the relationship to a real target.
3. On the browser proof page, set the target to `http://127.0.0.1:8766/port`, the exact target origin to `http://127.0.0.1:8766`, and the messages array to `[{"type":"handshake"}]`. Select **Transfer a MessagePort with the first message**, then click **Load iframe and send messages**. A `ready` reply proves that the lab listener accepted the port. Click **Send through port** with `{"type":"ping","value":"CSH_7f2"}` and verify the `ack` reply. Repeat against `/port?strict`; the lab rejects the foreign origin and sends no port reply. Click the lab's **Run same-origin control** button to confirm the strict listener still accepts an intended sender. `python3 tests/message_port_smoke.py` checks all three outcomes in Chromium.
4. Open `http://127.0.0.1:8766/navigation?next=/..//127.0.0.1:8765/`. The first parsed URL remains on port 8766, while its normalized pathname begins `//127.0.0.1:8765/`. In separate fresh tabs, click **Navigate using normalized pathname** and **Navigate using validated href**. The first lands on port 8765; the second remains on port 8766. Run the [offline navigation matrix](../skills/client-navigation-boundaries/scripts/navigation_matrix.mjs) with the same base and value, then explain why its output alone would not prove a target bug. `python3 tests/navigation_smoke.py` also checks a direct external URL against the guarded branch.
5. Run the [browser canary helper](../skills/client-side-hunt/scripts/browser_canary.py) against `/canary` and `/canary?probe=CSH_7f2` with `--target-host 127.0.0.1`. It should record the marker in visible text and a `/canary-api` GET, then you should reject it as an XSS claim because the page uses `textContent`. `python3 tests/browser_canary_smoke.py` checks this distinction automatically when Playwright and Chromium are available.

The fixtures intentionally omit defenses so the browser mechanics are visible. A real finding requires the same chain against an in-scope target with its actual CSP, frame, cookie, origin, and authorization checks. `python3 tests/browser_smoke.py` checks the message and CSPT exercises plus two parser behaviors in Chromium; it now also requires Playwright to click the browser proof page.

For local parser-library research, run `python3 tests/parser_matrix_smoke.py`. It compares an identity transform that preserves active markup with a text-escaping transform that keeps the same input inert. Use the [parser-library skill](../skills/client-parser-zero-day/SKILL.md) to adapt that matrix to a pinned local library build and the application's actual API mode.

Run `python3 tests/dom_mode_matrix_smoke.py` to see why moving a rawtext node differs from serializing and reparsing it. The adapter is deliberately an identity or text-neutralizing control, not a claim about a real sanitizer. Copy the pattern into a private, pinned-library adapter only when the application actually uses live DOM input and the corresponding consumer.

## Cross-origin reads, actions, and signals

Run `python3 labs/cross_origin_lab.py --target-port 8770 --attacker-port 8771`, then open the printed attacker page. The two servers use separate **origins** on `127.0.0.1`; they remain the same cookie **site**. This isolates browser read rules but does not reproduce third-party cookie blocking or a remote page's access to a local network service. `python3 tests/cross_origin_smoke.py` checks the browser observations in Chromium.

1. Visit the target's `/login`, then return to the attacker page. Click **Credentialed fetch, wildcard origin** and **Credentialed fetch, reflected origin**. Both target requests include the lab cookie, but only the reflected response is readable. Open DevTools Network to compare the response headers with the attacker-page log. The cookie is `HttpOnly` and scoped to target routes; the exercise concerns CORS readability, not JavaScript cookie access.
2. Visit `/basic/login` on the target and authenticate with the lab's `lab` / `lab` HTTP Basic credentials. Return to the attacker page and compare the two **HTTP Basic fetch** buttons. The automated test uses Playwright's origin-scoped HTTP credentials; it checks that `Authorization` reaches the target for both requests while only the reflected-origin response is readable. This mirrors the authentication distinction in the [RabbitMQ advisory](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-p3hp-v9wh-ghm7).
3. Click **Cross-origin GET action with unreadable response** once. The attacker page reports a blocked read, while visiting the target's `/action/state` shows the counter increased. This is a side effect, not response disclosure; the [webpack-dev-server advisory](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-f5vj-f2hx-8m93) makes the same distinction for its editor endpoint.
4. Click **Private audio with fallback** while logged in: the selected path is `/private/audio.wav`. Visit `/logout`, return, and try again: the selected path is `/fallback.wav` on the attacker origin. The attacker server sees a fallback request only in the second state. This models the mechanism from the [public Bitbucket report](https://bugcrowd.com/disclosures/b9f9f00c-dc40-4ae0-8c71-7043fcd3419a/responsible-disclosure-of-privacy-leakage-issue); it does not claim that today's Bitbucket or any other service still has that signal.
5. Compare **Load classic script** with **Load script protected by CORP**. The first script executes in the attacker page and exposes the lab marker; the second is blocked by `Cross-Origin-Resource-Policy: same-origin`. A blocked CORS `fetch()` alone would not answer whether the classic script can load, as the [webpack source-exposure advisory](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-4v9v-hfq4-rm2v) demonstrates.
6. Compare **Direct script status probes** and **Worker-proxied script status probes**. In the tested Chromium build, direct cross-origin HTML returned `error` for both 200 and 404; once the attacker-origin worker controlled the page, 200 returned `load` and 404 `error`. DevTools shows `Sec-Fetch-Dest` change from `script` to `empty`. This follows [Jorian Woltjer's ORB investigation](https://lab.ctbb.show/research/solving-an-orb-mystery). Treat it as a version-dependent browser experiment; the smoke test prints the observed events and request headers instead of assuming they hold in every browser.

## CSS injection and CSP gates

Run `python3 labs/css_csp_lab.py --target-port 8772 --attacker-port 8773`, then open the target URLs printed by this local URL builder:

```bash
python3 - <<'PY'
from urllib.parse import urlencode
target = "http://127.0.0.1:8772/"
collector = "http://127.0.0.1:8773"
rule = f'#probe[data-csh="CSH_BLUE"]{{background-image:url("{collector}/mark?case=blue")}}'
for mode, css in (("allow", rule), ("allow", rule.replace("CSH_BLUE", "CSH_RED")),
                  ("style_block", rule), ("image_block", rule), ("multi_block", rule),
                  ("report_only", rule)):
    print(mode, target + "?" + urlencode({"mode": mode, "css": css}))
PY
```

1. With DevTools Network open, compare the matching and nonmatching rules. Only the matching attribute value should request `/mark`. Try `main:has(input[name="CSH_BLUE"])` to move the background request from a hidden input to its visible ancestor.
2. Compare `style_block` with `image_block`: one blocks the style rule; the other accepts the rule but blocks its external image request. `multi_block` shows that a second enforced policy can further restrict a first. `report_only` logs a violation but lets the request happen.
3. Run `python3 tests/css_csp_smoke.py` to check these branches plus `style-src-attr`, a self-chosen-marker form under missing versus enforced `form-action`, and a nonce-bearing script that loads an attacker-origin script only when its DOM lookup is influenced and `strict-dynamic` allows the result. The fixed nonce exists only in this disposable lab. The test prints an observation for the historical inline `attr()`/`if()` branch; the browser's computed value and actual request decide whether it works.

The lab reflects CSS or HTML into deliberately weak pages and uses a fixed `CSH_OWN` marker. It demonstrates browser mechanics, not a finding on a public target. See the [CSS injection](../skills/css-injection/SKILL.md) and [CSP validation](../skills/csp-bypass-validation/SKILL.md) skills for the target-specific evidence gates.

## Realistic front-end skill run

The [Daymark task board](realistic_task_board/README.md) was built from a product brief without a security brief. Run `python3 labs/realistic_task_board/attack_probe.py` to create a task through the normal UI, copy its share link, open it in a clean browser context, and check both preview and import for a harmless DOM execution marker. Then run `python3 labs/realistic_task_board/frame_probe.py` to test the editor in a cross-origin frame and align its Delete control over a decoy button. Both scripts use temporary local servers and browser contexts.

Read the [assessment](realistic_task_board/ASSESSMENT.md) after reproducing the probes. The expected result is no DOM execution and a native delete confirmation; the exercise teaches when an interesting sink or frameability result is still short of a reportable finding.
