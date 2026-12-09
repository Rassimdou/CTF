# Navigation proof workbench

## Identify the second parser

Record the raw input and every decode before URL parsing. At the validation call, save the parsed `protocol`, `origin`, `href`, and `pathname`. At the sink, save the **actual string** used by `location.assign`, `location.href`, `window.open`, a router helper, an HTTP `Location` header, or a refresh tag. The browser's final URL is the deciding observation. A server redirect and a client `window.open` branch have different policy and user-activation constraints; test the branch the victim actually takes.

| Candidate | What it separates | Required target-side condition |
| --- | --- | --- |
| `//attacker.example/landing` | Direct protocol-relative destination | The guard permits an external origin or checks only for a script scheme |
| `/..//attacker.example/landing` | First URL parse can be same-origin; reparsing its normalized pathname can become cross-origin | The application validates the first URL but later navigates using only its pathname or emits that pathname as a redirect target |
| `/%2e%2e//attacker.example/landing` | Encoded dot-segment normalization | The application's decode and URL-parser sequence matches the tested sequence |
| `javascript:document.documentElement.dataset.cshProof='CSH_NAV'` | Script-capable scheme at a navigation sink | The exact sink and browser policy execute it in the target origin |

These are parser probes, not universal bypasses. The [Nuxt 2026 advisory](https://github.com/nuxt/nuxt/security/advisories/GHSA-c9cv-mq2m-ppp3) confirms three distinct failure modes in particular versions and branches: normalized-path reuse in an SSR redirect, an `open` branch missing a script-protocol guard, and a protocol-relative redirect passing a scheme-only check. Inspect the target's deployed code and output context before adapting any of them. The [WHATWG URL Standard](https://url.spec.whatwg.org/) defines dot-segment and relative-URL parsing; the browser run decides how the target's own wrapper uses the result.

From the repository root, compare pathname reuse with preserving the validated `href`:

```bash
node skills/client-navigation-boundaries/scripts/navigation_matrix.mjs \
  --base 'https://app.example.test/login' \
  --value '/..//attacker.example/landing' --replay pathname
node skills/client-navigation-boundaries/scripts/navigation_matrix.mjs \
  --base 'https://app.example.test/login' \
  --value '/..//attacker.example/landing' --replay href
```

`first_same_origin: true` followed by `replayed_same_origin: false` is a lead only if the application performs that second parse. Change `--decode 0|1|2` only to match a decode observed at the call site. The script makes no requests and cannot model framework routing, CSP, server response serialization, or popup behavior. The [local navigation exercise](../../../labs/EXERCISES.md) gives a browser control for the two branches.

## Decide what crossed the boundary

| Claim | Minimum browser proof | Common stopping point |
| --- | --- | --- |
| External redirect | An attacker-deliverable input takes the victim from the target to an attacker-owned origin through the real route and click | The browser remains same-origin, or the result is only a parser output |
| Script execution | A harmless marker changes in the target origin under normal CSP, through the application's real navigation call | The browser blocks the scheme, opens an isolated context, or logs a CSP violation |
| OAuth or data impact | An own-account code, token, or other sensitive value reaches the attacker-controlled destination and remains usable under the actual flow bindings | Redirect exists, but the claimed secret is never sent or cannot be used |

Keep the control run and attack run in separate fresh tabs. Preserve the final origin, redirect chain, response headers, popup/opener state, and browser build. Do not infer token disclosure from a redirect location alone; verify the value and flow using only your own test accounts. For ordinary open redirects, report the limited demonstrated effect and follow the program's policy ([OWASP redirect guidance](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)).
