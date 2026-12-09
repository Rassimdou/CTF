# DOM XSS payload workbench

Use a unique canary such as `CSH_7f2` first. Pause at the sink and classify the **final browser parser**, not the original input field. Replace `PROOF` below with a harmless marker or `console.log('CSH_7f2')` on an authorized test page. Confirm the actual JavaScript call executes under the target's CSP; seeing markup in DevTools is not execution.

| Runtime context | Probe | Required observation |
| --- | --- | --- |
| HTML text passed to `innerHTML` | `<img src=x onerror=console.log('CSH_7f2')>` | Event runs in target origin; CSP may stop inline handlers. |
| Quoted HTML attribute in constructed markup | `" autofocus onfocus="console.log('CSH_7f2')` | Quote closes at the HTML parser, attribute is created, and event fires. |
| URL assigned to a navigable link | `javascript:console.log('CSH_7f2')` | A realistic victim action navigates the link and policy allows it. |
| Nested HTML parser (`srcdoc` or template) | `&lt;img src=x onerror=console.log('CSH_7f2')&gt;` | A later decode or reparse turns inert text into active markup. |

For HTML injection whose obvious tags are blocked, the [August 2026 PortSwigger tag-name research](https://portswigger.net/research/whats-in-a-tag-name-javascript-apparently) demonstrates that `localName` preserves a lowercased tag name that can be used as a payload source. A research probe is `<ALERT(1) onfocus="attributes[0].value=localName,new onfocus" autofocus tabindex=1>`. Its parser mechanism was reproduced locally in Chromium 151 with no CSP; this says nothing about a target's filter. It requires a real HTML insertion point that preserves unusual tag names and event attributes, focus to occur, and a policy that permits execution. It is not a generic CSP bypass.

## Mutation and framework reparse

If a sanitizer accepts a value but later DOM operations reparse it, capture `input → sanitizer output → final DOM`. Compare `template.innerHTML`, `DOMParser`, `Range#createContextualFragment`, and framework hydration only where the application actually uses them. Old mutation-XSS strings are often patched or browser-specific; generate a minimal candidate based on the observed transformation. The [PortSwigger mutation research](https://portswigger.net/research/bypassing-dompurify-again-with-mutation-xss) illustrates the method and why an old payload should be treated as a regression probe, not a claim against a current sanitizer.

## Highest-value pivot

When an attacker-controlled API response is inserted as HTML, ask whether client-side path traversal can steer the fetch to an attacker-owned same-origin object. That chain can turn a hard-to-reach rendering sink into a victim-deliverable exploit. Preserve the exact response body and request URL; a standalone sink match is not enough.

Also inspect navigation wrappers that promise to reject external or script URLs. A [Nuxt vendor advisory from June 2026](https://github.com/nuxt/nuxt/security/advisories/GHSA-c9cv-mq2m-ppp3) confirmed that `navigateTo(url, { open: ... })` took a `window.open` path missing a script-protocol guard. A `javascript:console.log('CSH_7f2')` probe is meaningful only if attacker-controlled input reaches that exact option and executes under the real browser policy. The same advisory documented normalization probes such as `/..//attacker.example` for redirect handling. Patched Nuxt versions do not establish a bug in an application using them; check its version and wrapper code.
