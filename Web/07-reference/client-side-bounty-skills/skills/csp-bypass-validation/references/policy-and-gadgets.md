# Policy and gadget workbench

## Collect the policy that applies

1. Save the navigation response and redirects for the victim-reachable URL. Read **all** `Content-Security-Policy` headers, not only the first. Distinguish them from `Content-Security-Policy-Report-Only`; a console report from the latter does not mean a load was blocked.
2. Check meta policies in the parsed document. A later meta policy can further restrict a page but cannot loosen a header policy. Do not merge directives from separate enforced policies into one imaginary policy: each must allow the operation.
3. Check the directive for the attempted action, then its fallback. `style-src-elem` and `style-src-attr` fall back through `style-src` and `default-src`; `img-src` falls back to `default-src`; `form-action` has **no** `default-src` fallback. An image URL used by CSS is still an image request. `connect-src` does not decide that request.
4. Observe the actual browser event: DevTools Network request and initiator, CSP violation `effectiveDirective`/`blockedURI`, DOM outcome, or destination of a user-driven form. Console text alone is not proof that the proposed effect happened.

Source: [MDN CSP directive and fallback reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy), [MDN CSP guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP).

## Choose a concrete branch

| Attacker control | Target prerequisite | Minimal proof |
| --- | --- | --- |
| HTML before a trusted script's DOM lookup | Trusted code reads a selectable element and builds a script URL; policy permits that resulting load | Insert one marker-bearing element, step through the lookup and `script.src`, and observe an attacker-owned benign script set a marker under the enforced policy. Compare with a nonmatching ID or a blocked script request. |
| Input that reaches a framework or JSONP script gadget | Exact library/endpoint and reachable parser path are present and permitted by the policy | Trace the value into the loaded script or executable template; show a harmless browser effect. An allowlist entry alone is only a hypothesis. |
| HTML form elements or a `formaction` attribute | `form-action` absent or permits the chosen destination, plus a plausible victim submit action | Submit a form containing only a self-chosen marker to an attacker-owned endpoint. Show the request; compare with an enforced `form-action 'none'` or an inert input. |
| Injected `<base>` | No effective `base-uri` restriction and a relevant relative URL is resolved after injection | Compare the resolved URL and resulting request/action with and without the base element. Do not claim impact from the base element alone. |

The [PortSwigger DOM clobbering research](https://portswigger.net/research/bypassing-csp-via-dom-clobbering) explains the three necessary parts: HTML injection, a gadget, and a permitted sink. Its [nonce-based case](https://portswigger.net/research/hunting-nonce-based-csp-bypasses-with-dynamic-analysis) found a `querySelector` result passed to a created script's `src`. These are source-to-sink examples, not reusable payloads.

The [Infosec Mastodon disclosure](https://portswigger.net/research/stealing-passwords-from-infosec-mastodon-without-bypassing-csp) shows form submission after HTML injection with script blocked. The [form-action follow-up](https://portswigger.net/research/using-form-hijacking-to-bypass-csp) distinguishes that confirmed case from PortSwigger's later CSP-hardening report: PortSwigger's site lacked the HTML injection needed for a form-hijack exploit. Do not turn a missing directive into a claimed credential leak.

## Stop and report precisely

Stop a branch if the injected node is removed, the gadget never reads it, the resulting URL is fixed or blocked, the policy prevents the effect, or the victim cannot reach the required action. Record which boundary stopped it. For a working chain, include the browser version, full effective policy, injected entry point, original and transformed values, observed request or state change, victim interaction, and the clean negative control. The [local CSP/CSS exercise](../../../labs/EXERCISES.md#css-injection-and-csp-gates) demonstrates the difference between an allowed gadget load and a blocked one using inert markers.
