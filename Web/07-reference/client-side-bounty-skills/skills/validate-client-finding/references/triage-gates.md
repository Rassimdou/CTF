# Client-side triage gates

Use these gates in order. Preserve the earliest failed gate as the reason for downgrading a candidate; do not hide it behind a long payload narrative.

| Gate | Required evidence | Common failure |
| --- | --- | --- |
| 1. Attacker control | Exact URL, origin, object, or content the attacker can create without victim privileges | Value exists only after editing DevTools or an internal API response |
| 2. Victim delivery | A realistic link, share, embed, popup, or workflow that places the victim in the vulnerable state | Self-XSS or a long manual console recipe |
| 3. Boundary crossing | Runtime trace from untrusted value to the sink/request, including decodes and guards | Static source and sink are merely nearby in a bundle |
| 4. Browser effect | Script execution, accepted authenticated action, readable private response, or distinguishable private state with real policies enabled | CSP error, blocked fetch, inert HTML, or changed URL alone |
| 5. Impact | Own-account proof of what the attacker gains or changes | Severity inferred from a class name or hypothetical follow-on |

Run an unmodified control and a modified attack in fresh victim sessions. Use a separate attacker origin or attacker-owned object. Record browser build, role, login state, exact origin, required clicks, response headers, CSP/COOP/frame policy, and the final state. Repeat once to rule out stale state or a one-off race. When timing is the signal, use more trials and a negative control.

## Fast rejection checks

- DOM XSS: an HTML sink or `alert` after disabling CSP is a lead; prove the target's ordinary browser executes it.
- `postMessage`: `targetOrigin: '*'` or a missing origin check is a lead; prove the attacker has the needed window relationship and that a message causes a meaningful effect.
- CSPT: a normalized request URL is a lead; prove the fixed method/body/headers and server authorization allow a consequential endpoint.
- Client navigation: an offline URL parse is a lead; prove the real victim route reaches a different origin or executes code in the target origin. Treat an open redirect's impact separately from an unproven OAuth or data-leak chain.
- Prototype pollution or DOM clobbering: a writable property is a lead; prove the application reads it into a gadget and reaches an effect.
- CORS: a reflected origin header is a lead; prove that the browser sends the **required** authentication (cookie, cached HTTP Basic, or another actual mechanism) and attacker-origin script reads account-specific data. Check the emitted header: a literal `Access-Control-Allow-Origin: *` cannot authorize a credentialed browser read, while a configured wildcard may be reflected into a concrete origin.
- Local browser services: loopback binding, a WebSocket upgrade, or a cross-site `GET` is a lead. Show the service is running, the browser reaches it under current network policy, and the attacker page receives a private message or causes one harmless, attributable side effect. File selection alone does not prove file disclosure.
- Classic scripts: a cross-origin bundle load is a lead; prove the attacker page can extract source or private data from its execution in the tested browser. CORS blocking `fetch()` does not answer this question.
- XS-Leak: one timing or load result is a lead; show reliable A/B discrimination under current browser isolation, cookie behavior, worker control, and positive/negative endpoints. State the exact predicate learned, not a broader secret.
- URL telemetry: an inert marker copied from the current page URL into analytics is expected propagation. Show an unexpected secret, an attacker-readable channel, and a real victim path before claiming disclosure.

## Reporting decision

If all five gates pass, draft a short, reproducible report using the template. State only the effect shown. If gates 1–3 pass but 4 fails, retain a technical note and the blocker. If 4 passes but the effect is minor, report the limited impact only when the program accepts that class. A vendor-confirmed low-impact primitive such as [Nuxt island CSPT](https://github.com/nuxt/nuxt/security/advisories/GHSA-p6jq-8vc4-79f6) is a useful calibration point.
