---
name: prototype-and-clobbering
description: Validate client-side prototype pollution or DOM clobbering sources and chain them to a reachable script, URL, HTML, or privileged-action gadget.
---

# Prototype pollution and DOM clobbering

Choose the branch matching the attacker-controlled primitive. For pollution, test whether URL/query/hash or parsed JSON keys can alter a prototype in the victim page. Confirm the property on the expected object after a clean load and find the first inherited property read. Check `__proto__`, `constructor.prototype`, and parser-specific key syntax only where the input actually reaches an object merge. For clobbering, confirm that attacker-supplied HTML creates a named DOM property that shadows the value read by application code; trace that value to its use.

Then find a gadget that produces a browser-visible security effect: script or HTML insertion, executable URL, service-worker import, or unauthorized action. Use a unique benign canary before building the smallest working chain. Browser APIs and libraries can supply gadgets, but a pollution source alone is generally informational ([PortSwigger prototype guidance](https://portswigger.net/kb/issues/00200316_client-side-prototype-pollution)). Clobbering through HTML injection likewise requires a matching gadget and sink ([PortSwigger research](https://portswigger.net/research/bypassing-csp-via-dom-clobbering)).

Confirm in a fresh page load without console edits, and verify the victim can receive the malicious URL or HTML. Check actual CSP, sanitizer, and service-worker scope. If the gadget fires only with a tool's injected hooks, report the limitation rather than claiming exploitation.

Read the [payload workbench](references/payload-workbench.md) for parser-specific pollution and named-element probes, then [gadget validation](references/gadget-validation.md) when a primitive is found. Source research: [browser API gadgets](https://portswigger.net/web-security/prototype-pollution/client-side/browser-apis) and [service-worker clobbering](https://portswigger.net/research/hijacking-service-workers-via-dom-clobbering).
