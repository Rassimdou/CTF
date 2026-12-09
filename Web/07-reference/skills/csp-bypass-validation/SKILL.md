---
name: csp-bypass-validation
description: Validate whether an HTML or DOM injection can cause a security effect under the target's enforced Content Security Policy.
---

# CSP bypass validation

Start with an attacker-deliverable injection and a specific effect. Capture the policy on the victim document's **final response**, including every enforced CSP header and any meta policy; record report-only policies separately. Multiple enforced policies all apply. Reproduce in the current browser with the original headers present. A weak or missing directive by itself is a configuration lead, not a demonstrated bypass.

Map the injected bytes to the browser mechanism they need. For script execution, distinguish an inline script, event handler, loaded script element, `eval`-like sink, and a trusted script that constructs another script. Check `script-src-elem` or `script-src-attr` where present, then their `script-src`/`default-src` fallback. A nonce protects an element from direct injection but can still leave a **target-specific gadget**: trusted code might read attacker-controlled DOM and pass its value to a script URL. With `strict-dynamic`, a trusted script's dynamically created script can inherit trust. Prove that exact source-to-sink path; do not assume an allowlisted host or `strict-dynamic` is exploitable on its own. Read the [policy and gadget workbench](references/policy-and-gadgets.md) for decision points and probes.

If script is blocked, assess effects the injection can actually cause without script. HTML form submission is governed by `form-action`, which has **no `default-src` fallback**; missing `form-action` matters only if attacker-controlled HTML can create or redirect a victim-reachable submission. `base-uri` matters when an injected `<base>` can change a relevant relative URL. CSS requests and UI effects have separate policy gates; use [`css-injection`](../css-injection/SKILL.md) when styles are the controlled surface.

Record the clean and injected browser runs, the effective policy and violation messages, the exact victim action, the target-side effect or marker request, and a negative control that blocks or breaks the chain. Use only your own data and an attacker-owned collection endpoint. A proof obtained after disabling CSP, copying a nonce from DevTools, or editing the DOM manually is a lab observation, not a reportable target bypass. Apply [`validate-client-finding`](../validate-client-finding/SKILL.md) before reporting.
