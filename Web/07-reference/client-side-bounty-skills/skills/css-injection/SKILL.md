---
name: css-injection
description: Test attacker-controlled styles, stylesheets, or CSS sanitizer output for browser data leaks and UI effects under the real CSP.
---

# CSS injection

Identify the exact surface first: a declaration inside `style="..."`, a `<style>` rule, an external stylesheet, or CSS produced after sanitization and serialization. They have different selector reach and CSP gates. Inspect the rendered DOM and computed style to establish whether the browser accepted the rule. For rich text or email, compare submitted HTML/CSS, sanitizer output, and the final browser CSSOM; a sanitizer's decision and the browser's later parsing can differ.

Choose one realistic effect. If CSS can select a visible element whose **attribute** holds your own marker, an attribute selector can conditionally set a `background-image` URL; `:has()` can move the request onto a visible ancestor when the matched element is hidden. A style attribute cannot select arbitrary other elements. A published `attr()` plus CSS `if()` inline-style technique is version-sensitive: current CSS rules can taint its URL result, and our Chromium 151 lab produced no image request. Treat it as a historical research lead until a target-browser request proves otherwise. Read the [CSS proof workbench](references/css-proof.md) before adapting either branch.

Check the entire request path: the style must be allowed by `style-src-elem` or `style-src-attr` and fallbacks, and the URL fetch must be allowed by the appropriate resource directive, often `img-src`. A matching selector without an external request proves only style influence. CSS sees DOM attributes, selector state, and rendered relationships; it does not read arbitrary text nodes, JavaScript values, or `HttpOnly` cookies merely because a rule is injected. Typing in a normal input changes its `value` **property**; a `[value=...]` selector sees the content **attribute** unless the app synchronizes it.

For UI effects, show that untrusted styles escape their intended container and change a real action or trusted display, using a test account and one harmless action. A colored page or overlay is an observation, not automatically a high-impact bug. Use a fresh victim browser with the target's real CSP and no DevTools edits, then compare a matching marker, a nonmatching marker, and a policy-blocked run. Only send self-chosen markers to an endpoint you control. Apply [`validate-client-finding`](../validate-client-finding/SKILL.md) before reporting.
