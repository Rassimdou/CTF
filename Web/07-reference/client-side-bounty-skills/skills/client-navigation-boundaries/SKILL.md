---
name: client-navigation-boundaries
description: Investigate attacker-influenced browser or framework navigation targets when URL normalization, reparsing, or a script-capable scheme may change the destination or execute code.
---

# Client navigation boundaries

Use this when a victim-reachable URL, message, or shared object influences `location`, `window.open`, a router navigation helper, or a redirect response. For a value interpolated into `fetch` or XHR, use [`client-side-path-traversal`](../client-side-path-traversal/SKILL.md); for a value parsed into HTML, use [`dom-xss`](../dom-xss/SKILL.md).

Trace the exact value at four points: attacker input, the application's validation, the value passed to the navigation sink, and the browser's final URL or execution context. Keep client navigation, server `Location`, and HTML refresh branches separate. Compare normal navigation with new-window and other options; a guard in one branch does not establish a guard in another. Record the user's required click, opener relationship, CSP, redirect chain, and deployed library version.

Use the [navigation workbench](references/navigation-proof.md) to distinguish a direct external URL from a same-origin URL whose normalized pathname is later reparsed as a protocol-relative URL. The optional [offline matrix](scripts/navigation_matrix.mjs) exposes that two-parse difference, but it neither runs application code nor proves a redirect. Test only a few values that target the observed parser boundary, then confirm the actual sink and destination in a clean browser.

For a script-capable scheme, prove a harmless effect in the target origin with its normal CSP and user activation; the string `javascript:` at a call site is only a lead. For an external redirect, state the destination and realistic victim path, then show any stronger claimed impact, such as an own-account OAuth flow or sensitive data crossing to the attacker origin. A redirect alone has limited impact. Stop when the input is not deliverable, the guard rejects the value, the browser stays on the intended origin, or the proposed follow-on requires an unproven step. Apply [`validate-client-finding`](../validate-client-finding/SKILL.md) before reporting.
