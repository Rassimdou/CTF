---
name: client-side-hunt
description: Map and prioritize authorized browser-side bug bounty attack surfaces, then route a concrete hypothesis to a focused client-side validation skill.
---

# Client-side hunt

Establish scope and permitted test behavior first. Use one attacker-controlled account and one victim-role test account where the program permits them. Record browser/version, login state, feature flags, and exact origin; they often decide whether a browser finding exists. On a named target, create a working copy of [the session sheet](assets/session.md) and update it after each candidate so the next probe is chosen from evidence.

## Build the browser map

1. Walk real user journeys: invitations, sharing, previews, uploads, rich text, search, dashboards, account settings, OAuth callbacks, embedded widgets, and admin handoffs. Favor routes reachable from an attacker-supplied link or attacker-owned content.
2. Record the input surface (URL path/query/hash, `postMessage`, storage, API response, uploaded/embedded content), transformation, trust boundary, sink or request, and the user action required. Inspect JavaScript bundles and source maps only as leads; confirm in the running browser.
3. Use unique canaries per surface. Trace each candidate across parser steps with DevTools breakpoints, network logs, and DOM Invader where available. Compare the original bytes, decoded value, DOM value, and outgoing request. Preserve the normal browser policy, including CSP.
4. Choose a specialist skill by the first meaningful boundary: [`dom-xss`](../dom-xss/SKILL.md), [`csp-bypass-validation`](../csp-bypass-validation/SKILL.md) when policy blocks an injection's intended effect, [`css-injection`](../css-injection/SKILL.md) when styles are attacker-controlled, [`client-parser-zero-day`](../client-parser-zero-day/SKILL.md) for a local parser-library research path, [`web-message-boundaries`](../web-message-boundaries/SKILL.md), [`browser-channel-hijack`](../browser-channel-hijack/SKILL.md), [`client-side-path-traversal`](../client-side-path-traversal/SKILL.md) for client-built requests, [`cookie-scope-boundaries`](../cookie-scope-boundaries/SKILL.md) when a sibling host shares the cookie jar, [`client-navigation-boundaries`](../client-navigation-boundaries/SKILL.md) for browser or framework redirects, [`prototype-and-clobbering`](../prototype-and-clobbering/SKILL.md), [`service-worker-boundaries`](../service-worker-boundaries/SKILL.md), [`browser-state-leaks`](../browser-state-leaks/SKILL.md), or [`cross-origin-browser-actions`](../cross-origin-browser-actions/SKILL.md). Use [`validate-client-finding`](../validate-client-finding/SKILL.md) before reporting.

## Rank the next test

Choose the class before the payload: the [load order](references/class-priority.md) ranks the specialist skills by how contended their surface is, so a correct finding is less likely to already be in the program's queue. Prioritize a candidate when attacker control crosses a privilege, origin, or parser boundary; the victim can reach it through a realistic link or shared object; and the resulting sink can change security state or expose sensitive data. A high confidence, low complexity chain usually deserves attention before exotic payload mutation.

Track each hypothesis as `input → transformation → boundary → effect → victim trigger`. Mark unknowns explicitly. If a link needs an implausible sequence of manual console actions, lower its priority. Deduplicate by root cause and affected code path, then test any distinct authorization or impact boundary separately.

When saved HTML is available, use the [offline asset inventory](scripts/asset_inventory.py) to identify route scripts on exact allowed hosts before downloading anything. Run the [offline surface index](scripts/js_surface_index.py) on the relevant application bundles to rank nearby sources and sinks. Inspect the runtime path before calling any pair a flow. For one URL-driven hypothesis, the optional [browser canary comparison](scripts/browser_canary.py) shows whether an inert marker reaches visible DOM locations or request attempts; it is not a taint trace or exploit proof. For cross-origin browser proof, serve the [click-driven attacker page](scripts/attacker_probe.py) on loopback; it can send message sequences or transfer a `MessagePort` with an observed bootstrap message. Host its [HTML asset](assets/attacker_probe.html) on an attacker-owned domain when site/cookie relationships matter. Read the [field workflow](references/workflow.md) for commands and interpretation.

When a browser mechanic is unfamiliar, reproduce it in the repository's [local exercises](../../labs/EXERCISES.md) before adapting it to a live target. A lab success verifies the technique, not the target.

## Stop conditions

Stop a branch when the input is not attacker controllable, the victim cannot reach the flow, the browser or server rejects the operation, or the only proof requires disabling a defense. Record the blocker and move on. Do not turn a static match or scanner alert into a vulnerability claim.

Read the [field workflow](references/workflow.md) when beginning a new target or choosing between multiple candidate flows. Read the [research ledger](../../research/SOURCES.md) only for the technique under investigation.
