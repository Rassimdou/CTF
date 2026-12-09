---
name: browser-state-leaks
description: Test cross-site browser state inference and XS-Leaks when a sensitive victim state may affect a cross-origin observable signal.
---

# Browser-state leaks

Start with a specific secret predicate: for example, whether the test victim can access a private object, has a setting enabled, or matches a search result. Find two states of your own accounts that should be indistinguishable to an unrelated site. Identify a browser-observable difference such as media fallback, load/error event, popup behavior, redirect, or timing. Use the [XS-Leaks Wiki](https://xsleaks.dev/) to select a mechanism compatible with current browser defenses.

Build a minimal attacker-origin page and test both states repeatedly in the same browser build and cookie configuration. Account for SameSite cookies, frame restrictions, COOP/COEP, CORP, cache partitioning, user activation, and rate limits. A single timing split is weak evidence; control for network noise and show stable discrimination. Do not infer private data from an API response you can read only in DevTools with the victim logged in.

Separate three outcomes: an attacker-readable response, a request that changes state, and a signal that only infers state. The [Apollo Server advisory](https://github.com/apollographql/apollo-server/security/advisories/GHSA-9q82-xgwf-vj6h) is a useful example of the third: authenticated query timing remained a concern even though mutation CSRF was blocked. For timing, compare randomized A/B trials and a public negative control; do not call ordinary network variance a leak.

Prove the exact bit of information learned by the attacker, using only your own accounts. A private object deliberately shared with one test account may reveal that account's visit, but it does not prove arbitrary private data exposure. If the signal vanishes with browser isolation defaults or requires disabled settings, document that limit and stop. Read the [signal workbench](references/signal-workbench.md) for two-state experiments, then only the relevant mechanism page from the [XS-Leaks Wiki](https://xsleaks.dev/docs/attacks/) and its [defense index](https://xsleaks.dev/docs/defenses/). The repository's [loopback exercise](../../labs/EXERCISES.md#cross-origin-reads-actions-and-signals) demonstrates media fallback and the worker/ORB control, with its same-site cookie limitation stated there.
