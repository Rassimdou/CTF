# Finding title

## Summary

In one or two sentences, state the attacker-controlled input, victim trigger, and observed security effect.

## Scope and environment

- Program and in-scope asset:
- Browser and version:
- Attacker and victim test roles:
- Feature flags or deployment conditions:

## Reproduction

1. Establish the baseline with your own victim account.
2. Create the attacker-controlled input or object.
3. Open the exact URL or perform the exact victim action in a clean session.
4. Observe the browser request, DOM effect, or state change.

## Evidence

| Link | Observation |
| --- | --- |
| Attacker control | |
| Delivery and victim reachability | |
| Browser transformation | |
| Sink or request | |
| Security effect | |

Include the minimal PoC, relevant HAR/console excerpts, and a control run. Redact tokens and private data.

State which browser policy was active and include the exact request method, headers, and body if the claim depends on a client-generated request. For cross-origin claims, show the attacker page's origin and the observed browser response. Note whether any testing tool altered the page; reproduce once without its hooks.

## Impact and boundaries

State the demonstrated impact. List prerequisites and any deployment, CSP, browser, account, or interaction limitation. Separate proven facts from possible follow-on chains.

## Suggested fix

Describe the failed trust boundary and one concrete fix; do not prescribe a broad rewrite unless the evidence warrants it.
