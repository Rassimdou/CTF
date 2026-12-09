# Proof and calibrated classification

## Evidence ladder

| Observation | Supported conclusion | Additional evidence for script execution/impact |
| --- | --- | --- |
| Marker in HTTP response | Reflection | Actual parser and execution path |
| New attacker-chosen element | HTML injection | Executable behavior under actual policy |
| Source reaches dangerous sink | Source-supported potential XSS, strength depends on complete flow | Browser behavior if claiming runtime reproduction |
| CSP report | Policy observed a violating operation | Disposition, actual execution and affected document |
| External request/DNS hit | Resource interaction | JS-only effect, viewer provenance and origin |
| Named DOM property changed | Clobbering primitive | Consuming gadget and actual consequence |
| Code-caused marker in controlled B's application frame | Execution in that realm | Scope, delivery prerequisites, capability if claiming more |
| Execution only in intentional isolated content origin | Active content there | Unauthorized cross-boundary capability |
| Script runs after CSP disabled or DevTools injection | Modified-environment result | Original deployment and real attacker delivery |
| No marker with broken control | Inconclusive | Working fixture/control before interpreting negative result |

Unknown is not benign. Expected safe behavior on a tested route is not proof of
global safety. Source review can establish a concrete defect without live
exploitation when the full reachable flow is clear; label source-only evidence
and do not claim browser reproduction that was not performed.

## Execution oracle

Use a marker that requires code to run, such as setting a unique global or a
pre-existing fixture property not controlled through the markup injection alone.
A marker element, page title or data attribute can be forged by HTML depending
on the injection context; prove the state change came from execution.

Record the frame identity and effective security origin, not just a screenshot
of an alert. Confirm the application consumed the input through its real path.
Browser automation should not directly execute the marker and then call the
result an XSS proof. Separate setup scripts from injected content in the harness.

Positive controls must exercise the relevant harness and event. A failed event
test can mean wrong trigger, syntax error, image load rather than failure,
sandbox/CSP blocking, stale data, an extension or a dialog suppression rule.
Prefer event-driven waits and bounded timeouts; do not assume fixed sleep proves
absence. Record unobserved events as inconclusive.

## Delivery and authority

Retain A's input permissions, B's navigation/click/paste and account state. An
origin checked against a trusted peer can still be vulnerable if that peer has
a lower-trust input path to an unsafe consumer. Conversely, a text-only handler
can be XSS-safe without validating origin; message integrity is a separate issue.

Sandboxed script execution can be expected. Prove any parent access, session
capability or privileged bridge separately. A DOM trace in a synthetic fixture
proves the fixture, not that the historical or current production target shares it.

## Impact

HttpOnly restricts reading that cookie from script; it does not automatically
prevent same-origin authenticated actions. CSP may restrict particular effects.
Account takeover, sensitive data access and native execution are distinct chains
with additional prerequisites. Use an owned private marker or approved reversible
action if needed, never collect passwords or third-party secrets.

Severity follows the actual origin, audience, privilege, interaction and
capability under program rules. A harmless alert can establish XSS; it does not
establish every imagined consequence. Do not use payout, a report title or
“stored” alone to select Critical.
