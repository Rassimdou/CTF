# Source repair, regressions and reporting

## Fix the consuming contract

| Root cause | Fix direction | Regression |
| --- | --- | --- |
| Untrusted text parsed as HTML | Use text APIs/framework interpolation | Markup remains text and legitimate strings display correctly |
| Rich content bypasses sanitization | Maintained context-appropriate sanitizer at final boundary | Allowed formatting survives; executing constructs fail |
| Dynamic URL accepts code-capable schemes | Parse and validate intended schemes/destinations | Allowed link works; forbidden scheme cannot execute |
| Embedded SSR data closes HTML element | Framework HTML-safe serializer | Data round-trips without creating new script/HTML nodes |
| Event/code construction uses untrusted strings | Structured data and fixed handlers, avoid dynamic evaluation | Normal interaction works without compiling input |
| Sanitized content later decoded/reparsed unsafely | Repair later consumer or processing order | Final tree and behavior stay safe after every required stage |
| Message controls trusted operation | Authenticate expected peer where required and validate schema/sink | Trusted operation works; unauthorized influence denied |
| DOM properties used as trusted config | Explicit references/types, separate configuration | Named elements cannot alter consuming capability |
| User active content shares application authority | Isolate origin and constrain bridges | Intended content works without privileged parent access |
| CSP/Trusted Types misconfigured | Enforce intended policy and correct transformations | Actual browser rejects unauthorized path without breaking allowed code |

Input validation and WAF rules are not substitutes for the relevant output
contract. SQL parameterization is not an XSS fix. Do not construct a custom
HTML sanitizer or a blacklist of a few tags as a general solution.

## Source review and implementation modes

Review entrypoint reachability, all sanitizer callers/hooks, every post-sanitize
writer, shared render helpers and trusted-content flags. Cite the exact source
revision and lines that establish the flow. Check framework middleware and
browser-enforced controls before declaring a missing local check exploitable.

Implement only when requested. Keep the patch focused on the demonstrated
boundary. Avoid silently relaxing CSP, changing business permissions, disabling
all rich text, or upgrading unrelated dependency families.

## Test the fix

Use the application harness with owned fixtures. Retain a formerly executing
case, a neighboring encoded case, valid formatting and the real interaction.
Test storage read-back, preview/edit, async rendering and supported browsers
when those paths were affected. Snapshot strings alone cannot establish lack of
execution after parsing.

The bundled browser runner checks a small set of synthetic distinctions. It
does not exercise the target's framework, sanitizer or business permissions and
is not a comprehensive XSS scanner. A passing runner cannot certify a deployment.

## Outbound report

State actor capability, precise input path, victim/viewer interaction, executing
origin, effective policies, minimal reproduction, code-caused oracle and actual
impact. Redact secrets and personal data. Do not claim server RCE because browser
JavaScript ran.

Per the operator's preference, omit a standalone “What I did not prove” section
in an outbound submission. Keep material prerequisites/restrictions beside the
impact claim; do not hide them. Internal assessments retain hypotheses, unknowns
and untested coverage. A lack of a delivery path must not disappear from a
self-XSS report.

Propose root-cause remediation and regressions rather than merely blocking the
one supplied payload. Group variants sharing the same vulnerable renderer.
External submission is a separate authorized action. After testing, restore
objects, remove active content and sharing grants, and record incomplete cleanup.
