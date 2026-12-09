# CSP, Trusted Types and effective browser defenses

## Measure the policy the executing document receives

Capture response headers, relevant meta elements, frame relationships, browser
version and violation events. Distinguish enforcement from Report-Only. A report
is evidence of a policy observation, not necessarily a blocked operation. Multiple
enforced policies are cumulative restrictions, not a menu where the permissive
one wins. Policy timing and meta limitations can matter.

Determine which directive governs the actual operation, including script element,
attribute, evaluation, connection or frame handling. A script-src restriction
does not mean all HTML injection or non-script effects vanish. See
[MDN's CSP guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP).

## Local discrimination

Compare the same fixture under:

- No policy.
- Report-only script blocking.
- Enforced script blocking.
- The application's actual policy, unchanged.

Record marker execution and violations separately. Disabling CSP may help isolate
a sink in a local harness, but execution after disabling production defenses is
not a successful exploit of the original deployment.

For nonce/hash policies, trace where trusted values originate and which scripts
receive them. An attacker observing the nonce only after already gaining target
script execution has not shown a nonce-acquisition bypass. A static nonce can be
a weakness without a demonstrated injection path. If an allowed script consumes
attacker-controlled DOM/configuration, show the reachable gadget, trigger and
effective policy rather than claiming all allowlists are bypassable.

An allowed host is not permission to compromise that host or upload scripts to
third-party services. Use owned fixtures to establish any permitted chain.

## Trusted Types

Inspect enforcement, policy creation restrictions, default policies and the actual
transformation callbacks. A permissive policy can return trusted objects wrapping
unsafe content. Merely calling createPolicy does not enable enforcement, and a
polyfill does not necessarily reproduce native sink enforcement.

The [Trusted Types API](https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API)
routes input through developer-defined policies; it does not supply a correct
sanitizer itself. Record the supported browser and actual rejection/acceptance.
Do not assume historical Chromium-only support or universal support.

Distinguish direct assignment rejection from a working attack through another
accepted policy. A TypeError caused by required TrustedHTML can establish a
blocked tested assignment, not that every route and policy is secure.

## Reporting

Say “HTML injection; this tested execution path blocked by enforced CSP” when
that is what happened. If a separate permitted execution path works, report its
precise prerequisite. A missing CSP/Trusted Types header alone is not XSS.
Defenses supplement context-safe rendering; regression must verify both the
rendering fix and the policy without silently weakening either.
