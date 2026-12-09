# [Untrusted input] reaches [executable browser context] through [failed boundary]

## Summary and prerequisites

State actor permissions, delivery, viewer role and interaction, executing
origin/frame, effective browser defenses and demonstrated impact.

## Minimal reproduction

1. Establish controlled A/B accounts or local fixture and a valid baseline.
2. Deliver the sanitized-for-report, harmless code-marker input through the
   observed entry point; identify object/version if stored.
3. Perform the real viewer action under unchanged policy.
4. Record the code-caused marker, execution realm and relevant denial control.

## Evidence

Include exact source-to-consumer path, browser/version, response headers,
relevant DOM/trace evidence and screenshots only as supporting context.
Separate reflection/markup from execution; do not include real credentials.

## Impact and root cause

State what actually runs and what capability was demonstrated. Retain interaction,
isolation and privilege restrictions. Do not label browser execution server RCE
or full account takeover without the extra proof.

## Fix and regression

Context-safe rendering, final pipeline boundary, policy/configuration correction,
and tests preserving legitimate neighboring behavior:

## Scope, conduct and cleanup

Assets/accounts touched, test content removed and unresolved side effects:
No standalone “What I did not prove” section in the outbound submission.
Keep internal gaps in the assessment; keep material prerequisites here.
