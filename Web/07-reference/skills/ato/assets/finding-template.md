# [Failed control] permits [actor] to obtain [specific account authority]

## Summary and prerequisites

State the affected workflow, starting privileges, prior token/password access, user interaction, special account state, and proven outcome.

## Controlled identities

Record A/B roles and sanitized immutable identifiers. Explain session isolation and the baseline denying A access to B.

## Reproduction

1. Establish the required account and artifact states.
2. Show sanitized requests or local commands for the minimal changed sequence.
3. Verify resulting principal and harmless protected capability from A's context.
4. Include a valid control and relevant negative control.

## Evidence and impact

| Evidence | Expected | Observed | What it proves |
| --- | --- | --- | --- |

Distinguish credential takeover, limited session/scope compromise, MFA bypass, pre-account takeover, and verification-only behavior. State tested persistence and remaining restrictions.

## Root cause and fix

Identify the incorrect binding or state transition and authoritative commit point. Include source lines if reviewed, plus regression checks for the changed sequence and legitimate neighboring behavior.

## Historical references

Optional source IDs/URLs with acceptance and visibility. Historical precedent is not evidence of this target's current state.

## Scope, conduct, and cleanup

State the assets and controlled accounts tested, actions performed, restored settings, revoked test credentials, and remaining side effects. Keep material prerequisites and restrictions beside the impact claim. Keep untested hypotheses and coverage gaps in the internal assessment; do not add a standalone “What I did not prove” section to the submission.
