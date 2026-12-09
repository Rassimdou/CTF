# Factors, step-up, and sessions

## MFA state model

Separate anonymous, password-verified, factor-pending, fully authenticated, and recently stepped-up states. Record which server-side actions each state permits. A cookie before MFA may carry only a restricted challenge; its existence or name is not proof of bypass.

With controlled B's password as an explicit prerequisite, test a harmless protected endpoint from factor-pending state. Compare normal UI, observed API/mobile routes, and supported legacy flows. Verify the server-side principal and authentication strength. Changing a browser flag or deleting a routing cookie matters only if privileged actions then succeed.

Test factor choice or fallback only against real fields present in the application. The server should determine enrolled factors and allowed recovery paths rather than trust a caller's `mode` or similar selector. Do not assume email fallback is forbidden; establish the promised security requirement.

## OTP and verification challenges

Bind the challenge to principal, purpose, destination, session where intended, and relevant action details. Try a valid A challenge with B's controlled target selector, a consumed challenge, and a proof for a different purpose. A random invalid proof provides a negative control but should not be repeated into lockout.

Evaluate expiration and replay at the actual side-effect boundary. Some time-based code implementations permit a limited skew window; distinguish clock tolerance from repeated authorization of a one-time sensitive action. SMS delivery success is not proof of phone verification.

For guessing feasibility, model the actual code space N, effective attempts g before expiry/lockout, and number of simultaneously valid values. For independent uniform attempts against one value, success probability is approximately g/N when g is small relative to N. Formatting length is an upper-bound entropy estimate, not proof of randomness.

Use a pre-agreed test budget and source/configuration evidence for throttling. Existing and non-existent accounts may use different paths. Evaluate per-account/challenge limits and challenge regeneration behavior without building a high-volume guessing or bypass tool.

**A finite sample bounds an observation, not absence of a control.** In the operator's historical notes, 5–12 attempts missed a throttle observed near attempt 25; stale cookies also confounded interpretation. Treat that as a sampling lesson, not a universal threshold or independently reproduced result.

The operator prefers a contiguous 30–40-attempt sample when the explicit test budget and lockout safeguards permit it; do not force this count on other contexts. Use source/configuration evidence when available. Even after 40 requests, say “no throttle observed within N requests over T seconds under these conditions,” not “no rate limiting.” Record account/challenge identity, timing, cookie continuity, regeneration, and any retry advice. Stop on lockout or the agreed limit; do not escalate traffic to establish absence.

## Enrollment and recovery of factors

Inspect adding/removing/replacing an authenticator, passkey enrollment, backup-code generation, trusted devices, and factor recovery. Determine whether a recent high-assurance session or existing factor is required and bound to the action. A low-assurance recovery session should not silently gain the power to enroll an attacker-controlled factor.

For passkeys, review server validation of challenge freshness, RP ID/origin, credential ownership, and required user verification through the deployed library's documentation and tests. Do not claim presence of a client-generated credential ID is sufficient proof or prescribe raw cryptographic modifications.

Preserve a recovery path for owned test accounts before testing factor removal. Do not lock out real users or impersonate users to a support desk.

## Session lifecycle

Track cookie session IDs, access tokens, refresh tokens, device credentials, and API keys separately. Compare behavior across login, MFA completion, logout, password reset/change, account recovery, provider unlink, and explicit “sign out all devices.”

- Session fixation: show a session controlled/known by A becomes B's authenticated session after B's simulated login. An unchanged ID alone may not reveal the effective credential.
- Revocation: show an old credential still performs a protected operation beyond the documented policy or expiry. State that the attacker already possessed that credential.
- Refresh rotation: distinguish a tolerated retry of the same request from two independently usable token branches. Inspect token-family state when available.
- Device trust: establish whether it is intentionally remembered, scoped to the account/device, and invalidated on the relevant security event.
- Logout: check server-side capability where revocation is promised; browser cookie deletion and server revocation are different mechanisms.

A stateless access token may validly remain usable until short expiry while refresh is revoked. Report the actual residual window and product promise, not an automatic full ATO label.

## Fix and verify

Enforce authentication strength server-side on all protected operations, scope intermediate sessions, bind challenges, rotate credentials at trust changes, and invalidate the appropriate token families. Regress normal login, pending-factor denial, authorized fallback, stale device trust, replay, and user recovery without permanent lockout.
