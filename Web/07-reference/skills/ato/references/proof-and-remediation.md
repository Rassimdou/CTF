# Proof, source review, and remediation

## Identity proof ladder

Keep the strongest demonstrated result and its limits:

| Observation | Conclusion supported | Additional proof needed for ATO |
| --- | --- | --- |
| Email displayed as verified | Verification/state discrepancy | Downstream principal or account authority |
| A reset token is returned | Recovery capability exposure | Correct principal, consumption, resulting access |
| Request succeeds with HTTP 200 | Request accepted | Durable state and authenticated principal |
| User authenticates as A in B's browser | Login CSRF or account confusion | Access to B or meaningful action-bound chain |
| A accesses B's private marker | Cross-account authenticated access | Scope and persistence if claiming full control |
| A changes B's credential, then logs in fresh | Credential takeover of controlled B | Any remaining MFA/SSO restrictions |
| Old session survives reset | Residual access with prior credential possession | Proven acquisition only if claiming a larger chain |
| A retains access after B claims the account | Pre-account takeover under documented sequence | Victim lifecycle and retained mechanism clearly shown |

Use immutable account IDs plus a harmless protected read or reversible action. Reading `/me` with B's original cookie accidentally left in A's client invalidates the experiment. Verify cookie/header provenance and browser isolation before escalating a claim.

## Chain assessment

Write prerequisites beside every edge. Common hypotheses include unverified identity -> unsafe merge -> authenticated access; stale verification -> contact rebinding -> password recovery; billing write -> trusted recovery address -> fresh login; leaked code -> successful exchange -> protected scope.

Do not turn one observed edge into an assumed complete chain. A valid token may only allow a narrow recovery action. An API scope may be insufficient to manage the account. A human approval or second factor may still prevent full takeover.

An XSS, CSRF, redirect, or data exposure can be an ATO entry point only when the user placed it in scope and the link to account control is established. This skill is not a mandate for a broad scan or for exfiltrating real secrets. Simulate interaction and observe controlled data.

## Source review

Trace from reachable entry points through identity lookup, artifact issuance, validation, consuming writes, and session creation. Search all writers of recovery email/phone, verification status, linked provider identity, factor state, and session revocation version.

Check database constraints, middleware, background processing, and external provider checks before reporting a missing guard. Follow actual values: validation may check A while lookup selects B; a callback may verify one assertion but use claims from another; a code expiry check may inspect the wrong row or field.

For local proof, use the application's test harness with two fixtures and fake message delivery. Assert principal IDs, factor strength, credential versions, and durable token consumption. Freeze or advance a test clock to check expiry. Introduce deterministic barriers for a suspected race rather than high-volume probabilistic traffic.

## Remediation mapping

| Root cause | Fix direction | Regression |
| --- | --- | --- |
| Proof not bound to principal/purpose | Bind immutable identity, purpose, and revision at issue and consume | A proof cannot act on B or another operation |
| Unsafe recovery delivery | Resolve trusted recipient from authoritative identity; validate input shape | Multi-recipient and stale-contact requests fail safely |
| Stale verification | Atomically validate and update the same revision | Concurrent contact mutation cannot inherit verification |
| Low-assurance session used as full session | Enforce server-side authentication level | Pending-MFA session denied protected actions |
| Unsafe linking | Require explicit authenticated linking and trusted provider subject | Unverified email cannot claim an existing account |
| Provisioning authority too broad | Limit managed fields and identities by tenant authority | Tenant admin cannot rewrite unrelated global credentials |
| Reusable token | Atomic consumption and correct expiry field | Replay/expired artifacts cannot mint new authority |
| Revocation gap | Invalidate correct session/token families per policy | Old credentials denied after promised event/window |

## Reporting and cleanup

State initial privileges, interaction, prior-secret access, special account state, and exact observed authority. Use the requested severity method and current program scope; do not use payouts or a Critical title as severity evidence. A known-password MFA bypass can still matter, while enumeration and signup blocking are distinct outcomes.

Separate confirmed findings from hypotheses and untested surfaces **in your own working notes and in anything delivered as an assessment**. Mention unavailable source bodies or attachments; do not fill gaps with invented HTTP requests. Historical case references explain mechanism, not current target vulnerability.

**In an outbound bug bounty submission, omit a standalone “What I did not prove” section, per the operator's reporting preference.** State demonstrated behavior, the tested scope, and testing conduct. Keep material prerequisites, required interaction, prior-secret access, and restrictions next to the impact claim; omitting a gaps section must never conceal those facts or imply an untested chain is complete. Bound claims yourself rather than leaving the triager to discover missing prerequisites.

This applies to the outbound report only. Internally, and when the user asks what is unproven, state the gaps plainly.

After owned-account testing, restore contacts, revoke generated sessions, remove test factors/links where authorized, and leave the accounts recoverable. Document any effects that could not be reversed. External report submission remains a separate authorized action.
