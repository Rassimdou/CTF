# Races and asynchronous identity changes

Use this module when a specific account-control check can overlap with a conflicting write. A race is a cause; the finding is the unauthorized durable effect. No concurrency volume is inherently required by this skill.

## Establish the sequential control

Run one legitimate operation and inspect final state. Repeat sequentially only when safe and meaningful. If repetition already yields multiple effects, classify repeated consumption independently of concurrency. A concurrent discovery tool does not establish a timing dependency.

Use fresh accounts/objects or reset fixtures between sequences. Keep challenge expiry, stale cookies, and throttling separate from timing. Record which requests were actually pending at the critical operation if instrumentation is available.

## Conflicting operations

| Pair | Invariant | Durable oracle |
| --- | --- | --- |
| Email change / email confirmation | Proof validates the same address/version it was issued for | Verified contact and principal |
| Reset consumption / reset consumption | One-time proof cannot independently complete twice | Credential versions and distinct sessions |
| Factor enrollment / factor removal | Final factor set matches an authorized transition | Enrolled credential IDs and login authority |
| Owner claim / old-session refresh | Revocation promised by claim prevents new old-owner authority | Refresh family and private marker access |
| Account merge / provider linking | Linked identities belong to the approved merge | Stable principal-to-provider links |
| Membership removal / token issuance | Removed authority cannot mint new access after the cutoff | Issue time, current membership, scope |
| OTP attempts / attempt accounting | Failed attempts consume the intended bounded budget atomically | Challenge counter and lock state |

For OTP attempt accounting, prefer a local fixture and a small known set of failing values. Do not turn a race experiment into a live guessing campaign or exceed the authorized request budget.

## Deterministic source tests

Instrument the existing test harness at the suspected boundary: after reading a revision but before updating; after verifying a proof but before marking it consumed; after checking membership but before issuing a grant. Pause one operation, perform the conflicting transition, then release it.

Assert one coherent final state, not only one status code. A transaction can issue an external token before rolling back its database write; inspect side effects as well as local state.

## Minimal black-box experiments

When timing tests are in scope, begin with two overlapping controlled requests and one explicit invariant. Stop after a decisive result or the agreed budget. If inconclusive, inspect whether the client/server actually overlapped rather than automatically increasing concurrency.

Two successful responses may reference the same idempotent result. For reset operations, identical returned session material is different from two independently issued sessions; identify actual credential effects. Do not assume that two password writes demonstrate two current usable passwords.

## Jobs, retries, and stale events

Inspect delayed email verification, user sync, SCIM jobs, provider callbacks, and credential cleanup. A stale event must not restore an identity link or factor that a newer authorized action revoked. Record versioning and event ordering rather than treating time delay itself as a vulnerability.

Test supported retry/failure fixtures. A successful external operation followed by local timeout needs reconciliation; it should not result in a new unconstrained operation ID on every retry. Cleanup jobs bound exposure in some implementations, but deletion cadence is not a substitute for checking expiry at consumption.

## Fix and regression

Use an atomic consume/update with relevant principal, revision, purpose, and expiry predicates; enforce uniqueness where it expresses the invariant. Protect across processes and workers, not only a local mutex. For distributed effects use durable operation identity and explicit reconciliation.

Retain negative tests for stale revisions, old sessions after the promised cutoff, duplicate events, and legitimate retries. Record any intentional grace period and ensure the repaired code neither silently extends it nor blocks valid independent actions.
