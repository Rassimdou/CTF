# Validation, source review, and remediation

## Evidence standard

A confirmed runtime finding needs an established rule, reachable controlled sequence, authoritative state showing its violation, and a concrete consequence. Preserve the baseline and a comparable valid control. Where safe repeatability is possible, recreate a fresh object to rule out pre-existing state. Do not repeat costly effects merely for confidence.

Classify outcomes honestly:

- **Confirmed:** evidence proves the rule violation and observed impact.
- **Rejected for tested case:** authoritative state enforces the expected rule.
- **Inconclusive:** suspicious behavior exists, but rule, final state, or impact is unresolved.
- **Not tested:** scope, access, dependencies, or budget prevented evaluation.

Source-only findings can be strongly supported by reachable code and a local regression test. Describe them as source-confirmed or locally reproduced; do not claim live exploitation.

## Frequent false positives

| Observation | Check before reporting |
| --- | --- |
| HTTP 200 on replay | Distinct durable effects versus cached result |
| Negative displayed total | Final invoice, payment, and entitlement |
| Coupon accepted repeatedly | Actual discount and usage record |
| Premium page still visible | New protected action and entitlement grace period |
| Refund pending twice | Final provider transactions and ledger |
| User can modify a field | Commit-time recalculation and permissions |
| Same request differs by account | Roles, eligibility, ownership, intended sharing |
| Counter briefly exceeds limit | Reservations, eventual update, and durable consumption |
| Profitable-looking loop | Fees, locked credit, withdrawal limits, reversal, explicit promotion policy |

Do not make arbitrary eligibility rules such as a maximum number of preconditions or a fixed severity for all logic flaws. Findings with interaction or privileges can still matter. Assess actual prerequisites and violated trust boundaries.

## Source review workflow

Use repository instructions and search tools to trace the relevant routes, service layer, data model, jobs, and integration adapters. Follow values through to their committing writes rather than stopping at the controller.

Look for:

- Client-derived price, amount, eligibility, role, or paid state reaching a write without authoritative verification.
- Validation performed before a mutable field changes, or on a different object/version from the one committed.
- Separate read/check/write operations with no atomic guard on the invariant.
- Missing uniqueness constraints for redemption, external event, or business-operation identities.
- Non-transactional balance and reservation updates; inconsistent rollback or compensation.
- Alternate routes and worker paths that bypass shared domain logic.
- Floating-point currency arithmetic, inconsistent conversion, truncation, or rounding boundaries.
- Stale authorization or entitlement snapshots used after revocation.
- Default success states, ignored external errors, and retries that create new operation identities.

For each finding cite file and line, reachable entry point, prerequisites, missing guard, and affected write. Check middleware, database constraints, provider behavior, and downstream validation before declaring the control absent. Mention unavailable components explicitly.

## Practical remediation

Tie each fix to its invariant. Examples: bind approval to a revision; recompute totals at checkout; constrain a refund against reserved and completed refunds; create a unique campaign/customer consumption record; invalidate a quote when priced fields change.

Fix the shared domain operation used by all entry points. Validate types and semantic ranges at the boundary, enforce transitions at commit, and model external operations as potentially uncertain. Preserve legitimate repeat purchases, partial refunds, grace periods, and documented delegation.

If the user requests implementation, add focused regression coverage for the exploit sequence and legitimate neighboring behavior. A race fix benefits from a deterministic concurrency test. If the user requests review only, provide the fix design without changing application code.

## Reporting and handoff

Use the finding template for confirmed issues. Report hypotheses separately with the exact missing evidence and next safe check. Summarize tested surfaces and important gaps even when no issue is confirmed.

Include sanitized requests or local test commands, actual response/state excerpts, timestamps where relevant, account roles, and cleanup status. Mark example requests as examples; never substitute invented traffic for captured evidence. Exclude credentials and personal identifiers.

Assess severity from demonstrated value, privilege effect, prerequisites, frequency limits, affected scope, and reversibility. Separate maximum observed loss from possible scaling. If using a scoring standard, use the version requested and verify the vector; do not assign a canned score by vulnerability name. Submission or messaging requires the user's authorization.
