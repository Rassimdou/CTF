# Workflows and entitlements

## Skipped steps and stale approvals

Identify prerequisites for the committing action: verified identity, accepted terms where required, reviewer approval, inventory reservation, payment, or eligibility. Invoke later steps only using controlled objects and compare persisted outcomes.

Check whether the server requires the prerequisite itself or merely accepts a client flag saying it happened. Repeat through available alternate routes, background jobs, or bulk operations if they are in scope.

After a valid approval, change one consequential field such as amount, beneficiary, owner, product, or destination. An approval should be invalidated or explicitly cover the mutation. Bind approval to an immutable revision, not merely an object ID.

For separation of duties, use supplied requester and reviewer accounts. Verify the same actor cannot become both through delegation, reassignment, or role changes unless policy allows it. Administrative access alone does not establish a bug; the violated duty must be explicit.

## Identity and organization lifecycle

Review email verification, invitations, domain-based membership, onboarding, role selection, tenant transfer, and deprovisioning only as business transitions.

- Verify that changing a verified attribute does not preserve an unrelated trust decision automatically.
- Check invitations bind the intended tenant, role, recipient policy, expiry, and one-time acceptance semantics.
- After revocation, test a new protected operation using the old membership state. Distinguish cached UI from effective access.
- Review pending/incomplete onboarding states for permissive defaults.
- Where validation and storage normalize identities differently, compare the stored value and verified identity using controlled addresses. Do not assume truncation or parser behavior from a canned payload.

Record explicit exceptions such as guest access, delegated access, or organization-owned email policies before concluding a boundary was crossed.

## Subscriptions and feature entitlements

Model trial, active, past_due, scheduled_cancel, canceled, expired, and paused states as applicable. Capture billing period, proration policy, grace period, seat count, plan version, and source of entitlement truth.

Test changes around upgrade, downgrade, cancellation, renewal failure, and trial completion with sandbox time controls when available. Check actual protected actions such as export or job creation, not just menu visibility.

Investigate whether upgrade benefits survive a failed payment contrary to policy, whether downgrade preserves forbidden limits, and whether existing API keys or scheduled jobs can initiate new premium work after expiry. Existing work may legitimately complete; distinguish grandfathered execution from new access.

Trial renewal after account deletion is not automatically a vulnerability. Establish the intended identity-level limit and demonstrate a specific failure within permitted test accounts.

## Quotas, reservations, and inventory

Define what is counted, at what scope, and when it is reserved, consumed, released, and reset. Compare UI, API, bulk, and asynchronous paths only where the same quota is intended.

- Test a batch with a small number of items near the remaining quota; check whether the whole batch or each item is accounted for correctly.
- Cancel a reservation twice and verify inventory is released once.
- Exercise expiry using sandbox controls; check an expired hold cannot later consume inventory already released to another test reservation.
- Compare active jobs plus pending reservations to the maximum, rather than only completed jobs.
- Check unit mismatches such as records versus batches or bytes versus rounded megabytes.
- Review time-zone and period boundary calculations in source or a controlled clock. Avoid waiting for or driving live load at a reset boundary.

Do not infer quota bypass merely because the counter updates asynchronously. Confirm excess durable use after its normal consistency interval. Do not consume scarce public inventory or generate expensive jobs to demonstrate scale.

## Remediation focus

Enforce prerequisites on every committing entry point, bind approval to the reviewed revision, recompute entitlement from authoritative state, and reserve capacity transactionally. Test revoked actors, stale approvals, canceled holds, changed subscription state, batch limits, and duplicate release paths.
