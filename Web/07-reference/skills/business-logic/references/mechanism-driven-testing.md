# Mechanism-driven testing

The source cases suggest where to look; the following are generalized assessment methods, not additional historical report facts. Select only hypotheses supported by the current application's objects and capabilities.

## Follow authority, not endpoint names

Map five elements for each action: actor, subject, proof, object version, and effect. A request can contain a valid proof while naming the wrong subject. A correct price can be applied to the wrong order. An authorized tenant admin can still lack authority over a global account.

For two controlled objects A and B, identify which fields are selectors and which are proof. Hold proof constant while changing only one selector. Verify the server either rejects the mismatch or applies the effect only to the bound object. Look beyond ordinary object reads to ownership transfer, verification, funding source selection, and entitlement issuance.

## Mechanism-to-test matrix

| Mechanism | Smallest discriminating test | Authoritative oracle | Legitimate behavior to preserve |
| --- | --- | --- | --- |
| One-time effect lacks consumption record | Repeat one accepted operation sequentially | Distinct credits/benefits, not repeated response | Normal repeat purchases |
| Check and commit use different state | Change one consequential field after approval | Approved revision versus committed revision | Harmless edits not covered by approval |
| Client chooses control outcome | Modify an observed server-owned status field | Review history and protected execution | Legitimate draft/configuration fields |
| Another channel omits a guard | Reproduce the same operation through a supported second route | Same role/prerequisite decision at commit | Product-specific feature differences |
| Payment context becomes identity context | Review/test contact mapping in a sandbox purchase | Recovery destination and account ID | Separate invoice recipient |
| Arithmetic changes the accounting unit | Compare smallest representable values through conversion | Input debit versus credited value | Documented rounding and minimum fees |
| Side effect precedes finalization | Cancel/fail one sandbox operation after reservation | Final balance, quota, or signal | Explicit temporary holds |
| Business uniqueness differs from request identity | New request key with same single-use entitlement | Unique benefit consumption record | Different independently authorized operations |
| Tenant authority escapes tenant scope | Operate on a controlled external-tenant reference | Global identity or ownership remains unchanged | Proper delegated management |

## Sequence families

Adapt these symbolic sequences to observed APIs. Do not fabricate routes.

1. `qualify -> receive benefit -> remove qualification -> commit`: check spend thresholds, plan status, mandatory items, verified identity, and membership.
2. `approve revision 1 -> edit to revision 2 -> execute`: compare amount, destination, owner, currency, and fulfillment target.
3. `reserve -> cancel -> replay cancel -> reserve elsewhere`: reconcile exactly one release against the original reservation.
4. `create operation -> external success -> local timeout -> retry`: verify the retry reconciles the original transaction.
5. `issue proof for A -> mutate subject to B -> consume proof`: confirm the server validates the immutable binding.
6. `begin trial/job/booking -> fail finalization -> inspect counter or benefit`: distinguish intended reservations from durable unearned effects.

Start sequentially. Use bounded overlapping operations only for a specific read/check/write suspicion. An accepted replay is a replay defect even if a concurrent tool first discovered it.

## Composing evidence-backed chains

Write each edge as `capability obtained -> next operation it enables -> new boundary crossed`. Example hypothesis: a billing contact write enables recovery only if it changes the authentication service's effective recovery address; a reset token then matters only if it can change credentials and authenticate as the intended test principal.

Validate each edge with owned accounts and record exact prerequisites. Stop at a safe definitive boundary if further proof would create charges or irreversible identity changes. Do not turn a cross-tenant billing read into claimed ATO without the missing credential/control edge.

## Accounting and semantic metamorphic checks

For local or sandbox tests, compare equivalent operations: one aggregated quantity versus split lines; full refund versus permitted partial refunds; sequential retry versus the same request once; direct purchase versus supported bulk purchase. Explain which business rule implies equivalence and where taxes, rounding, fees, or campaigns intentionally break it.

Use model-based sequences to catch interactions that field fuzzing misses. Maintain an expected ledger/state and assert invariants after every operation, including failures. Bound sequence length and reset fixtures between runs. With source access, search every writer of the protected state and every consumer of its trust decision.

## Fix validation across the trust chain

Check both the originating control and downstream reliance. A race fix can protect verification while an overly permissive automatic merge remains risky under another verification bug. Add defense at each meaningful boundary without changing documented product behavior.

Retest the original entry state plus relevant variants: already verified versus pending, existing versus new account, same versus distinct tenant, before versus after cancellation, sequential versus concurrent. Use the current program's duplicate/retest rules; a partial-fix variant is not automatically a new paid finding.
