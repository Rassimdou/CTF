# Replay, idempotency, and races

Use this module only where duplicate or overlapping operations could violate an identified business invariant. A race is a timing-dependent cause; business impact still requires evidence.

## Sequential replay first

Capture a legitimate operation using a controlled object. Record initial balance, remaining capacity, or unconsumed benefit. Repeat once sequentially with the same operation identifier, then inspect durable state.

Where idempotency keys exist, distinguish:

| Case | Expected property to verify |
| --- | --- |
| Same key, same operation | One effect, possibly the same response |
| Same key, changed body | Reject mismatch or enforce documented semantics |
| Different key, same one-time benefit | Business uniqueness still prevents double use |
| Same key, different controlled actor | Correct scoping; no response/data crossover |
| Retry after uncertain timeout | Original outcome reconciled without another effect |
| Delayed replay after key expiry | Persistent business rule still enforced when required |

Idempotency caching alone does not enforce one redemption per customer. Conversely, a new key can legitimately create a new repeatable operation. State the business uniqueness rule before judging either case.

## Bounded concurrency

Start with two requests against a disposable sandbox object when concurrent testing is permitted. Choose either duplicate operations or a specific conflicting pair, such as redeem/redeem, approve/edit, purchase/cancel, or refund/refund.

Record request start/end times, response identifiers, operation keys, and authoritative before/after state. Use available proxy tooling or a small target-specific harness. Keep sessions separate when testing actor isolation. HTTP client scheduling is not proof that requests overlap at the critical server operation.

After the pair completes, inspect distinct ledger entries, reservations, entitlements, or provider transactions. Count at the business layer. Two successful responses returning one order ID may be correct.

If inconclusive, first check whether requests overlapped, the same business object was used, and prerequisites were fresh. Do not increase parallelism automatically. Use source instrumentation or deterministic local barriers when available. Further attempts must stay within the agreed traffic and side-effect budget.

## Asynchronous and partial-failure paths

Inspect worker retries, duplicate queue delivery, stale events, and ordering. In a local test, pause execution between validation and commit or inject a failure after an external success using existing test hooks. Do not add production fault injection during an assessment.

Relevant questions:

- Is a message marked processed before or after its effect, and can either crash order lose or duplicate work?
- Does a retry generate a fresh provider operation ID after a successful but timed-out call?
- Can a stale worker restore an entitlement that a newer action revoked?
- Do compensation and normal completion both release the same reservation?

Use bounded polling tied to documented or observed processing latency. If reconciliation visibility is missing, label the final outcome inconclusive instead of asserting permanent impact.

## Fixes and regression design

Prefer a database constraint for a uniqueness invariant, a conditional update for state transitions, or a transaction/lock with the correct shared scope. Locks in a single process may not protect multiple workers or hosts. Isolation alone does not establish external exactly-once effects.

For external operations, combine durable operation identity, provider-supported idempotency, an outbox/inbox pattern where appropriate, and reconciliation. For tests, synchronize two local transactions at the relevant boundary and assert one valid effect plus consistent balance/state. Also verify normal independent operations are not incorrectly deduplicated.
