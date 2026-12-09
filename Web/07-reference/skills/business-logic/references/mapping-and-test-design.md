# Mapping and test design

## Workflow inventory

Choose the highest-value workflows actually exposed by the application. For each, record:

| Field | What to capture |
| --- | --- |
| Actor | Anonymous, customer, member, reviewer, administrator, service worker |
| Objects | Cart, quote, invoice, payment, balance, subscription, booking, approval |
| Prerequisites | Authentication, verification, ownership, eligibility, paid status |
| State | Allowed initial, intermediate, terminal, and failure states |
| Authority | Component that decides price, permission, eligibility, and final state |
| Commitment | Database write, capture, credit, entitlement, reservation, dispatch |
| External work | Payment provider, queue, webhook, scheduled job, notification |
| Reversal | Cancel, expire, refund, revoke, release, compensate |
| Observation | Server record or audit evidence that proves the effect |

Separate request acceptance from business completion. A queue acknowledgement only establishes that work was accepted. Record the later worker result.

## Convert assumptions into invariants

Make rules falsifiable, with scope and units:

- One eligible customer can consume an offer at most once across the channels covered by the offer.
- A captured payment belongs to the order, merchant, currency, and amount being fulfilled.
- Total successful refunds do not exceed captured funds less earlier refunds.
- An approval applies only to the version and fields actually reviewed.
- A canceled reservation releases capacity once and cannot later be fulfilled.
- An expired membership cannot initiate a new protected operation after the documented grace period.

Do not assume these examples are every product's policy. A promotion may explicitly allow stacking; an invoice may legitimately have a zero balance; a subscription may remain valid until period end.

## State-transition worksheet

Write transitions as `actor + object version + current state + prerequisites -> action -> next state + effects`.

Example model, to adapt rather than impose:

```text
draft -> quoted -> payment_pending -> paid -> fulfilled
   |         |            |
   +-------> canceled <---+
paid -> partially_refunded -> refunded
```

Annotate where mutable fields must invalidate a quote or approval. Look for alternate entry points: API versus browser, mobile API, bulk endpoint, legacy route, support tool, background job. The same rule may be enforced in only one path.

## Mutation families

| Family | Small controlled experiment | Evidence required |
| --- | --- | --- |
| Missing prerequisite | Invoke next action before a required prior action | Terminal effect without prerequisite |
| Reordering | Reverse two dependent actions | Invalid persisted transition |
| Repetition | Repeat a normally one-time action | More than one distinct effect |
| Stale state | Reuse a quote after changing an input | Old approval/price applied to new content |
| Binding | Swap references between two owned test objects | Decision for object A applied to B |
| Partial failure | Exercise supported sandbox decline/cancel path | Side effects remain inconsistent |
| Boundary | Test adjacent valid and invalid values | Invalid value affects committed state |
| Alternate channel | Perform same action via another available client/API | Different enforcement of same rule |
| Timing | Compare sequential and bounded concurrent attempts | Durable effects exceed invariant |

For numeric boundaries, start with ordinary valid values and adjacent invalid values. Large values can trigger expensive allocations or resource creation; use isolated tests or source inspection for those cases. Missing, null, empty, zero, and false may take different branches; test only fields whose semantics make the distinction meaningful.

## Prioritization and stopping

Rank by business impact, reachability, evidence strength, and cost of verification. Prefer a hypothesis at a known commit boundary over broad speculative parameter fuzzing. Change one variable until the cause is understood; combine changes only when testing a specific interaction.

End a branch when the rule is enforced at the commit point, evidence is sufficient, an agreed budget is reached, or further proof requires unavailable authority or visibility. A failed test demonstrates only that tested path and state. It does not establish that the entire class is absent.
