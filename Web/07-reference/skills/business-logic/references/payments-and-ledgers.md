# Payments and ledgers

## Track the complete lifecycle

Distinguish payment intent, authorization, capture, settlement, void, refund, and dispute where the provider supports them. An authorization or browser redirect is not necessarily a captured payment. Deferred payment products may intentionally fulfill before capture; establish the product's rule first.

For a test order record its amount, currency, owner, merchant or tenant, provider transaction, status, and entitlement. Identify the authoritative event used to mark it payable, paid, or fulfillable.

## Completion and callback binding

Use provider sandbox events or application-owned fixtures. Inspect the receiver for verification of authenticity, event identity, environment, merchant, order binding, amount, currency, and valid transition. Follow the provider's current documented verification mechanism; never invent a signature format.

Controlled checks:

- Visit or replay a browser completion route without a successful sandbox payment; verify it cannot independently grant paid state.
- Reuse a completed sandbox payment reference for a second owned order; verify the payment cannot satisfy two obligations.
- Compare a lower-value order's payment against a higher-value owned order. Expect strict binding or a legitimate accounting adjustment.
- Deliver the same sandbox event twice. Multiple acknowledgements are acceptable; multiple credits or fulfillments are not.
- Deliver supported out-of-order fixtures, such as a stale success event after a cancellation. Check transition guards and provider reconciliation.
- Check that a failure path does not retain success side effects created before the provider call.

Do not probe the payment provider itself unless it is separately in scope. If only source is available, identify the relevant verification and commit branches and mark runtime impact unverified.

## Refunds and reversals

Define `remaining_refundable = captured_amount - successful_refunds`, adjusting for the actual accounting model. Track pending refunds and reservations so simultaneous requests cannot both consume the same remaining amount.

Test one partial refund, a second permitted partial refund, and an attempted excess refund in the sandbox. Inspect line-level allocation, original currency, payment destination, tax, shipping, credits, and points. Replay the same refund request and inspect provider and ledger identifiers. Count successful economic effects, not requested amounts or pending rows.

Check cancellation after capture, cancellation after fulfillment, and refund after partial return only when supported by the business model. Verify reversal does not restore both cash and a spent credit improperly. Distinguish a correct compensation entry from accidental double credit.

## Wallets and transfers

Use controlled accounts and sandbox value. Establish currency, precision, transfer limits, fees, available balance, reserved funds, and overdraft policy.

- Validate amount and source account at commit, including after a balance reservation changes.
- Bind approval to source, destination, amount, currency, and object version.
- Verify that a failed debit cannot coexist with a successful unbacked credit.
- Check retry behavior across application and provider boundaries.
- Test limit scope across the channels actually provided: per transaction, account, tenant, and documented time period.

For a closed same-currency internal transfer, compare `sender delta + recipient delta + fee-account delta = 0`. Adapt this to the ledger's sign convention and explicitly account for FX, external funding, and legitimate issuance. Do not apply conservation equations blindly to unlike currencies.

## Remediation focus

Use explicit transition guards, provider-verified state, business-operation identity, transactional ledger updates, and reconciliation of uncertain outcomes. A database rollback cannot undo an external capture; use durable operation records, provider idempotency, and deliberate compensation. Regress duplicate callbacks, timeout-after-success, stale events, excess refunds, and failed partial operations.
