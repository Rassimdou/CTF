# Commerce and incentives

## Price and quantity authority

Trace catalog price -> quote -> cart -> invoice -> payment -> fulfillment. Identify which fields the client can send and which the server recomputes.

Test, when present, unit price, quantity, discount amount, currency, shipping choice, tax context, product variant, bundle components, and quote reference. Use the application's real schema rather than adding arbitrary magic fields.

- Change a client-supplied price on a test item; compare the final invoice and committed order. Echoing the input is not proof that billing trusts it.
- Test zero, a small negative value, and fractional quantities where the product requires positive whole units. Check whether returns intentionally use a separate negative-quantity model.
- Change quantity or variant after a quote or discount is issued. The application should revalidate affected terms or enforce the quote's original binding.
- Remove a qualifying bundle item or reduce spend below a threshold after receiving a benefit. Determine whether eligibility is rechecked at finalization.
- Compare repeated line items with an equivalent aggregated quantity. Look for differences in caps, rounding, shipping, and discount allocation.
- Review numeric storage and arithmetic before claiming overflow. Boundary behavior depends on parsing, checked arithmetic, storage types, and downstream conversion.

Evidence: authoritative order lines, subtotal, discounts, taxes, shipping, currency, captured or sandbox-paid amount, and fulfillment entitlement. Identify exactly which component accepted the inconsistent value.

## Currency, rounding, tax, shipping

Define units explicitly: decimal major units, integer minor units, currency exponent, and any exchange rate timestamp. Do not assume every currency has two decimal places.

Compare line-level versus order-level rounding with small test baskets. Check that currency cannot change while retaining an amount or quote from another currency. Test whether changing address, delivery method, or taxable items invalidates the relevant quote. Consider whether rates are intentionally locked for a documented interval.

A cent-level difference is a hypothesis until the accounting policy establishes that it is invalid. Demonstrate a bounded mismatch and explain the conditions; do not claim unlimited gain from a single rounding observation.

## Coupons and promotions

Establish eligibility dimensions: account, campaign, order, product, tenant, date, channel, minimum spend, stackability, and usage cap.

Useful sequences:

1. Apply A, apply B, then reapply A; verify whether the cap is tracked per offer rather than only by the most recent code.
2. Apply a discount, change cart eligibility, then finalize in the sandbox.
3. Cancel a test order and inspect whether coupon usage is restored according to policy; replay cancellation to check restoration happens once.
4. Use two carts owned by the same eligible account; compare cap enforcement across them.
5. Compare existing browser and API paths for the same campaign rules.

Observe the final discount allocation and usage record. A message that a coupon was accepted can be harmless when the eventual discount is unchanged. Multiple genuinely eligible accounts are not automatically an eligibility bypass.

## Loyalty, referrals, store credit, gift cards

Map issuance, activation, transfer if supported, redemption, expiry, reversal, and associated purchase state. Determine when pending rewards become spendable.

- Check whether rewards become available before the qualifying event is finalized and remain available after its reversal.
- Review whether a discounted purchase of stored value can create more redeemable value than the permitted policy allows. Model one sandbox cycle including fees, restrictions, and reversals; do not repeat it for profit.
- Verify redemption consumes value atomically and cannot be applied twice across two controlled carts.
- Check self-referral only with owned test identities and against explicit campaign eligibility; do not create account farms.
- Compare partial returns against the discount and points allocated to returned items. A full-list-price refund on a discounted line may over-credit the customer.

Keep gift-card codes and redemption tokens out of reports. Prove balance effects with redacted identifiers and before/after values.

## Targeted fixes and regressions

Recalculate authoritative prices, bind signed or stored quotes to relevant fields and versions, enforce eligibility at finalization, allocate discounts deterministically, and use transactional redemption records with uniqueness constraints. Test price changes after quoting, ineligible cart mutations, repeated cancellation, and simultaneous use of a single available credit.
