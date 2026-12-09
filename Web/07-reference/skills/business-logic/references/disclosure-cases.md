# Curated business logic disclosure cases

Reviewed 2026-09-13. Read [evidence rules](disclosure-evidence.md) before interpreting status or generalizing a case. These cards are concise paraphrases; the test design module contains our proposed extensions, not claims about additional behavior of the original targets.

## BL-01 — A limited-use offer is applied repeatedly

- Source: [HackerOne 1849626, Stripe](https://hackerone.com/reports/1849626), cached full report; status resolved; bounty existence recorded.
- Report evidence: accepting the same fee offer repeatedly created additional fee discounts. The author explicitly questioned whether concurrency was needed.
- Preserved precondition: an account with a legitimate fee offer and its identifier.
- Invariant: an offer's consumption limit must survive subsequent requests.
- Do not claim: a proven race, universal eligibility, or confirmed unlimited scaling merely from the title.

## BL-02 — A caller writes reviewer-owned state

- Source: [HackerOne 1543159, Reddit Ads](https://hackerone.com/reports/1543159), cached full report; status resolved.
- Report evidence: an ad update accepted approval and effective-state fields; the report describes bypass of review and payment prerequisites.
- Invariant: requester-editable fields cannot grant the reviewer's decision.
- Evidence limit: the attached video was not independently replayed. A new target needs authoritative delivery/approval evidence, not only an email or edited status.

## BL-03 — A billing operation changes recovery identity

- Source: [HackerOne 394329, Chaturbate](https://hackerone.com/reports/394329), cached vendor summary; status resolved.
- Vendor evidence: manipulating a fanclub purchase could set an email on another account that had no email, enabling password recovery.
- Preserved preconditions: a purchase and a target account lacking an email.
- Invariant: billing contact information cannot silently become another principal's recovery address.
- Evidence limit: full request mechanics are not public in the cached record. Do not invent parameter names or extend the outcome to all accounts.

## BL-04 — A voucher chain reaches another organization's payment source

- Source: [HackerOne 1145428, Uber for Business](https://hackerone.com/reports/1145428), cached vendor summary; status resolved.
- Vendor evidence: three vulnerabilities permitted a U4B user to cause unsolicited charges or holds against another business via vouchers.
- Invariant: voucher policy, organization, and funding source must remain authorized together.
- Evidence limit: the summary does not disclose the three individual request sequences. Treat them as unknown, not ready-made payloads.

## BL-05 — Low-precision value is rounded away before shares are issued

- Source: [Immunefi DFX review](https://immunefi.com/blog/bug-fix-reviews/dfx-finance-rounding-error-bugfix-review/), primary platform review inspected live; remediation and a 100,000 USDT bounty are stated.
- Published mechanism: a conversion could require zero EURS transfer while still issuing pool shares. The effect depended on token precision.
- Invariant: issued value must correspond to actual accounted input after conversion.
- Scope: smart-contract precedent; web-app use is an accounting analogy. Validate in a local model or authorized fork, not against historical deployed pools.

## BL-06 — Royalty accounting disagrees with actual payment

- Source: [Code4rena Caviar, M-08](https://code4rena.com/reports/2023-04-caviar), primary audit and judge discussion inspected live; Medium finding with mitigation confirmed.
- Published mechanism: royalty accounting reduced the sale proceeds even when a zero recipient meant the royalty was not transferred, leaving value in the pool.
- Invariant: deductions and actual recipient transfers must reconcile.
- Evidence limit: this is one judged audit finding, not a bounty-program acceptance rate. Preserve the judge's narrower fee-loss impact.

## BL-07 — Verification state is promoted across a changing identity

- Source: [HackerOne 300305, Shopify](https://hackerone.com/reports/300305), cached full report and vendor summary; resolved.
- Vendor evidence: concurrent email change and confirmation could validate an unowned address, which automatic staff-to-collaborator conversion trusted. The vendor addressed both the race and automatic approval.
- Invariant: verified identity must bind to the exact address/version and downstream conversion must independently authorize access.
- Scope: use this at identity/business-workflow intersections; the ATO skill covers resulting account control.

## Supplemental platform material, not equivalent acceptance evidence

- [YesWeHack hunter methodology](https://www.yeswehack.com/learn-bug-bounty/ssti-cache-poisoning-logic-vulnerabilities): Kto94 describes demand-based booking prices influenced by initiated, unpaid bookings. This is a platform-published methodological anecdote, without a public individual report/status. Its useful question is whether an uncommitted action affects a valuable downstream signal. Test such dependencies in a controlled model rather than generating live bookings.
- [Intigriti-published Ticket Trick](https://medium.com/intigriti/how-i-hacked-hundreds-of-companies-through-their-helpdesk-b7680ddc2d4c): author-described integration trust failures; see the ATO case card for identity implications. Do not count platform-associated publication as proof of submission through Intigriti.

## Exclusion example

[Bugcrowd Asana disclosure](https://bugcrowd.com/disclosures/678ee0fc-cb6b-4ca4-86d6-4bbe206c50a1/business-logic-flaw) was inspected live and is marked Informational. Its invite/workspace nuisance claim is not an accepted financial/workflow precedent. Keep it as an example of why public disclosure and business-logic wording do not establish a valid finding.
