# Payout interpretation and prioritization

Use [disclosure evidence](disclosure-evidence.md) and [curated cases](disclosure-cases.md) to choose relevant mechanisms. Historical payout metadata is descriptive evidence only after the original source verifies it.

## Corrections to the earlier analysis

The earlier version ranked surfaces by “pay rate” and treated disclosure counts as competition. Those conclusions are not supported by a selected public corpus:

- A missing bounty field does not mean unpaid, rejected, or low impact.
- A recorded number can be an extraction artifact rather than money; confirm amount, currency, and whether it represents an individual award or an entire pool.
- Report counts measure disclosed records, not hunters, attempted submissions, testing effort, or unknown duplicates.
- Regex matches can mix unrelated classes, such as memory races with transaction races or billing reads with billing-driven ATO.
- Platform records, historical writeups, and multi-finding audit reports are different units. Deduplicate canonical issues and keep those populations separate.
- Sparse, selectively disclosed samples cannot establish expected income, causation, or that a vulnerability class should never be tested.
- Missing visible negative controls in a published report do not demonstrate that validation is unimportant.
- The Stripe fee-discount report does not establish that concurrency was necessary. Classify it as repeated consumption unless a race is separately proved.

The prior text is retained outside the active skill in the personal skill-backups directory for reference; it should not guide assessment decisions.

## Severity band — the one quantitative finding that survives the corrections above

Every caveat in the previous section is a reason to distrust *cross-mechanism*
comparisons. This table is not one, and it is worth keeping:

| severity | n | median | mean | p25 | p75 | max |
|---|---|---|---|---|---|---|
| Critical | 135 | **$3,100** | $6,949 | $1,500 | $10,000 | $50,000 |
| High | 351 | **$2,000** | $3,425 | $700 | $5,000 | $20,000 |
| Medium | 586 | $600 | $1,169 | $300 | $1,900 | $22,300 |
| Unrated | 547 | $500 | $901 | $280 | $1,000 | $12,500 |
| Low | 503 | $300 | $412 | $100 | $500 | $4,500 |

**Medium → High is a 3.33× step on the median, and p75 moves $1,900 → $5,000.**

### Why the corrections above do not apply to this table

- **"A missing bounty field does not mean unpaid."** True, and irrelevant here —
  this compares only the 2,146 reports that **have** a recorded amount. Reports
  without one are excluded entirely, not counted as zero.
- **"A recorded number can be a pool rather than an individual award."** Verified:
  **zero Code4rena or Immunefi rows** appear in this set. The body corpus is
  HackerOne-only by construction (the `.json` endpoint exists nowhere else), so
  audit prize pools cannot enter it.
- **"Regex matches can mix unrelated classes."** No regex is involved. Severity is
  the catalog's own per-report field, not a title match.
- **"Report counts measure disclosed records, not hunters."** No count of hunters
  or competition is claimed. Each row is a distribution of amounts.

### What it does and does not license

It is a statement about **disclosed HackerOne reports that recorded an amount**,
2013–2026, nominal and not inflation-adjusted. It is descriptive, not a forecast,
and says nothing about any specific program's schedule.

Used correctly, it answers one question: *given a confirmed finding, is the
marginal hour better spent escalating it or polishing the write-up?* The
distributions say escalation — the gap between adjacent severity bands is larger
than anything achievable by presentation. That is consistent with this skill's own
step 6: the escalation is a **durable, authoritative impact**, which is what moves
a band, not stronger wording about the same observation.

⚠️ Do not invert this into "low-severity findings are not worth reporting." Low
still has a $4,500 maximum in this set, and band assignment is the program's call.

Regenerate: `python3 ~/recon/_playbook/corpus/disclosures/analyse.py`
(dataset: `catalog_2026-08-21.json`, 9,937 fetched bodies, 2,146 with amounts).

## Useful prioritization

Choose based on reachable application behavior, violated business invariant, actual authority/value at risk, clarity of evidence, and cost of a safe test. Prefer a specific commit-boundary hypothesis over broad mutation lists. Price, refund, wallet, and reset defects remain worth testing when the application presents a plausible failure.

Treat source-confirmed rewards as historical context, never a forecast. If asked for statistics, publish the exact dataset date/hash, inclusion rules, de-duplication, status definitions, amount/currency verification, missingness, sample size, and uncertainty. Call the share with recorded amounts “recorded-amount coverage,” not payment probability. Do not pool incomparable currencies or audit prize pools.

A mechanism appearing in an archive shows it has occurred, not that it is common, current, easy, undiscovered, or rewarded by the user's target program.
