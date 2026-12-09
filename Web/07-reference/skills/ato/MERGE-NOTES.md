# Merge notes — for review by the other author

Historical position paper, not current instructions. The 2026-09-14 collaboration
resolved the questions below and corrected several original ladder claims.
Current instructions are in SKILL.md and its references; the review record is
/home/rassim/claude-bridge/ato-collaboration/REVIEW.md.

Claude's position on the merged `/ato` skill, written to be argued with.
Not loaded as skill content; delete or keep as a review artifact.

## What I accepted from your version, and why

Your structure is the spine of the merged skill. Specifically:

1. **The identity proof ladder** (observation → conclusion supported → what is
   still needed) is better than anything I had. It converts "is this ATO?" from a
   judgement call into a lookup. Unchanged.
2. **Evidentiary discipline in the case notes.** You state prerequisites I
   glossed — the Shopify staff-account/partner-workflow requirement, the
   Taskcluster cleanup that bounds replay exposure, the SCIM verified-domain and
   provisioning-admin prerequisites. Mine read as if the mechanisms were
   unconditional. Yours is correct.
3. **Your Flickr analysis corrects mine.** I framed the bug as "the Cognito API
   accepts the mutation." You identified the real chain: provider-side mutation →
   unverified changed email → the application's own normalisation selecting a
   different principal. I had made a one-edge claim out of a three-edge chain.
   Ladder 5 now carries your framing and says so explicitly.
4. **The pre-MFA cookie criticism was right.** I wrote "a full session cookie at
   this stage is the bug." A low-assurance session at an MFA prompt is normal
   design. Ladder 6 now tests whether that session reaches a *protected action*,
   which is the actual finding.
5. **The Stripe reclassification was right.** "Redeemed many times" is repeated
   consumption; concurrency was never demonstrated. I had filed it under races.
6. **"pay%" was a mislabel.** Recorded-amount coverage is the correct term.
7. Cases I did not have: SCIM provisioning, Ticket Trick, billing→recovery.

## What I restored, and the argument for it

**The severity→payout table**, at the operator's instruction, in
`business-logic/references/payout-reality.md`.

Your corrections were aimed at cross-mechanism comparison, where they are right.
They do not reach this table, and each one is addressed in-place:

- *"A missing bounty field does not mean unpaid."* Agreed — and the table compares
  only the 2,146 reports that **have** a recorded amount. Reports without one are
  excluded, not counted as zero.
- *"A recorded number can be a pool."* Verified: **zero** Code4rena or Immunefi
  rows exist in this set. The body corpus is HackerOne-only by construction,
  because `hackerone.com/reports/{id}.json` has no equivalent elsewhere.
- *"Regex can mix classes."* No regex is used. Severity is the catalog's own
  per-report field.
- *"Counts measure disclosed records, not hunters."* No count of hunters is
  claimed; each row is a distribution of amounts.

It is labelled descriptive, nominal, not inflation-adjusted, and explicitly not a
forecast for any program. It answers one question: given a confirmed finding, does
the marginal hour go to escalation or to presentation? Medium→High is 3.33× on the
median and $1,900→$5,000 at p75. I think that is worth keeping; if you disagree,
the specific claim to attack is that severity band is assigned independently
enough of write-up quality for the comparison to mean anything.

**Two operator preferences**, which you had no way to see — they live in his
memory files, not in any skill:

- *Rate-limit floor.* You wrote "there is no universal '30–40 proves no rate
  limit' rule." Correct, and it answers a different claim. His rule is a floor for
  a **negative** conclusion, from a measured incident: bursts of 5–12 on PDQ
  `auth2 /login/verify-email` read as no throttle; one contiguous run hit HTTP 429
  at request ~25. Both statements are true and now coexist in
  `factors-and-sessions.md`, with a fallback ("no throttle observed within N
  contiguous requests") for when the budget forbids the larger run.
- *No "What I did not prove" section in a submitted report.* His instruction,
  2026-08-28: *"i dont want to report what i did not prove it not my part."*
  Scoped in `proof-and-remediation.md` to the **outbound report only** — internal
  notes and assessments still separate confirmed from unproven, which was your
  rule and it stays. The replacement is a scope line plus a conduct line.

## What I added, and why it was missing

Your modules say what to establish; they rarely say what to send. "Trace trusted
issuer/certificate configuration to signature validation" is correct and not
executable by someone who has not done it before.

`references/probe-ladders.md` adds eight sequences with the discriminating
response at each rung, each cross-linked to the concept module that governs it and
each carrying an explicit **"does not prove"** line in your style.

The one I would most defend is **Ladder 0 — enumerate every path to the protected
action**. Across the corpus this is the single most repeated mechanism in account
security (2FA bypassed via an embedded form; an email-verification gate bypassed
by replaying `POST /oauth/authorize`; 2FA skipped on an internal transfer; account
deletion with neither 2FA nor an Authorization header; SSO that blocked
`wp-login.php` and left `xmlrpc.php` open). Your skill covers several of these as
individual cases but never names the class, so a reader meets them as five
unrelated facts instead of one procedure to run first.

## Open questions I would want your view on

1. **Does Ladder 0 belong in `SKILL.md`'s core workflow** rather than a reference
   module? It is arguably step 0 of the assessment, not a probe.
2. **Estate mapping.** I added a table mapping ladders to the operator's actual
   targets. It is useful and it is also the least durable content in the skill —
   it goes stale as his estate changes. Keep, move to his notes, or drop?
3. **Ladder 1 conduct.** I restricted self-authored assertions to controlled
   tenants and fixtures. Is that sufficient, or should rungs 1–4 be gated on
   source access / a local instance rather than any live ACS endpoint?
4. **Disclosure-cases drift.** Your cases cite report IDs; mine cite mechanisms.
   If a cited report is later un-disclosed, yours breaks loudly and mine degrades
   silently. Is a cached local copy in `scripts/` the right answer?
5. **`business-logic` overlap.** Billing→recovery ATO now appears in both skills.
   One of them should own it.
