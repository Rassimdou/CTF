# Disclosure evidence and corpus use

## What was actually reviewed

The [user-supplied index](https://bug-bounty-disclosures.vercel.app/) was inspected on 2026-09-13. Its advertised API routes returned 404; its public static [catalog](https://bug-bounty-disclosures.vercel.app/data/catalog.js) was downloadable. The local JSON snapshot contains 11,338 records: HackerOne 10,019; Bugcrowd 809; Code4rena 411; Immunefi 92; Intigriti 6; YesWeHack 1.

These are catalog records, not 11,338 individually reviewed or accepted vulnerabilities. An audit record can contain many findings. An archive writeup can duplicate a platform report. Platform-associated publication does not establish which platform handled the original submission.

The curated case module identifies the reports actually read, their available evidence, and limitations. HackerOne case statuses and bodies were read from the existing local JSON cache; live pages sometimes returned a JavaScript shell or HTTP 429. Treat those as cached source evidence, not fresh live verification. Other case cards state when primary pages were inspected directly.

Coverage is uneven: the lone indexed YesWeHack entry concerns WAF bypass, so it supplies no valid ATO/business-logic precedent. Supplemental YesWeHack methodology is labeled as such. The Intigriti example is an author writeup published under Intigriti, not proof of an Intigriti triage decision. Code4rena/Immunefi cases concern contracts; transfer their invariants to web apps only when the application shares that accounting or state mechanism.

## Evidence axes

Keep acceptance and technical visibility separate:

| Axis | Values and interpretation |
| --- | --- |
| Acceptance | Resolved/accepted by platform, sponsor/judge confirmed, author-reported remediation, informational, duplicate, rejected, unknown |
| Visibility | Full report, vendor summary, researcher summary, title only, inaccessible |
| Amount | Source-confirmed amount plus currency, unverified catalog number, not disclosed |
| Applicability | Same mechanism and preconditions, analogy only, unrelated |
| Test result | Confirmed locally/live, hypothesis, inconclusive, not tested |

A resolved title-only record establishes historical acceptance but not a reproducible mechanism. A detailed informational report remains informational. A researcher calling a finding Critical does not override the platform or judge. Preserve historical status; do not imply the old target remains vulnerable.

## From a report to a useful test

1. Read the report or vendor summary; do not use a title as a PoC.
2. Extract the actor's actual starting access, object state, failed binding or transition, and proven outcome.
3. Write a short evidence-backed case card with canonical URL and status source.
4. Separately write the generalized invariant and proposed test for the current application.
5. Include a negative control and authoritative result. Preserve victim interaction, prior token access, payment, admin privileges, or special account state in the prerequisites.
6. Treat chains as separate edges requiring evidence. A verification bypass is not automatically ATO; a mutable amount is not automatically a financial loss.
7. Validate fixes against adjacent entry states, but do not assume a retest earns a separate bounty.

## Offline search helper

The bundled script is read-only, needs Python 3's standard library, and never sends requests or executes JavaScript from the catalog. It searches metadata across all six platforms; cached full-text/status enrichment currently supports HackerOne. Other platforms need primary-page review. Missing bodies or inaccessible sources stay unknown.

From this skill directory:

```bash
python3 scripts/search_disclosures.py --stats
python3 scripts/search_disclosures.py --query "email confirmation" --accepted-only
python3 scripts/search_disclosures.py --query "discount" --full-text --limit 10
python3 scripts/search_disclosures.py --platform Bugcrowd --query "takeover"
python3 scripts/search_disclosures.py --catalog /path/to/catalog.js --query "refund"
```

The default cache is `~/recon/_playbook/corpus/disclosures/`. If unavailable, use the curated cases and supply an explicit catalog only when further searching is needed. Read the returned body path only for relevant candidates. A successful search is not technical validation.

Do not infer payment probability, market competition, duplicate likelihood, or the absence of vulnerabilities from this selected public archive. Missing payout is unknown. Numeric fields may be extraction errors; one catalog entry titled “Top 3 Bugs” contains bounty 3, illustrating why source verification matters.

