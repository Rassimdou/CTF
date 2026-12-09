# Collection methodology

## Objective

Build a useful, auditable index of public password-reset and account-recovery security research rather than a copy of the linked pages.

## Search coverage

The research pass used combinations of:

- password reset, forgot password, account recovery, reset token, recovery code
- password reset poisoning, Host header, X-Forwarded-Host, forwarded host
- token disclosure, token reflection, token leakage, token reuse, token expiry
- password reset CVE, GHSA, HackerOne, Bugcrowd, WordPress, framework advisory
- password recovery rate limit, session invalidation, reset email privacy

Searches covered general research, vendor advisories, CVE/GHSA databases, project security pages, researcher blogs, public bounty writeups, academic papers, and training material.

## Inclusion rules

Included:

1. Publicly reachable sources with a direct URL.
2. A concrete password-reset or recovery weakness, or a closely coupled control failure.
3. Product disclosures, independent research, testing guidance, or empirical studies.
4. Duplicate records when they add a distinct primary source or a useful technical perspective.

Marked as adjacent or lower confidence:

- post-compromise database/log exposure;
- phishing or social-engineering-only recovery;
- local/industrial recovery mechanisms that do not describe a web application;
- database entries with sparse technical detail;
- secondary summaries of private bounty reports.

Excluded:

- generic password policy material with no reset/recovery relevance;
- dead or duplicate mirrors where the original was available;
- full exploit code, working credentials, or private report contents.

## Verification and normalization

- Vendor/GitHub advisories and project release notes take precedence for fixed versions.
- NVD/CVE records are retained as identifiers and cross-checks, not treated as the sole technical source when a primary advisory exists.
- Affected-version wording is preserved conservatively; “see advisory” is used where sources disagree or the public record is incomplete.
- Common failure modes are normalized into the taxonomy in [TAXONOMY.md](TAXONOMY.md).
- Collection date is 2026-08-20. Public availability and fixed-version facts can change; re-check the original page before relying on an entry.

## Limitations

Search engines do not expose every private disclosure, removed page, language variant, or unindexed report. Some CVE records have little detail, and some public blog posts are promotional or secondary. The index therefore records provenance and confidence instead of pretending that all entries have equal evidentiary weight.
