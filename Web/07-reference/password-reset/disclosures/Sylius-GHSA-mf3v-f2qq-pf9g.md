# Sylius — GHSA-mf3v-f2qq-pf9g / CVE-2022-24743

Primary source: [Sylius GitHub advisory](https://github.com/Sylius/Sylius/security/advisories/GHSA-mf3v-f2qq-pf9g)

## Finding

In affected 1.10 and 1.11 release ranges, the reset token was not cleared after a successful reset. A previously used artifact could therefore remain reusable.

## Remediation context

The advisory lists fixes in 1.10.11 and 1.11.2. Verify the exact supported branch and follow the project’s migration guidance.

## Classification

Token lifecycle and single-use failure — taxonomy E.
