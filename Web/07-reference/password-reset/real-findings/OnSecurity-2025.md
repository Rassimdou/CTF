# RF-007 — Reset token returned by the API

Source: [OnSecurity Pentest Files](https://onsecurity.io/article/pentest-files-account-takeover-via-password-reset-token-disclosure/)

Researcher: Lee, reported by OnSecurity
Target: Anonymized web-application pentest

## Finding

The password-reset API returned the reset token in plaintext to the caller instead of only delivering it through the intended side channel. OnSecurity reports that the token and a target email were sufficient for account takeover in two requests.

## Provenance

OnSecurity explicitly presents the article as an anonymized finding from a real penetration-test report. The customer and exact implementation are intentionally withheld.

## Classification

Token disclosure and account enumeration — taxonomy B.
