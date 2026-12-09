# RF-008 — Password-reset account takeover case study

Source: [Herish: How a researcher found a critical password-reset bug](https://herish.me/blog/authbypass-password-reset-4000-bounty/)

Researcher: Original researcher not named in the post
Published: 2025-11-04
Target: Redacted school-parent communication application
Reported result: $4,000 HackerOne bounty, according to the post

## Finding

The public rewrite describes a registration/recovery API that accepted an existing user’s email with a new password instead of enforcing the expected account-creation boundary. The result was a direct password overwrite and account takeover.

## Provenance

This is a secondary educational rewrite of a private HackerOne report. It is retained as a real-case lead, not as a substitute for the unavailable original disclosure.

## Classification

Identity-boundary and recovery logic failure — taxonomy F.
