# RF-016 — Password-reset poisoning bounty report

Source: [m8sec password-reset poisoning](https://m8sec.dev/blog/password-reset-poisoning/)

Researcher: m8sec
Target: Undisclosed bounty program
Published: 2021; updated 2025

## Finding

The researcher describes a real bounty finding where request/proxy host data influenced the absolute reset URL. The public post covers Host and forwarded-host variants and the resulting token-delivery risk.

## Provenance and limits

The target, program, bounty amount, and patch are not named. This is evidence level B: a concrete researcher case report, but not a public product advisory.

## Classification

Reset-link construction and proxy trust — taxonomy A.
