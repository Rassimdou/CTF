# RF-009 — Broken reset-token binding case study

Source: [Herish: Forgot Validation](https://herish.me/blog/auth-reset-flow-broken-validation/)

Published: 2025-11-08
Target: Redacted researcher case

## Finding

The case study describes reusable or unlinkable recovery tokens that were accepted without correlating them to the intended account or transaction. User-enumeration signals and weak lifecycle controls amplified the result.

## Provenance and limits

The post explicitly omits detailed exploitation steps and summarizes a third-party responsible disclosure. It is classified as a secondary case study, not a vendor-confirmed advisory.

## Classification

Token binding, reuse, and enumeration — taxonomies D, E, and G.
