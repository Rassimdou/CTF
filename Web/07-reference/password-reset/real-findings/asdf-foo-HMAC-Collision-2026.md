# RF-011 — HMAC-collision reset-token forgery

Source: [asdf.foo: Using HMAC collisions to forge password reset tokens](https://asdf.foo/2026/02/13/using-hmac-collisions-to-forge-password-reset-tokens.html)

Researcher: asdf.foo, with the report attributed to lil_endian
Published: 2026-02-13
Target: Redacted Intigriti program
Reported result: High; $2,250 bounty plus $500 bonus

## Finding

The reset token encoded user properties and an HMAC over ambiguous concatenated values. The researcher describes constructing account properties with the same concatenated HMAC input as a victim, then using reset-state and session-epoch conditions to forge a token accepted for the victim.

## Disclosure evidence

The post states that the program fixed the issue four days after triage, that no exploitation occurred before reporting, and that a video was supplied using researcher-controlled accounts.

## Classification

Ambiguous MAC input, token forgery, and state binding — taxonomies C and D.
