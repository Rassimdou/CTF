# RF-006 — Improper reset-token validation

Source: [Securitum: exploiting improper password-reset token validation](https://www.securitum.com/exploiting_improper_password_reset_token_validation_.html)

Researcher: Piotr Ćwikliński
Published: 2025-04-04
Target: Redacted audited application

## Finding

The server failed to require and validate a proper reset token at the final password-changing step. A crafted token field, combined with the target account being in a recent reset state, allowed a password reset without access to the victim’s email.

## Classification

Server-side token validation and transaction binding — taxonomies D and F.
