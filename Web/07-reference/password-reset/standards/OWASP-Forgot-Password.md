# OWASP Forgot Password Cheat Sheet

Source: [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)

## Relevant guidance

- Use a consistent response and avoid account-enumeration differences in timing.
- Send the reset artifact through a side channel such as email; do not return it in the response.
- Generate a cryptographically random, sufficiently long, single-use, expiring token.
- Bind the token to the intended user and store it securely.
- Do not change the account until the token is validated.
- Hard-code or validate the trusted reset origin instead of using the Host header.
- Use HTTPS and a restrictive Referrer-Policy.
- Rate-limit requests and verification attempts.
- Do not automatically log the user in after reset; invalidate sessions as appropriate.
- Do not rely on security questions as the sole recovery factor.

The linked page is the authoritative version. This note is a paraphrase, collected 2026-08-20.
