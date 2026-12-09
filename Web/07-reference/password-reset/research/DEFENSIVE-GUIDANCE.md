# Defensive guidance

## Reset artifact

Generate at least 128 bits of cryptographically secure randomness. Store a hash of the artifact with the user, purpose, creation time, expiry, and used/revoked state. Compare in constant time where appropriate, expire it, make it single-use, and invalidate competing artifacts according to the product’s threat model.

## URL and transport

Build the reset URL from a configured canonical origin. Do not derive it from Host, X-Forwarded-Host, Forwarded, or ad-hoc override headers. Validate proxy trust configuration, use HTTPS, and set a restrictive Referrer-Policy such as no-referrer for pages that contain a reset artifact.

## Response and side channel

Return a uniform message and broadly uniform timing for known and unknown accounts. Deliver the artifact through a trusted side channel, do not include it in the initiating API response or page, and keep it out of application, proxy, mail, analytics, and debug logs.

## State and sessions

Validate account, purpose, expiry, and transaction state at the final password-change endpoint. Do not authenticate the user automatically after reset. Revoke sessions and refresh tokens, rotate related credentials where appropriate, and do not weaken MFA or recovery-factor requirements.

## Abuse controls

Rate-limit reset initiation, code verification, and completion independently. Use bounded retries and carefully designed anti-automation controls. Avoid account-enumeration differences in status, body, redirects, and timing. Monitor reset volume without logging the secret itself.

## Engineering controls

- centralize reset-token creation and validation;
- add tests for host/proxy header contamination;
- add property tests for expiry, reuse, account binding, and normalization;
- review every client and API surface, not only the browser UI;
- publish fixed versions and migration/workaround instructions;
- add security regression tests for each disclosure.

These controls align with the OWASP Forgot Password Cheat Sheet, the OWASP WSTG reset-testing guidance, and CWE-640.
