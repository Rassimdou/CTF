# Authorized testing checklist

This is a review and evidence checklist for systems you own or are explicitly authorized to test. Use a local lab or a controlled test account. Do not send reset mail to third parties or retain real recovery tokens.

## Map the flow

- Enumerate web, mobile, API, SSO, and administrative reset paths.
- Record request, response, redirect, email, HTML, and final password-change stages.
- Identify the account identifier, reset transaction identifier, token, code, and session state.
- Compare behavior for an existing account, a nonexistent account, and an unauthorized account.

## Check construction and delivery

- Confirm the reset origin comes from trusted server configuration, not request Host or forwarded headers.
- In a controlled environment, use a harmless unique marker to test whether proxy metadata changes generated links.
- Confirm HTTPS, an appropriate Referrer-Policy, and no token in third-party requests.
- Confirm reset artifacts are sent only through the intended side channel and are not returned in ordinary API/HTML responses.
- Inspect application, reverse-proxy, analytics, mail, and debug logs for complete reset URLs or codes.

## Check token properties

- Test expiry, single use, replacement after a new request, and invalidation after success.
- Test purpose and account binding with separate controlled accounts.
- Verify malformed, truncated, duplicated, whitespace-variant, and cross-flow values are rejected.
- Check that tokens are stored safely and are not derived from email, IDs, timestamps, GUIDs, or predictable state.
- Check brute-force and request-rate controls without generating harmful mail volume.

## Check state changes

- Confirm a token cannot reset a different account.
- Confirm no password change occurs before successful token validation.
- Confirm CSRF protections where browser cookies authenticate the reset action.
- Confirm existing sessions, refresh tokens, and other credentials are revoked or deliberately handled after reset.
- Confirm the reset flow does not silently bypass MFA or enroll a new recovery factor.

## Evidence to record

- product and version;
- exact endpoint and method;
- redacted request/response shape;
- controlled account and test timestamp;
- observed trust boundary or state transition;
- impact without real-account access;
- fixed version, workaround, and source URL;
- confidence: primary advisory, independent reproduction, secondary summary, or database-only.
