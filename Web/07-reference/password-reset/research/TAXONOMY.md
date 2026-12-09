# Password-reset weakness taxonomy

## A. Reset-link construction and host trust

The application builds an absolute reset URL from an untrusted Host or forwarded-host header, allowing link poisoning or token delivery to an attacker-controlled origin.

## B. Token disclosure and reflection

The token, reset URL, recovery code, or enough response data to reconstruct it is returned in an API response, HTML, logs, analytics, referrer, autocomplete field, or another unintended channel.

## C. Token generation and entropy

Tokens are predictable, short, reused from weak identifiers, derived from time or user data, or generated with a non-cryptographic source.

## D. Token validation and binding

The server fails to bind a token to the intended account, reset transaction, purpose, or current password state; malformed or cross-account values are accepted.

## E. Token lifecycle

Tokens do not expire, are reusable, remain valid after a successful reset, survive a new reset when they should be replaced, or are invalidated with the wrong predicate/type.

## F. Recovery-flow authorization and logic

The reset endpoint accepts an unauthorized state transition, trusts a client-controlled user identifier, exposes recovery codes, permits recovery without the intended factor, or mishandles normalization and edge cases.

## G. Abuse resistance and privacy

The component enables account enumeration, reset-email flooding, brute force, timing disclosure, or other denial-of-service and privacy problems.

## H. Session and post-reset state

Existing sessions, refresh tokens, API keys, or other authenticated state remain usable after a password reset or recovery event.
