# Herish: broken reset-flow validation

Source: [Authentication reset flow broken validation](https://herish.me/blog/auth-reset-flow-broken-validation/)

## Summary

The article describes a reset flow where the token was not adequately validated or bound to the intended account before the password-changing operation. The author intentionally keeps detailed exploitation out of the post.

## Review lesson

Treat every value in a reset request as attacker-controlled until the server has independently validated the token, account, purpose, expiry, and transaction state.
