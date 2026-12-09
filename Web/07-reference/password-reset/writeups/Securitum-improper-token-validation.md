# Securitum: improper password-reset token validation

Source: [Securitum case study](https://www.securitum.com/exploiting_improper_password_reset_token_validation_.html)

## Summary

Piotr Ćwikliński describes a reset endpoint that accepted a malformed token value under a particular state: the target account had recently initiated a reset, but the attacker did not need access to the victim’s email. The missing server-side validation enabled an account-takeover path.

## Review lesson

A reset request existing in the database is not proof that the presented token is valid. Validate the complete artifact, bind it to the intended account and purpose, and reject malformed or partially supplied values at the final state-changing endpoint.
