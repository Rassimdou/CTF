# Bug Culture: password-reset poisoning

Source: [Password reset poison](https://bugculture.io/pw-reset-poison/)

## Summary

This educational post covers poisoning a reset link through request-derived host data and discusses the interaction with reset-flow logic. It is useful as a compact explanation of the attacker-controlled-origin pattern.

## Defensive takeaway

The canonical origin must be configuration data, not a request header that can be changed by the caller or by an incorrectly configured proxy.
