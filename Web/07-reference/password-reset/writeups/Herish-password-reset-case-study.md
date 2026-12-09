# Herish: password-reset logic case study

Source: [The password-reset auth-bypass case](https://herish.me/blog/authbypass-password-reset-4000-bounty/)

## Summary

This is a researcher’s educational rewrite of a private HackerOne-program case involving an account-recovery API and a reported USD 4,000 bounty. The important pattern is a logic mismatch between the recovery state represented to the client and the state enforced by the server.

## Provenance

This is not the original private report. Treat it as a secondary public case study and use the linked article for the author’s scope and caveats.
