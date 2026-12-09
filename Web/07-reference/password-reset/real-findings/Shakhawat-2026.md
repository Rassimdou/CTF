# RF-012 — Password-reset OTP exposed in an HTTP response

Source: [Shakhawat H1BH 2026 write-up](https://shakhawat.me/write-ups/h1bh/h1bh2026/)

Researcher: Shakhawat
Target: Redacted H1BH target
Date: 2026

## Finding

The researcher reports that the password-reset OTP was present in an HTTP response. Combined with recovery of the target user identifier, the disclosure was presented as a critical account-takeover issue.

## Provenance and limits

This is a self-published researcher report. The public page does not provide a vendor advisory or public target name, so it is kept at evidence level B.

## Classification

Recovery-code disclosure — taxonomy B.
