# RF-003 — Password-reset notification content injection

Source: [Basant Karki’s Medium report](https://medium.com/@basantkarki/the-story-of-content-injection-in-the-password-reset-email-notification-to-account-takeover-cfccee8b4a2b)

Researcher: Basant Karki, basant0x01
Reported: 2021-09-23
Target: Redacted HackerOne private program
Reported result: High severity; $1,250 bounty; resolved 2021-10-07

## Finding

A user-controlled reset-notification parameter was reflected into the password-reset email. The researcher reports that this allowed arbitrary message content and an attacker-controlled link to be placed in a genuine recovery notification, creating an account-takeover/phishing chain.

## Provenance and limits

The target is redacted and the private HackerOne report is not public. This is a concrete researcher report with a stated triage, resolution, and bounty, but the technical claims cannot be independently reproduced from the public source alone.

## Classification

Recovery-message injection and delivery trust — taxonomy A/F.
