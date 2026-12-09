# OWASP WSTG: Testing for weak password change or reset functionality

Source: [OWASP WSTG-AT-09](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/09-Testing_for_Weak_Password_Change_or_Reset_Functionalities)

## Review themes

The guide recommends reviewing every web, mobile, and API implementation; checking that reset is not weaker than normal authentication or MFA; and testing token rate limits, expiry, single use, entropy, storage, account binding, and invalidation.

It also calls out Host-header issues, referrer leakage, CSRF, user-ID manipulation, re-authentication for recovery-factor changes, session invalidation, and predictable values such as email-derived strings, GUIDs, or weak hashes.

Use the original guide for the full test cases and remediation discussion. This repository’s [testing checklist](../research/TESTING-CHECKLIST.md) turns those themes into a compact evidence form.
