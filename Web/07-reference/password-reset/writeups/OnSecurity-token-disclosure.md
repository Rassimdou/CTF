# OnSecurity: password-reset token disclosure

Source: [OnSecurity pentest files](https://onsecurity.io/article/pentest-files-account-takeover-via-password-reset-token-disclosure/)

## Summary

This anonymized pentest case describes an API that returned a reset token in plaintext. Combined with a target email address, the token enabled account takeover through the normal reset flow. The response also exposed account-enumeration information.

## Review lesson

The initiating response should not contain the reset secret or complete reset URL. Return a neutral message and inspect API responses, debug modes, JSON serializers, and error paths—not only the email template.
