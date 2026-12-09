# Destinyoo: password-reset poisoning via middleware

Source: [PortSwigger lab: poisoning via middleware](https://blog.destinyoo.com/Portswigger-Academy-Labs/Authentication-Vulnerabilities/Lab---Password-reset-poisoning-via-middleware)

## Summary

The tutorial focuses on middleware that trusts X-Forwarded-Host when generating a reset link. It complements the basic lab by emphasizing that the vulnerable trust boundary may be in middleware or proxy integration rather than in the email template itself.
