# AppSecBrief: Host-header attack chains

Source: [Host header injection, password reset poisoning, cache deception, and SSRF](https://appsecbrief.com/articles/host-header-injection-password-reset-poisoning-cache-deception-ssrf/)

## Summary

The article places reset poisoning in the wider family of Host-header trust failures and discusses how similar input can affect cache behavior and server-side requests. The reset-specific control remains the same: use a trusted canonical origin and validate proxy trust.
