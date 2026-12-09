# m8sec: password reset poisoning

Source: [m8sec password reset poisoning](https://m8sec.dev/blog/password-reset-poisoning/)

## Summary

The writeup explains how a reset email can be poisoned when an application builds its absolute URL from request headers. It discusses testing the ordinary Host value and common proxy-derived alternatives such as X-Forwarded-Host, X-Forwarded-Server, X-HTTP-Host-Override, and X-Host.

## Defensive takeaway

Use a canonical server-side origin, configure trusted proxy handling deliberately, and remove or reject unsupported host-override headers. Header acceptance should be tested at the application and reverse-proxy layers.

The page was posted in 2021 and updated in 2025; consult it for the author’s examples.
