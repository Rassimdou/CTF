# SecuringLaravel: stealing password tokens

Source: [In-depth: stealing password tokens](https://securinglaravel.com/in-depth-stealing-password-tokens/)

## Summary

This framework-focused article discusses how forwarded-host handling and reset URL construction can expose password tokens in Laravel-based applications and related infrastructure. It is useful for reviewing framework defaults together with deployment proxy configuration.

## Review lesson

Framework helpers cannot compensate for an incorrectly trusted proxy chain. Test the deployed application, proxy, and canonical-URL configuration as one system.
