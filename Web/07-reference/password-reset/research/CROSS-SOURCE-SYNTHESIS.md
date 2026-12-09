# Cross-source synthesis

## Main pattern

The most repeatedly documented high-impact pattern is not weak cryptography alone. It is a mismatch between the trust boundary used to generate or deliver a reset artifact and the trust boundary used to validate it. Host-header poisoning, token reflection, missing account binding, and stale-token acceptance all turn a normal recovery flow into an account-takeover primitive.

## Recurring findings

1. Absolute reset links are frequently assembled from request metadata. Craft CMS, mailcow, Coolify, LinkAce, ZITADEL, Sub2API, PILOS, Economizzer, and couch-auth are representative disclosures.
2. Tokens leak through more than email. OnSecurity documents an API response leak; Known documents HTML reflection; OneUptime documents logging of the complete reset URL; Post SMTP documents email-log exposure.
3. Lifecycle failures are common and easy to miss in review. Sylius, Vikunja, FOSSBilling, Lunary, Fleet, Wallos, Open eClass, Shopware, Dradis, Liferay, and Flarum show different forms of reuse, expiry, or invalidation errors.
4. Reset flows must be at least as strong as ordinary login. The OWASP guidance and WSTG both treat reset as an authentication boundary, including MFA, CSRF, rate limits, side-channel privacy, and session invalidation.
5. A victim click is a meaningful but not complete mitigation. Mail scanners, browser prefetching, and automatic link processing can make a link-based attack easier to trigger; systems should still construct links from trusted configuration and invalidate artifacts correctly.
6. Several public cases are chains. A reset weakness may be paired with user enumeration, stored/reflected XSS, SQL injection, module installation, or log access. The chain should be recorded separately from the reset primitive.

## Practical design conclusion

Use a server-side, cryptographically random, single-use reset record bound to one user and one purpose. Generate the URL from a configured canonical origin, deliver only through the intended side channel, return uniform responses, apply rate limits, avoid logging secrets, require explicit token validation on every state-changing step, and revoke authenticated state after a successful reset.

See [DEFENSIVE-GUIDANCE.md](DEFENSIVE-GUIDANCE.md) and [TESTING-CHECKLIST.md](TESTING-CHECKLIST.md).
