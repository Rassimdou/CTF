# Coolify — GHSA-cgj8-7m5q-x5gv

Primary source: [Coolify GitHub advisory](https://github.com/coollabsio/coolify/security/advisories/GHSA-cgj8-7m5q-x5gv)

Related release: [v4.0.0-beta.471](https://github.com/coollabsio/coolify/releases/tag/v4.0.0-beta.471)

## Finding

Affected versions trusted X-Forwarded-Host through proxy configuration, and reset notifications used a request-derived URL. The advisory notes that a victim click is required and that some proxy configurations can mitigate the condition, but those are deployment details rather than a safe default.

## Remediation context

The fixed beta release moved the reset URL to server-side configuration. Follow the project advisory for configuration changes and token handling.

## Classification

Reset-link construction and proxy trust — taxonomy A.
