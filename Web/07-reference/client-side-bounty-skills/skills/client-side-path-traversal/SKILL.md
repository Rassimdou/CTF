---
name: client-side-path-traversal
description: Find client-built request paths influenced by attacker input and validate whether browser URL normalization redirects authenticated requests to unintended endpoints.
---

# Client-side path traversal

Find routes where path, query, hash, or stored attacker content is interpolated into `fetch`, XHR, Axios, form action, `sendBeacon`, or other client-initiated requests. Inspect the request method, body, headers, credentials, and the exact point where the URL parser normalizes dot segments. Compare source bytes, constructed string, `new URL(...)` result, and actual Network request. Encoding behavior varies by parser and framework; confirm it in the target browser instead of assuming a traversal string works.

Prove a harmless deviation first: point the request at an in-scope endpoint you control or a benign read-only path. Then ask whether the same fixed method/body/headers can reach a state-changing or sensitive endpoint. Client-side CSRF often carries credentials or anti-CSRF material through the application's own JavaScript, so a conventional cross-site form check may miss the chain ([Doyensec, 2024](https://blog.doyensec.com/2024/07/02/cspt2csrf.html); [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)).

Validate victim trigger, permission, and impact with your own accounts. Distinguish path control from arbitrary method/body control. Test redirects, CSP `connect-src`, CORS, and server authorization in the real configuration. A changed URL without an accepted request or meaningful effect is only a primitive. Use the [payload workbench](references/payload-workbench.md) to choose parser-specific probes and the [chain worksheet](references/chain.md) to evaluate a candidate. When the value controls a browser navigation destination instead of a request path, use [`client-navigation-boundaries`](../client-navigation-boundaries/SKILL.md). The [case studies](../../research/CASE_STUDIES.md) include a vendor-confirmed 2025 Grafana bug bounty finding.
