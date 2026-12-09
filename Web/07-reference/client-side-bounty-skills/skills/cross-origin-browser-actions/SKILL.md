---
name: cross-origin-browser-actions
description: Validate attacker-origin browser reads and actions through CORS, executable subresources, WebSockets, local HTTP endpoints, or framed UI.
---

# Cross-origin browser actions

Choose one branch and use a real attacker-origin page, target browser, and your own test account or local service instance as appropriate. A raw HTTP request with a forged `Origin` header is discovery evidence; the browser is the authority on whether the attack works.

## CORS response read

Select a response containing information unavailable to the attacker directly. Test from the attacker origin with the required browser credentials mode, observe the request and response, and confirm the page script can read the body. Record the **actual** `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` response headers, cookie or cached HTTP Basic authentication, preflight, and redirects. `Access-Control-Allow-Origin: *` does not authorize a credentialed response read; a configured `*` may instead be reflected into the concrete caller origin, as in [RabbitMQ's 2026 advisory](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-p3hp-v9wh-ghm7). A header pattern without readable sensitive data is not a reportable leak ([MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS), [PortSwigger](https://portswigger.net/web-security/cors/access-control-allow-origin)).

## WebSocket hijacking

Record the normal handshake and message schema. From the attacker origin, open the socket as the victim browser, check whether authentication cookies or URL tokens are needed, and whether the server accepts the foreign `Origin`. Prove receipt of your own private test message or a harmless action under the victim identity. Also inspect local `127.0.0.1` services: [Cline's Kanban disclosure](https://github.com/cline/cline/security/advisories/GHSA-5c57-rqjx-35g2) shows that a loopback socket without authentication can expose a runtime snapshot and separate action channels. A WebSocket upgrade does not prove those channels are reachable or useful. SameSite rules, tokenized URLs, server-side origin checks, and current browser local-network restrictions may block the chain ([PortSwigger](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking)).

## Executable subresources and local HTTP actions

An attacker page can request some resources even when CORS prevents `fetch()` from reading them. For a development server in scope, test a known bundle as a classic `<script>` and inspect whether its execution exposes module code or data to the attacker page. [webpack-dev-server's original disclosure](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-4v9v-hfq4-rm2v) required a predictable host, port, and bundle path; a [later bypass advisory](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-79cf-xcqc-c78w) depended on missing Fetch Metadata headers over non-HTTPS and notes a Chrome 142+ local-network restriction. Prove the current browser actually loads the bundle and exposes something the attacker page can read; do not infer it from a successful network response.

Separately, a cross-site `GET` may cause a local action without exposing its response. [webpack-dev-server's 2026 advisory](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-f5vj-f2hx-8m93) covered editor and recompile endpoints; it explicitly did not expose the opened file's contents. Use one harmless own-file or rebuild action, record the browser request and resulting local state, and classify the result as a side effect only. Confirm whether the browser permits the request to reach the local service.

## Clickjacking

Identify a consequential button or form that the victim can press. Test whether a cross-origin frame actually loads under `frame-ancestors` or `X-Frame-Options`, and whether the sensitive control can be aligned with plausible user interaction. Check whether the click opens a native confirmation, reauthentication step, or other visible gate; the effect and each required interaction belong in the proof. Demonstrate one harmless action on your own account. A frameable page without an actionable, deceptive flow is only a lead ([PortSwigger](https://portswigger.net/web-security/clickjacking)). The [Daymark local exercise](../../labs/realistic_task_board/ASSESSMENT.md) shows a framed delete control interrupted by a native confirmation.

For concrete attacker-origin probes, read the [payload workbench](references/payload-workbench.md). The [local browser exercise](../../labs/EXERCISES.md#cross-origin-reads-actions-and-signals) compares readable responses, unreadable side effects, and classic-script execution with controls. For all branches, capture the attacker page, victim trigger, browser state, and observed outcome. Use [`validate-client-finding`](../validate-client-finding/SKILL.md) before reporting.
