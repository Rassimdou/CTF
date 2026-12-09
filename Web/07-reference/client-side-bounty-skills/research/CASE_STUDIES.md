# Disclosed cases and hunt lessons

These are compact interpretations of original disclosures, not claims that a similar pattern will be exploitable on a new target.

## Grafana: client path traversal to XSS (2025)

[Grafana's advisory for CVE-2025-4123](https://grafana.com/blog/grafana-security-release-high-severity-security-fix-for-cve-2025-4123/) says an April 2025 bug bounty report chained client path traversal and an open redirect to XSS; the vendor triaged it as valid. It affected particular Grafana deployments, while Grafana Cloud was not impacted. Hunt lesson: do not stop at a changed request path; examine where the request can be redirected and what the frontend does with the result. Report the deployment and CSP conditions explicitly.

## Open WebUI: two message types cross a confirmation boundary (2026)

The [vendor advisory](https://github.com/open-webui/open-webui/security/advisories/GHSA-3vv5-8xxp-4f55) documents a foreign-origin page sending one message to set prompt text and another to submit it in an authenticated victim session, bypassing a confirmation used by a different message type. Hunt lesson: model the receiver as a state machine; test permitted message sequences and the actual resulting API requests, not just one handler branch. The advisory requires an authenticated browser and a configured model.

## Named OAuth popup selection (2026 researcher disclosure)

An [original bug bounty write-up](https://lab.ctbb.show/research/can-a-predicted-window-open-target-really-be-that-impactful) describes a predictable `window.open` target selecting an attacker-prepared iframe and then redirecting that context into an OAuth callback. The researcher reports that this linked an attacker-controlled addon to the victim workspace. The program is redacted, so the public evidence is the researcher's account rather than a vendor advisory. Hunt lesson: inspect window selection and browsing-context relationships even when `postMessage` origin and source checks appear strict. Framing, COOP, `noopener`, callback binding, and timing decide whether it works.

## TinaCMS: popup and iframe trust boundary (2026)

The [vendor advisory for CVE-2026-55660](https://github.com/tinacms/tinacms/security/advisories/GHSA-g5qx-h5f3-mp2f) describes multiple message handlers lacking origin or source validation across editor, OAuth popup, and preview channels. Hunt lesson: a message's `type` field is not sender authentication. Record both the allowed window relationship and the exact origin check before claiming a cross-origin effect.

## PayPal: DOM XSS hidden by parser context and CSP (2021)

[PortSwigger's original write-up](https://portswigger.net/research/finding-dom-polyglot-xss-in-paypal-the-easy-way) traces a canary into a CSS selector-related DOM sink, tests parsing constraints, and explains why a first proof with CSP disabled was incomplete. The researchers then found a chain that worked under the real policy. Hunt lesson: parser context and live browser policy determine whether source-to-sink flow is exploitable.

## PortSwigger: a trusted script read the wrong DOM input (2021)

[PortSwigger's nonce-CSP disclosure](https://portswigger.net/research/hunting-nonce-based-csp-bypasses-with-dynamic-analysis) found a trusted script selecting an input by ID prefix, then assigning its value to a newly created script element's `src`. An earlier injected element could win the lookup and select an attacker-controlled script. Hunt lesson: when HTML injection survives, inspect trusted DOM lookups that feed permitted script loads. The policy alone does not establish a bypass; the exact lookup and victim-reachable injection do.

## Infosec Mastodon: HTML form submission despite script CSP (2022)

[The original disclosure](https://portswigger.net/research/stealing-passwords-from-infosec-mastodon-without-bypassing-csp) describes a filter transformation that allowed attacker HTML, while CSP blocked script. The researcher used an injected form, Chrome autofill behavior, and a spoofed toolbar to send credentials after a victim click; the affected deployment was patched. Hunt lesson: `form-action` is a separate control, and a realistic interaction can make HTML injection serious even when script stays blocked. Use only self-chosen fields in a new target proof. The [later PortSwigger report](https://portswigger.net/research/using-form-hijacking-to-bypass-csp) hardened a missing directive but had no HTML injection on PortSwigger's site, so it did not prove the same end-to-end exploit there.

## Fastmail: CSSOM reserialization escaped a content boundary (2026)

[PortSwigger's webmail research](https://portswigger.net/research/css-the-bomb-inside-your-inbox) reports two Fastmail CSS sanitizer bugs: browser CSSOM reads decoded escaped characters in keyframe or media text, and later serialization could turn scoped content CSS into a rule affecting trusted page UI. The paper says both findings earned bounties and were fixed. Hunt lesson: compare original CSS, sanitizer/CSSOM output, and the final parsed rule; test a specific UI effect after normal content delivery. The same paper cautions that typing into an input usually changes its `value` property rather than the attribute seen by a CSS selector.

## Doyensec: CSPT2CSRF across real applications (2024)

[Doyensec's original research](https://blog.doyensec.com/2024/07/02/cspt2csrf.html) describes authorized findings in Mattermost and Rocket.Chat and publishes a [whitepaper](https://www.doyensec.com/resources/Doyensec_CSPT2CSRF_Whitepaper.pdf). Hunt lesson: route data can steer the application's own credentialed request, but the fixed HTTP method, headers, body, and victim action determine the reachable impact. Treat each source/sink pair as a separate hypothesis.

## File upload as a stored CSPT source (2025 research)

[Doyensec's follow-up](https://blog.doyensec.com/2025/01/09/cspt-file-upload.html) demonstrates how an uploaded file can satisfy a file-type check while still supplying a JSON field used by client code in a request path. This is a technique demonstration, not a claim that every upload parser accepts the same bytes. Hunt lesson: inspect the exact validator and the client parser before trying a format-specific polyglot. The resulting path still needs a useful request sink.

## Nuxt: client navigation URL guards diverged (2026)

The [Nuxt vendor advisory GHSA-c9cv-mq2m-ppp3](https://github.com/nuxt/nuxt/security/advisories/GHSA-c9cv-mq2m-ppp3) confirms three URL-handling weaknesses. Of direct client-side interest, `navigateTo` with the `open` option reached `window.open` without the script-protocol check used by the normal path. Other branches allowed normalized or protocol-relative redirect targets. Hunt lesson: compare every wrapper branch against the same security invariant; a safe default path does not prove an option or early-return path is safe. The issues were fixed in Nuxt 3.21.7 and 4.4.7.

## Nuxt: stored island key rerouted a client request (2025)

[Nuxt's vendor advisory GHSA-p6jq-8vc4-79f6](https://github.com/nuxt/nuxt/security/advisories/GHSA-p6jq-8vc4-79f6) documents a `__nuxt_island.key` path traversal in the client-side payload reviver. It required prerendering, attacker-controlled API data during prerendering, and client navigation to the page. The vendor rated its direct impact low and stated it did not directly exfiltrate data. Hunt lesson: a confirmed primitive can still be low impact; identify a reachable consequence before presenting it as a high-value report.

## Cline Kanban: a loopback WebSocket trusted every website (2026)

[The original Cline advisory GHSA-5c57-rqjx-35g2](https://github.com/cline/cline/security/advisories/GHSA-5c57-rqjx-35g2) describes a Kanban server listening on `127.0.0.1:3484` with unauthenticated WebSocket upgrades and no `Origin` check. A foreign page could read a runtime snapshot and use separate terminal channels when a developer had Kanban running. Hunt lesson: loopback binding does not authenticate a browser page. Test each socket endpoint separately for connection, initial data, and authorized commands; a successful upgrade alone proves little. This requires the local service to be running and the browser to reach it.

## RabbitMQ: wildcard configuration echoed a credentialed origin (2026)

[RabbitMQ's advisory GHSA-p3hp-v9wh-ghm7](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-p3hp-v9wh-ghm7) says its management plugin, when explicitly configured with `cors_allow_origins = "*"`, reflected the caller's `Origin` while sending `Access-Control-Allow-Credentials: true`. The affected browser session needed cached administrator HTTP Basic credentials. Hunt lesson: inspect the **response actually sent**, not only the configured wildcard; distinguish Basic authentication from cookie SameSite checks. A browser proof must show the foreign page can make the authenticated request and read or cause the claimed effect. The wildcard setting and cached credentials are deployment conditions.

## webpack-dev-server: executable bundles crossed origin, then a fix missed HTTP (2025–2026)

[The 2025 vendor advisory GHSA-4v9v-hfq4-rm2v](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-4v9v-hfq4-rm2v) documents source exposure when a foreign page loaded a predictable local dev bundle as a classic script and intercepted webpack's module registration. [A later advisory GHSA-79cf-xcqc-c78w](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-79cf-xcqc-c78w) says a Fetch Metadata guard missed non-HTTPS requests whose `Sec-Fetch-*` headers were absent; the later fix added same-origin CORP. Hunt lesson: CORS blocking `fetch()` does not establish that executable subresources are safe to embed. Confirm the actual browser, host/port/path, request headers, runtime exposure, and response policy; the later advisory says Chrome 142+ local-network restrictions block its described path.

## webpack-dev-server: cross-site GET reached local actions (2026)

[The vendor advisory GHSA-f5vj-f2hx-8m93](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-f5vj-f2hx-8m93) reports that cross-site `GET` requests to `/webpack-dev-server/open-editor` or `/webpack-dev-server/invalidate` caused actions while the dev server was running. It specifically says opening a file in the editor did **not** return its contents to the attacker. Hunt lesson: prove a local browser-reachable side effect separately from response readability or data theft. Reproduce with a harmless file and one request; do not claim that choosing a file path also reveals the file.

## Apollo Server: query timing survived a CSRF guard (2026)

[Apollo's advisory GHSA-9q82-xgwf-vj6h](https://github.com/apollographql/apollo-server/security/advisories/GHSA-9q82-xgwf-vj6h) documents a 2025 browser spec bug that let some authenticated GraphQL `GET` queries pass without the expected preflight. Apollo says mutations remained blocked, while response timing could reveal query facts such as null fields or approximate list length. Its patch rejects `GET` requests with a non-JSON `Content-Type`. Hunt lesson: test a query's secret-dependent timing independently from a mutation's side effect; a blocked CORS response can still leave a measurable timing signal. This applies only where cookie or HTTP Basic authentication and the affected browser behavior are present.

## Angular: service worker dropped explicit request policy (2026)

[Angular's advisory GHSA-95qp-cmmw-mgqv](https://github.com/angular/angular/security/advisories/GHSA-95qp-cmmw-mgqv) says the service worker reconstructed a matched request without preserving the caller's explicit `credentials: 'omit'` or `cache: 'no-store'`. The affected journey required an active worker, a matching `assetGroups` route, a logged-in user, and a client fetch that set one of those options. Hunt lesson: compare the page's `Request` options with the actual network request and later cache behavior. A library version alone does not show a site-specific leak; prove the matching route and an observable own-account consequence.

## Bitbucket: privately shared media as an identity bit (2023 disclosure)

[A public Bitbucket report](https://bugcrowd.com/disclosures/b9f9f00c-dc40-4ae0-8c71-7043fcd3419a/responsible-disclosure-of-privacy-leakage-issue) showed how a privately shared raw file could load for one recipient and fail for others. The researchers used media-source fallback as a scriptless signal and documented browser and SameSite differences. Atlassian marked the disclosure **informational/P5, accepted business risk**. Hunt lesson: an XS-Leak needs a specific state-dependent URL, a usable cross-site cookie, and a reliable signal in the current browser. State precisely that the result identifies access to an attacker-shared resource; do not inflate it to arbitrary private-file disclosure.
