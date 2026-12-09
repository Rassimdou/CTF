---
name: service-worker-boundaries
description: Audit service-worker registration, imported code, message handlers, request reconstruction, and cache isolation for victim-reachable client-side impact.
---

# Service-worker boundaries

Use this when an authorized application registers a service worker, serves a PWA, or routes authenticated traffic through browser-side caching. First map the deployed worker script, registration call, resolved `scriptURL`, effective scope, controlling pages, update path, and actual browser state. A worker file or cache entry by itself is not a vulnerability.

Investigate four separate boundaries: attacker input into registration or imported code; attacker-controlled messages or configuration consumed by the worker; changes to `Request` credentials, cache mode, URL, or headers as the worker reconstructs requests; and responses cached across roles, sessions, or logout. For each, write the attacker capability, victim trigger, worker transformation, and observable result. Read the [worker proof workbench](references/worker-proof.md) for the evidence matrix and controls.

Validate only in a fresh browser profile with your own accounts and ordinary application navigation. Record which page is actually controlled by the worker, the worker version and scope, the network request before and after interception, and any Cache Storage effect. Compare with a clean profile where no worker controls the page. If a claim involves persistence, prove the behavior after a normal reload or login transition without changing another user's worker registration or data. Prefer inert markers and private local reproductions before testing a live program.

Stop when the influenced URL is rejected by same-origin, script MIME, CSP, Trusted Types, or scope rules; the page is not worker-controlled; the worker ignores the input; or the only observed state is a cache entry readable solely by the same user in DevTools. Report only a demonstrated cross-boundary effect. A library advisory is a version lead until the target's worker configuration and user journey satisfy its prerequisites. Use [`validate-client-finding`](../validate-client-finding/SKILL.md) before drafting a report.
