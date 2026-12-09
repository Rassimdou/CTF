---
name: web-message-boundaries
description: Audit postMessage senders and receivers for reachable cross-origin DOM injection, unauthorized actions, or disclosure of sensitive message data.
---

# Web-message boundaries

Inventory `message` listeners and `postMessage` sends during a real feature flow. For each message, record sender origin and window relationship, receiver origin, `targetOrigin`, `event.origin`/`event.source` checks, data schema, and downstream effect. A string check on origin deserves review, but its bypass must be demonstrated with an origin the attacker can own. `targetOrigin: '*'` alone is a lead, not a finding.

For receivers, send a distinct harmless value from an attacker-controlled origin through a realistic iframe or popup relationship. Test whether the listener accepts it, whether authorization depends on attacker-supplied fields, and whether it reaches a sink or privileged action. An exact origin comparison should include scheme and port; substring, prefix, and naive suffix checks can accept lookalike hosts. Validate that frame restrictions, COOP, sandboxing, or popup behavior do not break the attack.

For senders, ask whether a secret is placed in message data and whether an attacker can obtain the recipient window reference or navigate a trusted window before delivery. Observe a leak only with your own test secret. Do not infer disclosure from `'*'` without showing the attacker actually receives the message.

Use DOM Invader's message interception for discovery and replay, then confirm in an unmodified browser. Read the [message payload workbench](references/payload-workbench.md) for an attacker-origin harness and multi-message sequencing; use [message proof](references/message-proof.md) for the relationship matrix. For OAuth popups and transferred ports, use [`browser-channel-hijack`](../browser-channel-hijack/SKILL.md). Sources: [MDN security guidance](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage), [PortSwigger receiver analysis](https://portswigger.net/web-security/dom-based/controlling-the-web-message-source), [PortSwigger DOM Invader message testing, updated September 2026](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/web-messages).
