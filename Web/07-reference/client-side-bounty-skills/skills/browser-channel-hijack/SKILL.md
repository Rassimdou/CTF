---
name: browser-channel-hijack
description: Investigate OAuth and integration flows that use named popups, window.opener, postMessage, or transferred MessagePorts, with emphasis on cross-window identity and code binding.
---

# Browser channel hijack

Use this when an in-scope login or integration flow opens a named window, sends authentication data through `postMessage`, or transfers a `MessagePort`. Draw the actual window graph: initiating page, popup or iframe, callback page, opener, message receiver, and any port owner. Record origin, `source`, `targetOrigin`, frame policy, COOP, `noopener`, and OAuth state/PKCE binding at each edge. Do not assume an apparently strict origin check closes every window-selection problem.

First test with a harmless canary: can an attacker-owned page create a same-origin, frameable context with the exact name passed to `window.open(url, name)`? Does the application reuse that context in the tested browser, and can the attacker navigate it at a meaningful point? The [2026 original popup-hijack disclosure](https://lab.ctbb.show/research/can-a-predicted-window-open-target-really-be-that-impactful) describes this chain; the target is redacted, so treat it as a research lead rather than a vendor-confirmed universal browser behavior.

For transferred ports, identify the initial `message` event that carries `event.ports[0]`. Check who can trigger port transfer and whether later port messages are accepted without binding the port to the intended origin and flow. Test first with an application-approved status message and your own session; do not infer token disclosure merely because a port can be created. The [client-side-hunt browser proof page](../client-side-hunt/scripts/attacker_probe.py) can transfer a port with an observed bootstrap message and send a separate message through it; the [channel workbench](references/payload-workbench.md) explains the evidence threshold. [MDN channel messaging](https://developer.mozilla.org/en-US/docs/Web/API/Channel_Messaging_API/Using_channel_messaging) describes the transfer mechanics.

Read the [channel payload workbench](references/payload-workbench.md) for concrete probes and blockers. If a callback code is involved, validate state, PKCE verifier ownership, one-time use, and whether the code can be exchanged in your own test account before claiming account takeover. Use [`validate-client-finding`](../validate-client-finding/SKILL.md) for the final proof.
