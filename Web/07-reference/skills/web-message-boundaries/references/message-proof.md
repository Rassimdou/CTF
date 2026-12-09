# Message proof

| Question | Evidence |
| --- | --- |
| Can attacker address receiver? | Working iframe `contentWindow`, popup reference, or opener relationship |
| Is message accepted? | Handler breakpoint with `event.origin`, `event.source`, and parsed `event.data` |
| Does it matter? | DOM execution, unauthorized state change, or own test secret received on attacker origin |
| Does policy allow flow? | Real frame, sandbox, COOP, CSP, and browser behavior |

Avoid fabricating `MessageEvent` in the victim console as proof of origin bypass: a constructed event does not establish an attacker-origin delivery path. Check exact origin values rather than visually similar hostnames. If a sender replies to `event.source`, test whether it pins the intended recipient and uses an exact `targetOrigin`.
