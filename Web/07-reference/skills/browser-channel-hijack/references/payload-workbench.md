# Browser channel payload workbench

## Named-window collision

Prerequisites: the application calls `window.open(authorizeUrl, 'KNOWN_NAME')`; an attacker can embed an in-scope page whose origin matches the opener and whose response permits framing; the browser allows the named context to be reused; the victim reaches the integration action. `noopener` or COOP may sever the relationship. The name alone is not a finding.

```html
<iframe id="candidate" name="KNOWN_NAME" src="https://target.example/frameable-benign-page"></iframe>
<button id="start">Open target</button>
<script>
document.querySelector('#start').onclick = () =>
  window.open('https://target.example/integrations');
document.querySelector('#candidate').addEventListener('load', () =>
  console.log('candidate frame loaded; inspect its request in Network'));
</script>
```

Click the target's integration button with your own account and observe whether that **existing** frame is navigated. Do not navigate a real OAuth callback or install an addon merely to prove the primitive. If the collision occurs, map whether the callback can be directed into the same context and whether its response is frameable. The original researcher combined a predictable target name with a frameable static resource and callback timing; applicability depends on the target's frame headers and browser context group ([original disclosure](https://lab.ctbb.show/research/can-a-predicted-window-open-target-really-be-that-impactful), [MDN `window.open`](https://developer.mozilla.org/en-US/docs/Web/API/Window/open)).

## Transferred MessagePort

At the bootstrap listener, inspect `event.origin`, `event.source`, `event.data`, and `event.ports`. Test whether a foreign-origin page can send a benign bootstrap message and transfer `channel.port2` to the target. The transferred port itself does not carry origin metadata on later messages, so the bootstrap's authentication and flow binding are crucial. An illustrative local probe is:

```js
const channel = new MessageChannel();
channel.port1.onmessage = e => console.log('reply', e.data);
targetWindow.postMessage({type: 'handshake', marker: 'CSH_7f2'},
                         'https://target.example', [channel.port2]);
```

Only substitute a handshake type actually observed in the application. A response on your port shows channel acceptance, not account takeover. If the port carries a code, validate the code's binding to `state`, client ID, redirect URI, and PKCE verifier using your own identity. A [2026 researcher account](https://labs.trace37.com/blog/pkce-bypass-oauth-account-takeover/) reports an OAuth chain where the attacker controlled the PKCE challenge; it is a useful hypothesis, but the target is unnamed and the claim must be independently reproduced on any new program.

When the `client-side-hunt` folder is available, run its [browser proof page](../../client-side-hunt/scripts/attacker_probe.py) from a separate origin. Enter the target URL, exact `targetOrigin`, and a bootstrap message observed in the application; select **Transfer a MessagePort with the first message**. A `received on port` entry proves the target used that channel. Send an observed, harmless follow-up through the port with a separate click. The page labels a send as an **attempt** until the target replies or its state changes. Compare with the application's own trusted-sender flow and record its actual `event.origin`, `event.source`, and flow-binding checks. A local strict-listener fixture can demonstrate why those checks matter, but it does not establish a target bug.

| Stage | Capture | Result that closes the branch |
| --- | --- | --- |
| Bootstrap | Attacker origin, window relationship, `event.data`, and whether `event.ports[0]` reaches the real listener | Framing, COOP, `targetOrigin`, or receiver checks prevent delivery or acceptance |
| Channel | Target receipt, any reply, and the exact follow-up accepted over the port | Only an attacker-created port is observed; no target response or effect is demonstrated |
| Flow binding | Session, state, nonce, or PKCE verifier that the target associates with the port | The port is bound to the intended flow and attacker input cannot select another identity |
| Effect | Own-account token, private message, or harmless state change visible to the attacker | Only a generic acknowledgment is received |

Later `MessagePort` message events do not provide a new sender-origin check. Attribute their authority to the window message that transferred the port and to any binding the application performs at that moment ([MDN `Window.postMessage`](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage), [MDN `MessagePort`](https://developer.mozilla.org/en-US/docs/Web/API/MessagePort)).
