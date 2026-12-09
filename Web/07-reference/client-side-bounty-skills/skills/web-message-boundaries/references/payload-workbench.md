# Web-message payload workbench

Host this template on an origin you control. Replace the target URL and message schema with values seen in the application's actual listener. Use a harmless field or action on your own account. The cross-origin delivery is the proof: constructing `new MessageEvent(...)` in the victim console is not equivalent.

```html
<button id="run">Test message</button>
<iframe id="target" src="https://target.example/feature"></iframe>
<script>
document.querySelector('#run').onclick = () => {
  const target = document.querySelector('#target').contentWindow;
  target.postMessage({ type: 'preview', value: 'CSH_7f2' }, 'https://target.example');
};
window.addEventListener('message', e => {
  console.log('received from', e.origin, e.data);
});
</script>
```

For a receiver, breakpoint on the listener and test: exact allowed origin, an attacker-owned lookalike origin if the code uses substring/prefix/suffix matching, the expected `event.source`, and the structure of `event.data`. `targetOrigin` in the **attacker's send** controls delivery, not receiver authentication. A failed iframe load under `frame-ancestors` may still leave another popup path; verify the actual relationship before concluding.

## Sequence testing

Model each message type as a state transition: `set data`, `preview`, `confirm`, `submit`, `cancel`, `reset`. Test whether separate allowed types can recreate an operation guarded in a combined type. The [Open WebUI vendor advisory, June 2026](https://github.com/open-webui/open-webui/security/advisories/GHSA-3vv5-8xxp-4f55) documents precisely this pattern: a cross-origin input message followed by a submit message bypassed a confirmation prompt used by a combined submit type. On a new target, substitute only message types observed in that target's code; the Open WebUI names are patched product-specific examples.

For sender leaks, use an attacker page that first obtains the recipient window reference through a permitted popup or iframe relationship, then observe whether the victim sends your own test secret to it. `postMessage(secret, '*')` is not itself proof that an attacker can receive the secret; the destination reference and navigation timing are decisive.
