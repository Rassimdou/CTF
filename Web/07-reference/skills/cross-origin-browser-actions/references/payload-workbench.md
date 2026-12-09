# Cross-origin browser payload workbench

Serve these from your own origin and test against only in-scope URLs. Use your own low-privilege account and benign data. A command-line response header cannot prove browser readability.

## CORS: browser-readable response

```js
fetch('https://target.example/api/my-test-data', {credentials: 'include'})
  .then(async r => console.log(r.status, await r.text()))
  .catch(e => console.error('browser blocked read', e));
```

Confirm three things together: the sensitive endpoint returns account-specific data, the browser sends usable credentials, and attacker-origin JavaScript reads the body. Check the **response** headers, not just server configuration. For cookies, record SameSite and third-party-cookie behavior. For cached HTTP Basic credentials, record whether the browser sent the `Authorization` header; [RabbitMQ's disclosure](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-p3hp-v9wh-ghm7) depended on Basic auth and a configured wildcard that echoed the concrete origin with `Access-Control-Allow-Credentials: true`. A literal `Access-Control-Allow-Origin: *` cannot expose a credentialed response through `fetch` ([MDN CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)).

## Cross-site WebSocket hijack

```js
const ws = new WebSocket('wss://target.example/socket');
ws.onopen = () => console.log('socket opened');
ws.onmessage = e => console.log('received', e.data);
ws.onerror = e => console.log('socket error', e);
```

Check the actual handshake: `Origin`, cookies, URL token, server acceptance, and any browser block before the handshake. Then send only the smallest valid read-only subscription for your own data. For a local service, inspect any initial snapshot first, and map read and action channels separately. A successful upgrade without a private message or harmless action is a primitive, not demonstrated hijacking. [Cline's 2026 advisory](https://github.com/cline/cline/security/advisories/GHSA-5c57-rqjx-35g2) is a concrete example of an unauthenticated loopback socket; it still required a running service. The browser's cookie policy can differ between unrelated sites and sibling subdomains; test the attacker's real origin relationship ([PortSwigger CSWSH](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking)).

## Classic script and cross-site GET checks

If a **development server is in scope**, a foreign page may load its bundle as a classic script. Use a harmless, known entrypoint first:

```js
const script = document.createElement('script');
script.src = 'http://127.0.0.1:8080/known-entry.js';
script.onload = () => console.log('loaded under attacker origin');
script.onerror = () => console.log('blocked or failed');
document.head.append(script);
```

Only proceed if the browser actually loads it. Inspect whether the executed bundle exposes module functions or private values to the attacker page; the response bytes cannot be read with `fetch()` merely because the script loads. In the [webpack original](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-4v9v-hfq4-rm2v), the researcher instrumented `Array.prototype.forEach` before loading the bundle to capture webpack's module registry through a runtime hook, then serialized module functions with `Function.prototype.toString`. That is specific to the bundle's runtime shape: verify the hook exists and restore the altered prototype after a test. Capture host/port/path, `Sec-Fetch-*`, CORP, and browser version. The [follow-up](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-79cf-xcqc-c78w) shows why a header-based fix and a browser-version change need separate controls.

For a local HTTP action, use a **single** benign URL that the target's own UI would request. A cross-site image or navigation can send a `GET` even when its response body is unreadable. Compare the local service's state before and after, and run an unrelated URL as a negative control. [webpack-dev-server's editor/rebuild advisory](https://github.com/webpack/webpack-dev-server/security/advisories/GHSA-f5vj-f2hx-8m93) is a side-effect case; selecting a file path did not disclose the file.

## Clickjacking

Load the sensitive screen in a visible iframe first. Confirm it survives `frame-ancestors`/`X-Frame-Options` and that the exact actionable control is in a stable position. Only then construct a transparent overlay and demonstrate one benign action on your own account. A frameable landing page or a control requiring extra authentication is not yet a useful clickjacking chain.
