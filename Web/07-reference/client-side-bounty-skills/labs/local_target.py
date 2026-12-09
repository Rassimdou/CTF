#!/usr/bin/env python3
"""Deliberately vulnerable loopback target for practicing two client-side chains."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


PAGES = {
    "/message": b"""<!doctype html><meta charset=utf-8><h1>Message sequence lab</h1>
<p>An untrusted message can set a marker, then a second message commits it.</p>
<script>
let marker = '';
window.addEventListener('message', event => {
  if (event.data.type === 'set') marker = event.data.value;
  if (event.data.type === 'commit') {
    document.documentElement.dataset.proof = marker;
    event.source.postMessage({proof: marker}, event.origin);
  }
});
</script>""",
    "/port": b"""<!doctype html><meta charset=utf-8><h1>Transferred port lab</h1>
<p>A foreign origin can claim a port unless the strict query option is set.</p>
<button id=self>Run same-origin control</button><p id=self-result></p>
<script>
const strict = new URL(location).searchParams.has('strict');
window.addEventListener('message', event => {
  if (strict && event.origin !== location.origin) {
    document.documentElement.dataset.status = 'rejected';
    return;
  }
  if (event.data?.type !== 'handshake' || !event.ports[0]) return;
  const port = event.ports[0];
  document.documentElement.dataset.status = 'connected';
  port.onmessage = message => {
    if (message.data?.type !== 'ping' || typeof message.data.value !== 'string') return;
    document.documentElement.dataset.proof = message.data.value;
    port.postMessage({type: 'ack', value: message.data.value});
  };
  port.postMessage({type: 'ready', counter: 1n});
});
document.querySelector('#self').addEventListener('click', () => {
  const channel = new MessageChannel();
  channel.port1.onmessage = event => {
    if (event.data?.type === 'ready') channel.port1.postMessage({type: 'ping', value: 'CSH_SELF'});
    if (event.data?.type === 'ack') {
      document.documentElement.dataset.selfProof = event.data.value;
      document.querySelector('#self-result').textContent = 'Same-origin ack: ' + event.data.value;
    }
  };
  window.postMessage({type: 'handshake'}, location.origin, [channel.port2]);
});
</script>""",
    "/navigation": b"""<!doctype html><meta charset=utf-8><h1>Navigation reparse lab</h1>
<p id=first></p><p id=passed></p><p id=status></p>
<button id=unsafe>Navigate using normalized pathname</button>
<button id=safe>Navigate using validated href</button>
<script>
const raw = new URL(location).searchParams.get('next') || '/canary';
const first = new URL(raw, location.href);
const replayInput = first.pathname + first.search + first.hash;
document.querySelector('#first').textContent = 'First URL: ' + first.href;
document.querySelector('#passed').textContent = 'Replayed string: ' + replayInput;
document.querySelector('#unsafe').onclick = () => location.assign(replayInput);
document.querySelector('#safe').onclick = () => {
  if (!['http:', 'https:'].includes(first.protocol) || first.origin !== location.origin) {
    document.querySelector('#status').textContent = 'Blocked external first URL';
    return;
  }
  location.assign(first.href);
};
</script>""",
    "/cspt": b"""<!doctype html><meta charset=utf-8><h1>CSPT to DOM XSS lab</h1>
<div id=content>Loading...</div>
<script>
const id = new URL(location).searchParams.get('id') || '123';
fetch('/api/items/' + id).then(response => response.text()).then(html => {
  document.getElementById('content').innerHTML = html;
});
</script>""",
    "/api/items/123": b"<p>Normal item</p>",
    # Simulates an attacker-owned same-origin attachment reachable through CSPT.
    "/api/html": b"<img src=x onerror=\"document.documentElement.dataset.proof='CSH_7f2'\">",
    "/canary": b"""<!doctype html><meta charset=utf-8><h1>Canary propagation lab</h1>
<p id=output></p><script>
const value = new URL(location).searchParams.get('probe') || '';
if (value) {
  document.getElementById('output').textContent = value;
  fetch('/canary-api?value=' + encodeURIComponent(value));
}
</script>""",
    "/canary-api": b"ok",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        body = PAGES.get(path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Local lab: http://127.0.0.1:{server.server_port}/message, /port, /navigation, and /cspt", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
