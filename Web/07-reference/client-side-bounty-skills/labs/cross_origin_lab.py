#!/usr/bin/env python3
"""Two loopback origins for browser read, side-effect, and signal exercises."""

from __future__ import annotations

import argparse
import io
import threading
import wave
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def silent_wav() -> bytes:
    output = io.BytesIO()
    with wave.open(output, "wb") as audio:
        audio.setnchannels(1)
        audio.setsampwidth(1)
        audio.setframerate(8000)
        audio.writeframes(bytes([128]) * 8000)
    return output.getvalue()


WAV = silent_wav()
OPEN_BUNDLE = b"window.__labOpenProof = 'CSH_BUNDLE_VISIBLE';"
CORP_BUNDLE = b"window.__labCorpProof = 'CSH_CORP_SHOULD_BLOCK';"
WORKER = b"""self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => {
  if (event.request.destination === 'script') {
    event.respondWith(fetch(event.request));
  }
});
"""


class LabHandler(BaseHTTPRequestHandler):
    def allowed_host(self) -> bool:
        return self.headers.get("Host", "").lower() == f"127.0.0.1:{self.server.server_port}"

    def reply(self, status: int, body: bytes, content_type: str,
              headers: tuple[tuple[str, str], ...] = ()) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class TargetHandler(LabHandler):
    def do_GET(self) -> None:
        if not self.allowed_host():
            self.reply(421, b"Wrong Host", "text/plain")
            return
        path = urlsplit(self.path).path
        cookies = self.headers.get("Cookie", "")
        basic_ok = self.headers.get("Authorization", "") == "Basic bGFiOmxhYg=="
        if path == "/login":
            self.reply(200, b"Own-account lab cookies set. Return to the attacker page.",
                       "text/plain", (
                           ("Set-Cookie", "lab_api=CSH_OWN; HttpOnly; SameSite=Lax; Path=/api"),
                           ("Set-Cookie", "lab_media=CSH_OWN; HttpOnly; SameSite=Lax; Path=/private"),
                       ))
        elif path == "/logout":
            self.reply(200, b"Own-account lab cookies cleared.", "text/plain", (
                ("Set-Cookie", "lab_api=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/api"),
                ("Set-Cookie", "lab_media=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/private"),
            ))
        elif path in ("/api/wildcard", "/api/reflected"):
            self.server.api_requests.append({
                "path": path, "origin": self.headers.get("Origin", ""),
                "has_cookie": "lab_api=CSH_OWN" in cookies,
            })
            allowed = "lab_api=CSH_OWN" in cookies
            origin = "*" if path.endswith("wildcard") else self.headers.get("Origin", "null")
            self.reply(200 if allowed else 401,
                       b"CSH_PRIVATE_RESPONSE" if allowed else b"No lab session",
                       "text/plain", (
                           ("Access-Control-Allow-Origin", origin),
                           ("Access-Control-Allow-Credentials", "true"),
                           ("Vary", "Origin"),
                       ))
        elif path == "/basic/login":
            headers = () if basic_ok else (("WWW-Authenticate", 'Basic realm="CSH lab"'),)
            self.reply(200 if basic_ok else 401,
                       b"Own-account Basic credentials accepted" if basic_ok else b"Basic auth required",
                       "text/plain", headers)
        elif path in ("/basic/wildcard", "/basic/reflected"):
            self.server.basic_requests.append({
                "path": path, "origin": self.headers.get("Origin", ""),
                "has_auth": basic_ok,
            })
            origin = "*" if path.endswith("wildcard") else self.headers.get("Origin", "null")
            self.reply(200 if basic_ok else 401,
                       b"CSH_BASIC_PRIVATE" if basic_ok else b"Basic auth required",
                       "text/plain", (
                           ("Access-Control-Allow-Origin", origin),
                           ("Access-Control-Allow-Credentials", "true"),
                           ("Vary", "Origin"),
                       ))
        elif path == "/action/trigger":
            with self.server.state_lock:
                self.server.action_count += 1
            self.reply(200, b"Action ran but this response has no CORS header.", "text/plain")
        elif path == "/action/state":
            self.reply(200, str(self.server.action_count).encode(), "text/plain")
        elif path == "/private/audio.wav":
            self.server.media_requests.append("lab_media=CSH_OWN" in cookies)
            if "lab_media=CSH_OWN" in cookies:
                self.reply(200, WAV, "audio/wav")
            else:
                self.reply(403, b"No lab session", "text/plain")
        elif path == "/bundle-open.js":
            self.reply(200, OPEN_BUNDLE, "text/javascript")
        elif path == "/bundle-corp.js":
            self.reply(200, CORP_BUNDLE, "text/javascript",
                       (("Cross-Origin-Resource-Policy", "same-origin"),))
        elif path in ("/status/ok", "/status/missing"):
            self.server.status_requests.append({
                "path": path, "destination": self.headers.get("Sec-Fetch-Dest", ""),
            })
            status = 200 if path.endswith("ok") else 404
            self.reply(status, b"<!doctype html><title>Inert HTML status</title>",
                       "text/html; charset=utf-8")
        else:
            self.reply(404, b"Unknown lab route", "text/plain")


class AttackerHandler(LabHandler):
    def do_GET(self) -> None:
        if not self.allowed_host():
            self.reply(421, b"Wrong Host", "text/plain")
            return
        path = urlsplit(self.path).path
        if path == "/":
            body = ATTACKER_PAGE.replace("TARGET_ORIGIN", self.server.target_origin).encode()
            self.reply(200, body, "text/html; charset=utf-8",
                       (("Referrer-Policy", "no-referrer"),))
        elif path == "/fallback.wav":
            with self.server.state_lock:
                self.server.fallback_count += 1
            self.reply(200, WAV, "audio/wav")
        elif path == "/xs-sw.js":
            self.reply(200, WORKER, "text/javascript")
        elif path == "/fallback-count":
            self.reply(200, str(self.server.fallback_count).encode(), "text/plain")
        else:
            self.reply(404, b"Unknown lab route", "text/plain")


ATTACKER_PAGE = """<!doctype html><html lang=en><meta charset=utf-8>
<title>Cross-origin browser lab</title>
<h1>Cross-origin browser lab</h1>
<p>Two ports on 127.0.0.1 demonstrate origin rules. They are the same cookie site;
this lab does not reproduce third-party cookie or Local Network Access behavior.</p>
<p><a href="TARGET_ORIGIN/login">Set own-account cookies</a> ·
<a href="TARGET_ORIGIN/logout">Clear own-account cookies</a></p>
<button id=wildcard>Credentialed fetch, wildcard origin</button>
<button id=reflected>Credentialed fetch, reflected origin</button>
<button id=basic_wildcard>HTTP Basic fetch, wildcard origin</button>
<button id=basic_reflected>HTTP Basic fetch, reflected origin</button>
<button id=action>Cross-origin GET action with unreadable response</button>
<button id=media>Private audio with fallback</button>
<button id=bundle>Load classic script</button>
<button id=corp>Load script protected by CORP</button>
<button id=orb_direct>Direct script status probes</button>
<button id=orb_worker>Worker-proxied script status probes</button>
<pre id=log aria-live=polite></pre>
<script>
const target = 'TARGET_ORIGIN';
const log = text => document.querySelector('#log').textContent += text + '\\n';
const bind = (id, fn) => document.querySelector('#' + id).onclick = () =>
  Promise.resolve().then(fn).catch(error => log(id + ' error: ' + error.message));
async function cors(kind) {
  try {
    const response = await fetch(target + '/api/' + kind, {credentials: 'include'});
    log(kind + ' readable: ' + response.status + ' ' + await response.text());
  } catch (error) { log(kind + ' read blocked: ' + error.name); }
}
bind('wildcard', () => cors('wildcard'));
bind('reflected', () => cors('reflected'));
async function basic(kind) {
  try {
    const response = await fetch(target + '/basic/' + kind, {credentials: 'include'});
    log('basic ' + kind + ' readable: ' + response.status + ' ' + await response.text());
  } catch (error) { log('basic ' + kind + ' read blocked: ' + error.name); }
}
bind('basic_wildcard', () => basic('wildcard'));
bind('basic_reflected', () => basic('reflected'));
bind('action', async () => {
  try {
    const response = await fetch(target + '/action/trigger', {cache: 'no-store'});
    log('action readable: ' + await response.text());
  } catch (error) { log('action response blocked: ' + error.name); }
});
bind('media', () => {
  const audio = document.createElement('audio');
  audio.preload = 'auto';
  const first = document.createElement('source');
  first.src = target + '/private/audio.wav';
  first.type = 'audio/wav';
  const fallback = document.createElement('source');
  fallback.src = location.origin + '/fallback.wav';
  fallback.type = 'audio/wav';
  audio.onloadedmetadata = () => log('media selected: ' + new URL(audio.currentSrc).pathname);
  audio.onerror = () => log('media failed');
  audio.append(first, fallback);
  document.body.append(audio);
  audio.load();
});
function loadBundle(path, globalName) {
  return new Promise(resolve => {
    delete window[globalName];
    const script = document.createElement('script');
    script.src = target + path;
    script.onload = () => { log(path + ' loaded: ' + String(window[globalName])); resolve(); };
    script.onerror = () => { log(path + ' blocked'); resolve(); };
    document.head.append(script);
  });
}
bind('bundle', () => loadBundle('/bundle-open.js', '__labOpenProof'));
bind('corp', () => loadBundle('/bundle-corp.js', '__labCorpProof'));
function scriptSignal(path) {
  return new Promise(resolve => {
    const script = document.createElement('script');
    script.onload = () => { script.remove(); resolve('load'); };
    script.onerror = () => { script.remove(); resolve('error'); };
    script.src = target + path;
    document.head.append(script);
  });
}
async function statusSignals(label) {
  const ok = await scriptSignal('/status/ok');
  const missing = await scriptSignal('/status/missing');
  log(label + ' status signals: 200=' + ok + ', 404=' + missing);
}
bind('orb_direct', () => statusSignals('direct'));
bind('orb_worker', async () => {
  await navigator.serviceWorker.register('/xs-sw.js');
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {
    await new Promise(resolve => navigator.serviceWorker.addEventListener(
      'controllerchange', resolve, {once: true}));
  }
  log('attacker page controlled by worker');
  await statusSignals('worker');
});
</script></html>"""


def start_servers(target_port: int = 0, attacker_port: int = 0) -> tuple[ThreadingHTTPServer, ThreadingHTTPServer]:
    target = ThreadingHTTPServer(("127.0.0.1", target_port), TargetHandler)
    target.action_count = 0
    target.api_requests = []
    target.basic_requests = []
    target.media_requests = []
    target.status_requests = []
    target.state_lock = threading.Lock()
    attacker = ThreadingHTTPServer(("127.0.0.1", attacker_port), AttackerHandler)
    attacker.target_origin = f"http://127.0.0.1:{target.server_port}"
    attacker.fallback_count = 0
    attacker.state_lock = threading.Lock()
    threading.Thread(target=target.serve_forever, daemon=True).start()
    threading.Thread(target=attacker.serve_forever, daemon=True).start()
    return target, attacker


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-port", type=int, default=8770)
    parser.add_argument("--attacker-port", type=int, default=8771)
    args = parser.parse_args()
    if not all(1 <= port <= 65535 for port in (args.target_port, args.attacker_port)):
        parser.error("ports must be between 1 and 65535")
    target, attacker = start_servers(args.target_port, args.attacker_port)
    print(f"Target: http://127.0.0.1:{target.server_port}/login", flush=True)
    print(f"Attacker: http://127.0.0.1:{attacker.server_port}/", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        target.shutdown()
        attacker.shutdown()
        target.server_close()
        attacker.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
