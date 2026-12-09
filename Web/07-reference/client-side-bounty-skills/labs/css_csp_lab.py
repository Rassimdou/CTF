#!/usr/bin/env python3
"""Disposable two-origin CSS and CSP lab using only fixed, inert markers."""

from __future__ import annotations

import argparse
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


CSS_ALLOWED = "default-src 'none'; style-src-elem 'unsafe-inline'; img-src ATTACKER"
ATTR_ALLOWED = "default-src 'none'; style-src-attr 'unsafe-inline'; img-src ATTACKER"


class LabHandler(BaseHTTPRequestHandler):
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

    def allowed_host(self) -> bool:
        return self.headers.get("Host", "").lower() == f"127.0.0.1:{self.server.server_port}"

    def log_message(self, format: str, *args: object) -> None:
        return


class TargetHandler(LabHandler):
    def do_GET(self) -> None:
        if not self.allowed_host():
            self.reply(421, b"Wrong Host", "text/plain")
            return
        url = urlsplit(self.path)
        if url.path != "/":
            self.reply(404, b"Unknown route", "text/plain")
            return
        query = parse_qs(url.query, keep_blank_values=True)
        mode = query.get("mode", ["allow"])[0]
        attacker = self.server.attacker_origin
        css = query.get("css", [""])[0]
        style = html.escape(query.get("style", [""])[0], quote=True)
        injected_html = query.get("html", [""])[0]
        policies: tuple[tuple[str, str], ...]

        if mode in ("allow", "style_block", "image_block", "multi_block", "report_only"):
            policy = CSS_ALLOWED.replace("ATTACKER", attacker)
            if mode == "style_block":
                policy = policy.replace("style-src-elem 'unsafe-inline'", "style-src-elem 'none'")
            if mode == "image_block":
                policy = policy.replace(f"img-src {attacker}", "img-src 'self'")
            policies = (("Content-Security-Policy", policy),)
            if mode == "multi_block":
                policies += (("Content-Security-Policy", "img-src 'self'"),)
            if mode == "report_only":
                policies += (("Content-Security-Policy-Report-Only", "img-src 'none'"),)
            body = (f"<!doctype html><meta charset=utf-8><title>CSS/CSP lab: {mode}</title>"
                    f"<main id=canvas><input type=hidden name=CSH_BLUE>"
                    f"<div id=probe data-csh=CSH_BLUE>Own lab marker</div></main>"
                    f"<style>{css}</style>").encode()
        elif mode in ("attr_allow", "attr_block"):
            policy = ATTR_ALLOWED.replace("ATTACKER", attacker)
            if mode == "attr_block":
                policy = policy.replace("style-src-attr 'unsafe-inline'", "style-src-attr 'none'")
            policies = (("Content-Security-Policy", policy),)
            body = (f"<!doctype html><meta charset=utf-8><title>CSS attribute lab</title>"
                    f"<div id=probe data-csh=CSH_BLUE style=\"{style}\">Own lab marker</div>").encode()
        elif mode in ("form_open", "form_block"):
            policy = "default-src 'none'"
            if mode == "form_block":
                policy += "; form-action 'none'"
            policies = (("Content-Security-Policy", policy),)
            body = (f"<!doctype html><meta charset=utf-8><title>Form CSP lab</title>"
                    f"<p>Submit only the self-chosen lab marker.</p>{injected_html}").encode()
        elif mode in ("gadget_allow", "gadget_block"):
            # Fixed nonce is intentional for this disposable lab; real nonces must be random.
            policy = "default-src 'none'; script-src 'nonce-CSH_LAB_ONLY'"
            if mode == "gadget_allow":
                policy += " 'strict-dynamic'"
            policies = (("Content-Security-Policy", policy),)
            body = ("<!doctype html><meta charset=utf-8><title>Script gadget CSP lab</title>"
                    + injected_html
                    + "<script nonce=CSH_LAB_ONLY>"
                    + "const choice=document.querySelector('[id^=ConfigUrl-]');"
                    + "if(choice){const script=document.createElement('script');"
                    + "script.src=choice.value;document.head.append(script)}"
                    + "</script>").encode()
        else:
            self.reply(404, b"Unknown mode", "text/plain")
            return

        self.reply(200, body, "text/html; charset=utf-8", policies + (
            ("Referrer-Policy", "no-referrer"),
            ("X-Content-Type-Options", "nosniff"),
        ))


class AttackerHandler(LabHandler):
    def do_GET(self) -> None:
        if not self.allowed_host():
            self.reply(421, b"Wrong Host", "text/plain")
            return
        url = urlsplit(self.path)
        if url.path == "/mark":
            with self.server.state_lock:
                self.server.markers.append(parse_qs(url.query))
            self.reply(204, b"", "text/plain")
        elif url.path == "/submit":
            with self.server.state_lock:
                self.server.submissions.append(parse_qs(url.query))
            self.reply(200, b"Own lab marker received", "text/plain")
        elif url.path == "/gadget.js":
            with self.server.state_lock:
                self.server.gadget_requests += 1
            self.reply(200, b"window.__cshGadgetProof = 'CSH_LAB_SCRIPT';", "text/javascript",
                       (("X-Content-Type-Options", "nosniff"),))
        else:
            self.reply(404, b"Unknown route", "text/plain")


def start_servers(target_port: int = 0, attacker_port: int = 0) -> tuple[ThreadingHTTPServer, ThreadingHTTPServer]:
    target = ThreadingHTTPServer(("127.0.0.1", target_port), TargetHandler)
    attacker = ThreadingHTTPServer(("127.0.0.1", attacker_port), AttackerHandler)
    target.attacker_origin = f"http://127.0.0.1:{attacker.server_port}"
    attacker.markers = []
    attacker.submissions = []
    attacker.gadget_requests = 0
    attacker.state_lock = threading.Lock()
    threading.Thread(target=target.serve_forever, daemon=True).start()
    threading.Thread(target=attacker.serve_forever, daemon=True).start()
    return target, attacker


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-port", type=int, default=8772)
    parser.add_argument("--attacker-port", type=int, default=8773)
    args = parser.parse_args()
    target, attacker = start_servers(args.target_port, args.attacker_port)
    print(f"Target: http://127.0.0.1:{target.server_port}/", flush=True)
    print(f"Marker collector: http://127.0.0.1:{attacker.server_port}/", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        target.shutdown()
        attacker.shutdown()
        target.server_close()
        attacker.server_close()


if __name__ == "__main__":
    main()
