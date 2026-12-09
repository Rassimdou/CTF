#!/usr/bin/env python3
"""Exercise the attacker proof page against a local cross-origin message fixture."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "client-side-hunt" / "scripts"))
from attacker_probe import Handler as ProbeHandler  # noqa: E402
sys.path.insert(0, str(ROOT / "labs"))
from local_target import Handler as VictimHandler  # noqa: E402


def start(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def dump_dom(url: str) -> str:
    with tempfile.TemporaryDirectory(prefix="csh-chromium-") as profile:
        result = subprocess.run([
            "chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
            "--disable-dev-shm-usage", "--disable-extensions",
            "--disable-background-networking", "--no-first-run",
            f"--user-data-dir={profile}", "--virtual-time-budget=3000",
            "--dump-dom", url,
        ], capture_output=True, text=True, timeout=20)
    if result.returncode != 0:
        raise RuntimeError(result.stderr[-1000:] or f"Chromium exit {result.returncode}")
    return result.stdout


def check_probe_page(probe: ThreadingHTTPServer, victim: ThreadingHTTPServer) -> None:
    connection = HTTPConnection("127.0.0.1", probe.server_port, timeout=3)
    try:
        connection.request("GET", "/", headers={"Host": "attacker.invalid"})
        if connection.getresponse().status != 421:
            raise AssertionError("Probe page accepted an unrelated Host header")
    finally:
        connection.close()

    from playwright.sync_api import sync_playwright

    target = f"http://127.0.0.1:{victim.server_port}/message"
    query = urlencode({
        "target": target,
        "origin": f"http://127.0.0.1:{victim.server_port}",
        "messages": json.dumps([{"type": "set", "value": "CSH_7f2"}, {"type": "commit"}]),
        "auto": "iframe",
    })
    url = f"http://127.0.0.1:{probe.server_port}/?{query}"
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
        try:
            page = browser.new_page()
            response = page.goto(url)
            if response.header_value("x-frame-options") != "DENY":
                raise AssertionError("Probe page can be framed")
            if response.header_value("content-security-policy") != "frame-ancestors 'none'":
                raise AssertionError("Probe page lacks a frame-ancestor restriction")
            if response.header_value("referrer-policy") != "no-referrer":
                raise AssertionError("Probe page may leak prefilled values in Referer")
            if page.locator("#frames iframe").count():
                raise AssertionError("Probe page auto-started a test from its URL")
            page.locator("#iframe").click()
            page.wait_for_function(
                "needle => document.querySelector('#log').textContent.includes(needle)",
                arg='"proof":"CSH_7f2"', timeout=5000,
            )
        finally:
            browser.close()


def main() -> int:
    probe = start(ProbeHandler)
    victim = start(VictimHandler)
    try:
        check_probe_page(probe, victim)
        cspt_url = f"http://127.0.0.1:{victim.server_port}/cspt?id=..%2Fhtml"
        if 'data-proof="CSH_7f2"' not in dump_dom(cspt_url):
            print("CSPT to DOM XSS proof missing from browser DOM", file=sys.stderr)
            return 1
        parser_html = (
            '<!doctype html><script>window.alert=x=>document.documentElement.dataset.proof=x</script>'
            '<ALERT(1) onfocus="attributes[0].value=localName,new onfocus" autofocus tabindex=1>'
        )
        if 'data-proof="1"' not in dump_dom('data:text/html,' + quote(parser_html)):
            print("Tag-name parser proof missing from browser DOM", file=sys.stderr)
            return 1
        url_html = (
            '<!doctype html><script>document.documentElement.dataset.path='
            'new URL("/api/items/"+decodeURIComponent("..%2Fprobe"),'
            '"https://example.test").pathname</script>'
        )
        if 'data-path="/api/probe"' not in dump_dom('data:text/html,' + quote(url_html)):
            print("Browser URL normalization proof missing", file=sys.stderr)
            return 1
        print("Browser smoke tests: click-driven message sequence, probe guards, CSPT to DOM XSS, tag parser, URL normalization pass")
        return 0
    except (AssertionError, ImportError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        return 1
    finally:
        probe.shutdown()
        victim.shutdown()
        probe.server_close()
        victim.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
