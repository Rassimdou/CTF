#!/usr/bin/env python3
"""Exercise a transferred MessagePort and an origin-bound rejection in Chromium."""

from __future__ import annotations

import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "client-side-hunt" / "scripts"))
from attacker_probe import Handler as ProbeHandler  # noqa: E402
sys.path.insert(0, str(ROOT / "labs"))
from local_target import Handler as VictimHandler  # noqa: E402


def start(handler) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def configure(page, probe_url: str, target_url: str, target_origin: str) -> None:
    page.goto(probe_url)
    page.locator("#target").fill(target_url)
    page.locator("#origin").fill(target_origin)
    page.locator("#messages").fill('[{"type":"handshake"}]')
    page.locator("#port_message").fill('{"type":"ping","value":"CSH_PORT_42"}')
    page.locator("#transfer_port").check()
    page.locator("#iframe").click()


def main() -> int:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Install Playwright to run the MessagePort smoke test", file=sys.stderr)
        return 2

    probe = start(ProbeHandler)
    victim = start(VictimHandler)
    try:
        probe_url = f"http://127.0.0.1:{probe.server_port}/"
        victim_origin = f"http://127.0.0.1:{victim.server_port}"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
            try:
                accepted = browser.new_page()
                configure(accepted, probe_url, f"{victim_origin}/port", victim_origin)
                accepted.frame_locator("#frames iframe").locator("html[data-status='connected']").wait_for(timeout=5000)
                accepted.wait_for_function(
                    "needle => document.querySelector('#log').textContent.includes(needle)",
                    arg='"type":"ready"', timeout=5000)
                if '"counter":"1n"' not in accepted.locator("#log").inner_text():
                    raise AssertionError("Structured-clone BigInt reply was not logged")
                accepted.locator("#send_port").click()
                accepted.frame_locator("#frames iframe").locator("html[data-proof='CSH_PORT_42']").wait_for(timeout=5000)
                accepted.wait_for_function(
                    "needle => document.querySelector('#log').textContent.includes(needle)",
                    arg='"type":"ack"', timeout=5000)

                rejected = browser.new_page()
                configure(rejected, probe_url, f"{victim_origin}/port?strict", victim_origin)
                rejected.frame_locator("#frames iframe").locator("html[data-status='rejected']").wait_for(timeout=5000)
                rejected.locator("#send_port").click()
                rejected.wait_for_timeout(400)
                if "received on port" in rejected.locator("#log").inner_text():
                    raise AssertionError("Origin-bound fixture replied on the transferred port")
                rejected.frame_locator("#frames iframe").locator("#self").click()
                rejected.frame_locator("#frames iframe").locator("html[data-self-proof='CSH_SELF']").wait_for(timeout=5000)
            finally:
                browser.close()
        print("MessagePort smoke test: foreign-origin exchange, rejection, and same-origin control pass")
        return 0
    except Exception as error:
        print(f"MessagePort smoke test failed: {error}", file=sys.stderr)
        return 1
    finally:
        probe.shutdown()
        victim.shutdown()
        probe.server_close()
        victim.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
