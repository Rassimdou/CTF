#!/usr/bin/env python3
"""Compare normalized-path replay with validated-href navigation in Chromium."""

from __future__ import annotations

import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "client-side-hunt" / "scripts"))
from attacker_probe import Handler as ProbeHandler  # noqa: E402
sys.path.insert(0, str(ROOT / "labs"))
from local_target import Handler as VictimHandler  # noqa: E402


def start(handler) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Install Playwright to run the navigation smoke test", file=sys.stderr)
        return 2

    attacker = start(ProbeHandler)
    victim = start(VictimHandler)
    try:
        attacker_origin = f"http://127.0.0.1:{attacker.server_port}"
        victim_origin = f"http://127.0.0.1:{victim.server_port}"
        candidate = f"/..//127.0.0.1:{attacker.server_port}/"
        route = f"{victim_origin}/navigation?{urlencode({'next': candidate})}"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
            try:
                unsafe = browser.new_page()
                unsafe.goto(route)
                unsafe.locator("#unsafe").click()
                unsafe.wait_for_url(lambda url: url.startswith(attacker_origin), timeout=5000)
                if urlsplit(unsafe.url).netloc != urlsplit(attacker_origin).netloc:
                    raise AssertionError("Normalized pathname did not cross origin")

                safe = browser.new_page()
                safe.goto(route)
                safe.locator("#safe").click()
                safe.wait_for_url(lambda url: url != route, timeout=5000)
                if urlsplit(safe.url).netloc != urlsplit(victim_origin).netloc:
                    raise AssertionError("Validated href crossed origin")

                direct = browser.new_page()
                direct_route = (f"{victim_origin}/navigation?" +
                                urlencode({"next": f"//127.0.0.1:{attacker.server_port}/"}))
                direct.goto(direct_route)
                direct.locator("#safe").click()
                direct.locator("#status").filter(has_text="Blocked external first URL").wait_for(timeout=5000)
                if direct.url != direct_route:
                    raise AssertionError("Safe branch navigated to a direct external URL")
            finally:
                browser.close()
        print("Navigation smoke test: normalized-path escape, validated href, and direct-external block pass")
        return 0
    except Exception as error:
        print(f"Navigation smoke test failed: {error}", file=sys.stderr)
        return 1
    finally:
        attacker.shutdown()
        victim.shutdown()
        attacker.server_close()
        victim.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
