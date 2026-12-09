#!/usr/bin/env python3
"""Check four browser distinctions against two disposable loopback origins."""

from __future__ import annotations

import sys
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "labs"))
from cross_origin_lab import start_servers  # noqa: E402


def wait_log(page, value: str) -> None:
    page.wait_for_function(
        "needle => document.querySelector('#log').textContent.includes(needle)",
        arg=value, timeout=5000,
    )


def check_host_gate(port: int) -> None:
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/", headers={"Host": "attacker.invalid"})
        if connection.getresponse().status != 421:
            raise AssertionError("Loopback lab accepted a foreign Host header")
    finally:
        connection.close()


def main() -> int:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Install Playwright to run the cross-origin smoke test", file=sys.stderr)
        return 2

    target, attacker = start_servers()
    target_origin = f"http://127.0.0.1:{target.server_port}"
    attacker_origin = f"http://127.0.0.1:{attacker.server_port}"
    try:
        check_host_gate(target.server_port)
        check_host_gate(attacker.server_port)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
            try:
                own = browser.new_context()
                setup = own.new_page()
                setup.goto(target_origin + "/login")
                page = own.new_page()
                page.goto(attacker_origin)

                page.locator("#wildcard").click()
                wait_log(page, "wildcard read blocked: TypeError")
                if not target.api_requests[-1]["has_cookie"]:
                    raise AssertionError("Wildcard request did not carry the lab cookie")

                page.locator("#reflected").click()
                wait_log(page, "reflected readable: 200 CSH_PRIVATE_RESPONSE")
                if target.api_requests[-1]["origin"] != attacker_origin:
                    raise AssertionError("Reflected request did not come from the attacker origin")

                page.locator("#action").click()
                wait_log(page, "action response blocked: TypeError")
                if target.action_count != 1:
                    raise AssertionError("Unreadable cross-origin GET did not cause its one side effect")

                page.locator("#media").click()
                wait_log(page, "media selected: /private/audio.wav")
                if attacker.fallback_count != 0 or target.media_requests[-1] is not True:
                    raise AssertionError("Authenticated media unexpectedly used the fallback")

                page.locator("#bundle").click()
                wait_log(page, "/bundle-open.js loaded: CSH_BUNDLE_VISIBLE")
                page.locator("#corp").click()
                wait_log(page, "/bundle-corp.js blocked")
                if page.evaluate("window.__labCorpProof") is not None:
                    raise AssertionError("CORP-protected script executed in attacker page")

                basic_context = browser.new_context(http_credentials={
                    "username": "lab", "password": "lab", "origin": target_origin,
                    "send": "unauthorized",
                })
                basic_setup = basic_context.new_page()
                if basic_setup.goto(target_origin + "/basic/login").status != 200:
                    raise AssertionError("Scoped Basic-auth lab setup failed")
                basic_page = basic_context.new_page()
                basic_page.goto(attacker_origin)
                basic_page.locator("#basic_reflected").click()
                wait_log(basic_page, "basic reflected readable: 200 CSH_BASIC_PRIVATE")
                if (not target.basic_requests[-1]["has_auth"] or
                        target.basic_requests[-1]["origin"] != attacker_origin):
                    raise AssertionError("Reflected Basic request lacked auth or the attacker Origin")
                basic_page.locator("#basic_wildcard").click()
                wait_log(basic_page, "basic wildcard read blocked: TypeError")
                if not target.basic_requests[-1]["has_auth"]:
                    raise AssertionError("Wildcard Basic request lacked Authorization")

                without_session = browser.new_context()
                other = without_session.new_page()
                other.goto(attacker_origin)
                other.locator("#reflected").click()
                wait_log(other, "reflected readable: 401 No lab session")
                other.locator("#media").click()
                wait_log(other, "media selected: /fallback.wav")
                if attacker.fallback_count != 1 or target.media_requests[-1] is not False:
                    raise AssertionError("Unauthenticated media did not use one fallback")

                # The ORB result is deliberately recorded, not frozen as a universal
                # expectation: browser releases can change the load/error oracle.
                orb = browser.new_context().new_page()
                orb.goto(attacker_origin)
                orb.locator("#orb_direct").click()
                wait_log(orb, "direct status signals:")
                orb.locator("#orb_worker").click()
                wait_log(orb, "worker status signals:")
                if not orb.evaluate("!!navigator.serviceWorker.controller"):
                    raise AssertionError("Attacker-origin worker did not control its probe page")
                direct = target.status_requests[:2]
                proxied = target.status_requests[2:]
                if len(direct) != 2 or len(proxied) != 2:
                    raise AssertionError("Status controls did not both reach the target")
                print("ORB observation:", orb.locator("#log").inner_text().strip().replace("\n", " | "))
                print("Fetch destinations:", direct, proxied)
            finally:
                browser.close()
        print("Cross-origin smoke test: cookie/Basic CORS, side effect, media fallback, and classic script/CORP pass")
        return 0
    except Exception as error:
        print(f"Cross-origin smoke test failed: {error}", file=sys.stderr)
        return 1
    finally:
        target.shutdown()
        attacker.shutdown()
        target.server_close()
        attacker.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
