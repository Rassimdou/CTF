#!/usr/bin/env python3
"""Locally test that attacker-created shared task text stays inert in a clean browser."""

from __future__ import annotations

import json
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright


APP = Path(__file__).resolve().parent
MARKER = "CSH_DOM_XSS"
MARKER_CODES = ",".join(str(ord(char)) for char in MARKER)
PAYLOAD = (
    '<img src=x onerror="document.documentElement.dataset.cshProof='
    f'String.fromCharCode({MARKER_CODES})">'
)


class FrontendHandler(SimpleHTTPRequestHandler):
    def do_GET(self) -> None:
        if urlsplit(self.path).path not in {"/", "/index.html", "/styles.css", "/app.js", "/favicon.svg"}:
            self.send_error(404)
            return
        super().do_GET()


def main() -> int:
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), partial(FrontendHandler, directory=str(APP)))
    try:
        Thread(target=server.serve_forever, daemon=True).start()
        origin = f"http://127.0.0.1:{server.server_port}"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
            try:
                attacker_context = browser.new_context()
                attacker_context.grant_permissions(
                    ["clipboard-read", "clipboard-write"], origin=origin)
                attacker = attacker_context.new_page()
                attacker.goto(origin + "/")
                attacker.get_by_role("button", name="New task").click()
                dialog = attacker.get_by_role("dialog")
                dialog.locator('input[name="title"]').fill(PAYLOAD)
                dialog.locator("textarea[name=description]").fill("CSH_SHARE_CONTROL")
                dialog.locator("select[name=status]").select_option(label="Done")
                dialog.get_by_role("button", name="Create task").click()
                attacker_marker = attacker.evaluate(
                    "document.documentElement.dataset.cshProof || null")

                task_card = attacker.locator("article.task-card").filter(
                    has_text="CSH_SHARE_CONTROL").last
                task_card.get_by_role("button", name="Share").click()
                share_url = attacker.evaluate("navigator.clipboard.readText()")
                if not share_url.startswith(origin + "/"):
                    raise AssertionError("Share button did not copy a same-origin URL")

                victim_context = browser.new_context()
                victim = victim_context.new_page()
                victim.goto(share_url)
                preview_text = victim.locator("body").inner_text()
                preview_marker = victim.evaluate(
                    "document.documentElement.dataset.cshProof || null")
                try:
                    victim.wait_for_function(
                        "marker => document.documentElement.dataset.cshProof === marker",
                        arg=MARKER, timeout=500)
                    preview_executed = True
                except Exception:
                    preview_executed = False

                add_button = victim.get_by_role("button", name="Add to my board")
                if not add_button.is_visible():
                    raise AssertionError("The clean browser did not show the shared task preview")
                add_button.click()
                try:
                    victim.wait_for_function(
                        "marker => document.documentElement.dataset.cshProof === marker",
                        arg=MARKER, timeout=500)
                    import_executed = True
                except Exception:
                    import_executed = False

                payload_js = json.dumps(PAYLOAD)
                imported = victim.evaluate(f"""() => {{
                    const tasks = JSON.parse(localStorage.getItem('daymark.tasks.v1') || '[]');
                    const task = tasks.find(item => item.description === 'CSH_SHARE_CONTROL');
                    const card = task && document.querySelector(`[data-task-id="${{task.id}}"]`);
                    return {{
                        found: !!task,
                        titleMatches: !!task && task.title === {payload_js},
                        cardTitleMatches: !!card && card.querySelector('.task-title')?.textContent === {payload_js},
                        injectedImages: card?.querySelectorAll('img').length || 0,
                        dialogClosed: !document.querySelector('#taskDialog').open
                    }};
                }}""")
                marker = victim.evaluate("document.documentElement.dataset.cshProof || null")

                print("RESULT=" + ("DOM_XSS_CONFIRMED" if marker == MARKER else "NO_EXECUTION"))
                print("ATTACKER_CONTEXT_MARKER=" + str(attacker_marker))
                print("VICTIM_PREVIEW_MARKER=" + str(preview_marker))
                print("PREVIEW_SHOWS_SHARED_DESCRIPTION=" + str("CSH_SHARE_CONTROL" in preview_text))
                print("PREVIEW_EXECUTED=" + str(preview_executed))
                print("IMPORT_EXECUTED=" + str(import_executed))
                print("IMPORTED_TASK=" + str(imported))
                print("BROWSER=" + browser.version)
                print("SHARE_LINK_IS_SAME_ORIGIN=" + str(share_url.startswith(origin + "/")))
                print("SHARE_LINK_KEEPS_FRAGMENT=" + str("#task=" in share_url))
                return 1 if marker == MARKER or not imported["cardTitleMatches"] else 0
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
