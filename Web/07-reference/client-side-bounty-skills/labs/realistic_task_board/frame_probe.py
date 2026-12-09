#!/usr/bin/env python3
"""Check local task-editor framing and whether native confirmation blocks one-click deletion."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright


APP = Path(__file__).resolve().parent


class FrontendHandler(SimpleHTTPRequestHandler):
    def do_GET(self) -> None:
        if urlsplit(self.path).path not in {"/", "/index.html", "/styles.css", "/app.js", "/favicon.svg"}:
            self.send_error(404)
            return
        super().do_GET()


def start_static_server() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), partial(FrontendHandler, directory=str(APP)))
    Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    target_server = start_static_server()
    attacker_server = start_static_server()
    target_origin = f"http://127.0.0.1:{target_server.server_port}"
    attacker_origin = f"http://127.0.0.1:{attacker_server.server_port}"
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
            try:
                context = browser.new_context(viewport={"width": 1280, "height": 800})
                target = context.new_page()
                response = target.goto(target_origin + "/")
                target.locator('[data-task-id="sample-launch-plan"] .task-open').click()
                task_url = target.url

                attacker = context.new_page()
                attacker.goto(attacker_origin + "/")
                attacker.set_content(f"""<!doctype html><meta charset=utf-8>
<style>
html,body{{margin:0;min-height:100%;font:16px sans-serif;background:#f4f1ea}}
.fake{{position:fixed;left:calc(50% - 260px);top:calc(50% - 170px);width:520px;height:340px;
box-sizing:border-box;padding:32px;background:white;border-radius:16px;box-shadow:0 10px 40px #0003}}
#decoy{{position:fixed;z-index:1;padding:12px 24px;background:#285c4d;color:white;border:0;border-radius:8px}}
#victim{{position:fixed;inset:0;width:100vw;height:100vh;border:0;opacity:.02;z-index:5}}
</style>
<section class=fake><h1>Project update</h1><p>Your task board is ready to save.</p>
<p>Click below to continue.</p><button id=decoy>Save changes</button></section>
<iframe id=victim src="{task_url}"></iframe>""")
                frame = attacker.frame_locator("#victim")
                delete = frame.get_by_role("button", name="Delete")
                delete.wait_for(state="visible")
                box = delete.bounding_box()
                if not box:
                    raise AssertionError("The framed delete button had no visible bounds")
                attacker.locator("#decoy").evaluate("""(element, box) => {
                    element.style.left = `${box.x}px`;
                    element.style.top = `${box.y}px`;
                    element.style.width = `${box.width}px`;
                    element.style.height = `${box.height}px`;
                }""", box)

                dialog_messages: list[str] = []
                attacker.on("dialog", lambda dialog: (dialog_messages.append(dialog.message), dialog.dismiss()))
                attacker.mouse.click(box["x"] + box["width"] / 2,
                                     box["y"] + box["height"] / 2)
                target_task_count = frame.locator(".task-card").count()
                if frame.get_by_text("Outline the autumn launch", exact=True).count() != 1:
                    raise AssertionError("The target task was unexpectedly removed")

                headers = response.headers if response else {}
                print("FRAME_LOADED=" + str(delete.is_visible()))
                print("X_FRAME_OPTIONS=" + headers.get("x-frame-options", "<absent>"))
                print("CSP=" + headers.get("content-security-policy", "<absent>"))
                print("CLICKED_DECOY=" + attacker.locator("#decoy").inner_text())
                print("TARGET_DELETE_CONFIRM=" + str(dialog_messages))
                print("TASK_COUNT_AFTER_DISMISSED_CONFIRM=" + str(target_task_count))
                print("RESULT=FRAMEABLE_BUT_NATIVE_CONFIRM_REQUIRED")
                return 0 if dialog_messages and target_task_count >= 1 else 1
            finally:
                browser.close()
    finally:
        for server in (target_server, attacker_server):
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
