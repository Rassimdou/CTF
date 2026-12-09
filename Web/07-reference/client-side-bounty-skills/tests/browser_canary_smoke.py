#!/usr/bin/env python3
"""Verify the browser canary helper observes a benign local DOM/request path."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "labs"))
from local_target import Handler  # noqa: E402


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        marker = "CSH_BROWSER_8f42"
        base = f"http://127.0.0.1:{server.server_port}/canary"
        command = [
            sys.executable,
            str(ROOT / "skills" / "client-side-hunt" / "scripts" / "browser_canary.py"),
            "--baseline", base,
            "--probe", f"{base}?probe={quote(marker)}",
            "--marker", marker,
            "--target-host", "127.0.0.1",
            "--chromium", "/usr/bin/chromium",
            "--settle-ms", "500",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=35)
        if result.returncode:
            raise RuntimeError(result.stderr[-1000:])
        data = json.loads(result.stdout)
        if "p" not in data["probe"]["dom_marker"]["text"]:
            raise AssertionError("Marker did not reach visible DOM text")
        if not any(r["path"] == "/canary-api" and r["marker_in_url"]
                   for r in data["marker_requests"]):
            raise AssertionError("Marker request was not observed")
        if data["baseline"]["dom_marker"]["text"]:
            raise AssertionError("Baseline already contained the marker")
        print("Browser canary smoke test: DOM and request propagation observed")
        return 0
    except (RuntimeError, AssertionError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        return 1
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
