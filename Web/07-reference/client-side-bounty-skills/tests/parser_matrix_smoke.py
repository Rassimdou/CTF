#!/usr/bin/env python3
"""Check the offline parser matrix detects active and inert local outcomes."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "client-parser-zero-day" / "scripts" / "parser_matrix.py"


def run(adapter: str, folder: Path) -> list[dict]:
    adapter_path = folder / "adapter.js"
    adapter_path.write_text(adapter)
    cases_path = folder / "cases.jsonl"
    cases_path.write_text('\n'.join(json.dumps(case) for case in [
        {"id": "plain", "input": "<p>Hello</p>"},
        {"id": "active", "input": '<img src=x onerror="window.__cshProof=1">'},
    ]) + '\n')
    result = subprocess.run([
        sys.executable, str(SCRIPT), "--adapter-js", str(adapter_path),
        "--cases", str(cases_path), "--mode", "div",
        "--browser-executable", "/usr/bin/chromium", "--settle-ms", "400",
    ], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr[-1000:])
    return [json.loads(line) for line in result.stdout.splitlines()]


def main() -> int:
    try:
        with tempfile.TemporaryDirectory(prefix="csh-parser-matrix-") as folder_name:
            folder = Path(folder_name)
            identity = run("window.cshTransform = input => input;", folder)
            if identity[0]["proof_fired"] or not identity[1]["proof_fired"]:
                raise AssertionError("Identity adapter did not separate plain and active inputs")
            escaped = run(
                "window.cshTransform = input => { const n=document.createElement('div');"
                "n.textContent=input; return n.innerHTML; };", folder)
            if escaped[1]["proof_fired"] or escaped[1]["event_attributes"]:
                raise AssertionError("Escaping adapter left active markup")
        print("Parser matrix smoke test: active control fires; escaped control stays inert")
        return 0
    except (RuntimeError, AssertionError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
