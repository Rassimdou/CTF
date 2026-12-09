#!/usr/bin/env python3
"""Check that live-node movement and string reparsing differ locally."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "client-parser-zero-day" / "scripts" / "dom_mode_matrix.py"
ADAPTER = """window.cshBuild = spec => {
  const root = document.createElement('style');
  root.textContent = spec.text;
  return root;
};
window.cshSanitize = (root, mode) => {
  if (mode === 'neutralize') root.textContent = 'safe';
  return root;
};"""


def main() -> int:
    try:
        with tempfile.TemporaryDirectory(prefix="csh-dom-matrix-") as folder_name:
            folder = Path(folder_name)
            adapter_path = folder / "adapter.js"
            adapter_path.write_text(ADAPTER)
            cases_path = folder / "cases.jsonl"
            cases_path.write_text(json.dumps({
                "id": "rawtext-roundtrip",
                "spec": {"text": '</style><img src=x onerror="window.__cshProof=1">'},
            }) + "\n")
            result = subprocess.run([
                sys.executable, str(SCRIPT), "--adapter-js", str(adapter_path),
                "--cases", str(cases_path), "--api-mode", "identity",
                "--api-mode", "neutralize", "--browser-executable", "/usr/bin/chromium",
                "--settle-ms", "400",
            ], capture_output=True, text=True, timeout=45)
            if result.returncode:
                raise RuntimeError(result.stderr[-1000:])
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            outcomes = {(row["api_mode"], row["consumer"]): row for row in rows}
            if len(outcomes) != 4 or any("error" in row for row in rows):
                raise AssertionError(f"Incomplete matrix: {rows}")
            if outcomes[("identity", "append")]["proof_after_consume"]:
                raise AssertionError("Moving the rawtext node unexpectedly executed markup")
            if not outcomes[("identity", "serialize-reparse")]["proof_after_consume"]:
                raise AssertionError("Reparsing the rawtext serialization did not execute markup")
            if any(outcomes[("neutralize", consumer)]["proof_after_consume"]
                   for consumer in ("append", "serialize-reparse")):
                raise AssertionError("Neutralized output unexpectedly executed markup")
            if any(outcomes[("identity", consumer)]["proof_before_transform"] or
                   outcomes[("identity", consumer)]["proof_after_transform"]
                   for consumer in ("append", "serialize-reparse")):
                raise AssertionError("Proof fired before the output consumer")
        print("DOM mode matrix smoke test: node movement inert; rawtext reparse active; neutralization inert")
        return 0
    except (RuntimeError, AssertionError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
