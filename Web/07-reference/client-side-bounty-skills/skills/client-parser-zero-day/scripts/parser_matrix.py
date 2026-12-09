#!/usr/bin/env python3
"""Run local string-transform candidates through isolated browser parse contexts.

The adapter is local JavaScript defining window.cshTransform(input) -> string.
No candidate or transformed HTML is printed; browser network access is disabled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


MAX_CASES = 100
MAX_INPUT = 16_384
MAX_OUTPUT = 200_000
MODES = ("div", "template", "range", "xmp", "noscript")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def load_cases(path: Path) -> list[dict[str, str]]:
    cases = []
    seen = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        if len(cases) >= MAX_CASES:
            raise ValueError(f"at most {MAX_CASES} cases per run")
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSON on line {line_number}") from error
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not isinstance(item.get("input"), str):
            raise ValueError(f"line {line_number} needs string id and input fields")
        if not item["id"] or item["id"] in seen or len(item["input"]) > MAX_INPUT:
            raise ValueError(f"duplicate/empty id or input over {MAX_INPUT} characters on line {line_number}")
        seen.add(item["id"])
        cases.append({"id": item["id"], "input": item["input"]})
    if not cases:
        raise ValueError("case file is empty")
    return cases


TRANSFORM_JS = """async input => {
  if (typeof window.cshTransform !== 'function') throw new Error('AdapterContractError');
  const output = await window.cshTransform(input);
  if (typeof output !== 'string') throw new Error('AdapterOutputTypeError');
  if (output.length > 200000) throw new Error('AdapterOutputTooLarge');
  return output;
}"""


RENDER_JS = """({output, mode}) => {
  const host = document.createElement('div');
  document.body.appendChild(host);
  if (mode === 'div') host.innerHTML = output;
  else if (mode === 'template') {
    const template = document.createElement('template');
    template.innerHTML = output;
    host.appendChild(template.content.cloneNode(true));
  } else if (mode === 'range') {
    const range = document.createRange();
    range.selectNode(host);
    host.appendChild(range.createContextualFragment(output));
  } else if (mode === 'xmp' || mode === 'noscript') {
    host.innerHTML = '<' + mode + '>' + output + '</' + mode + '>';
  } else throw new Error('UnknownMode');
}"""


OBSERVE_JS = """() => {
  const host = document.body.lastElementChild;
  const result = {event_attributes: [], script_urls: [], script_nodes: 0,
                  proof_fired: Boolean(window.__cshProof), html: host.innerHTML};
  for (const element of host.querySelectorAll('*')) {
    const tag = element.tagName.toLowerCase();
    if (tag === 'script') result.script_nodes++;
    for (const attribute of element.attributes) {
      const name = attribute.name.toLowerCase();
      if (name.startsWith('on')) result.event_attributes.push(tag + '[' + name + ']');
      if (['href', 'src', 'xlink:href', 'formaction', 'action'].includes(name) &&
          /^\\s*javascript\\s*:/i.test(attribute.value)) result.script_urls.push(tag + '[' + name + ']');
    }
  }
  return result;
}"""


def run_case(browser, adapter: str, item: dict[str, str], mode: str, settle_ms: int) -> dict:
    result = {"id": item["id"], "input_hash": digest(item["input"]), "mode": mode,
              "browser_version": browser.version}
    context = browser.new_context(offline=True, service_workers="block", accept_downloads=False)
    page = context.new_page()
    dialogs = []
    page.on("dialog", lambda dialog: (dialogs.append(dialog.type), dialog.dismiss()))
    try:
        page.add_script_tag(content=adapter)
        page.evaluate("window.__cshProof = 0")
        transformed = page.evaluate(TRANSFORM_JS, item["input"])
        proof_after_transform = page.evaluate("Boolean(window.__cshProof)")
        if len(transformed) > MAX_OUTPUT:
            raise ValueError("AdapterOutputTooLarge")
        page.evaluate(RENDER_JS, {"output": transformed, "mode": mode})
        page.wait_for_timeout(settle_ms)
        observed = page.evaluate(OBSERVE_JS)
        result.update({
            "transform_hash": digest(transformed),
            "dom_hash": digest(observed.pop("html")),
            "event_attributes": observed["event_attributes"][:20],
            "script_urls": observed["script_urls"][:20],
            "script_nodes": observed["script_nodes"],
            "proof_after_transform": proof_after_transform,
            "proof_fired": observed["proof_fired"],
            "dialogs": dialogs[:10],
        })
    except Exception as error:
        result["error"] = type(error).__name__
    finally:
        context.close()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter-js", required=True, type=Path, help="Local classic script defining window.cshTransform")
    parser.add_argument("--cases", required=True, type=Path, help="Local JSONL corpus with id and input fields")
    parser.add_argument("--mode", action="append", choices=MODES, help="Browser insertion context; repeatable")
    parser.add_argument("--browser", choices=("chromium", "firefox", "webkit"), default="chromium")
    parser.add_argument("--browser-executable", help="Optional browser executable path")
    parser.add_argument("--settle-ms", type=int, default=250)
    args = parser.parse_args()
    if not 0 <= args.settle_ms <= 5000:
        parser.error("settle-ms must be 0–5000")
    modes = list(dict.fromkeys(args.mode or ("div", "template", "range")))
    try:
        adapter = args.adapter_js.read_text(encoding="utf-8")
        cases = load_cases(args.cases)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        parser.error("Install the optional playwright package and browser engines to use this helper")
    with sync_playwright() as playwright:
        browser = getattr(playwright, args.browser).launch(executable_path=args.browser_executable, headless=True)
        try:
            for item in cases:
                for mode in modes:
                    print(json.dumps(run_case(browser, adapter, item, mode, args.settle_ms), ensure_ascii=False), flush=True)
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
