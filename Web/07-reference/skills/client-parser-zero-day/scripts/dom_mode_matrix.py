#!/usr/bin/env python3
"""Compare local DOM-returning library modes and consumers in an offline browser.

The local adapter must define cshBuild(spec) -> Element and
cshSanitize(element, apiMode) -> Element|DocumentFragment. Nothing is fetched.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


MAX_CASES = 100
MAX_SPEC = 16_384
MAX_SERIALIZED = 200_000  # mirrored by the in-page guard in SNAPSHOT_JS
CONSUMERS = ("append", "serialize-reparse")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def load_cases(path: Path) -> list[dict]:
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
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                or not isinstance(item.get("spec"), dict)):
            raise ValueError(f"line {line_number} needs string id and object spec")
        if not item["id"] or item["id"] in seen or len(json.dumps(item["spec"])) > MAX_SPEC:
            raise ValueError(f"duplicate/empty id or spec over {MAX_SPEC} characters on line {line_number}")
        seen.add(item["id"])
        cases.append({"id": item["id"], "spec": item["spec"]})
    if not cases:
        raise ValueError("case file is empty")
    return cases


BUILD_JS = """async spec => {
  if (typeof window.cshBuild !== 'function') throw new Error('BuildContractError');
  const root = await window.cshBuild(spec);
  if (!root || root.nodeType !== 1) throw new Error('BuildMustReturnElement');
  document.body.appendChild(root);
  window.__cshInput = root;
}"""


SANITIZE_JS = """async mode => {
  if (typeof window.cshSanitize !== 'function') throw new Error('SanitizeContractError');
  const output = await window.cshSanitize(window.__cshInput, mode);
  if (!output || ![1, 11].includes(output.nodeType) || output.host)
    throw new Error('SanitizeMustReturnElementOrFragment');
  window.__cshOutput = output;
}"""


SNAPSHOT_JS = """() => {
  const root = window.__cshOutput;
  const seen = new Set();
  const eventAttributes = [], scriptUrls = [];
  let scriptNodes = 0, traversed = 0;
  function walk(node) {
    if (!node || seen.has(node) || traversed++ > 10000) return;
    seen.add(node);
    if (node.nodeType === 1) {
      const tag = node.tagName.toLowerCase();
      if (tag === 'script') scriptNodes++;
      for (const attr of node.attributes) {
        const name = attr.name.toLowerCase();
        if (name.startsWith('on')) eventAttributes.push(tag + '[' + name + ']');
        if (['href', 'src', 'xlink:href', 'formaction', 'action'].includes(name) &&
            /^\\s*javascript\\s*:/i.test(attr.value)) scriptUrls.push(tag + '[' + name + ']');
      }
      if (node.content) walk(node.content);
      if (node.shadowRoot) walk(node.shadowRoot);
    }
    for (const child of node.childNodes || []) walk(child);
  }
  walk(root);
  let serial;
  if (root.nodeType === 1) serial = root.outerHTML;
  else {
    const holder = document.createElement('div');
    holder.appendChild(root.cloneNode(true));
    serial = holder.innerHTML;
  }
  if (serial.length > 200000) throw new Error('SerializedOutputTooLarge');
  return {serial, node_type: root.nodeType, connected: root.isConnected,
          same_as_input: root === window.__cshInput, event_attributes: eventAttributes.slice(0, 20),
          script_urls: scriptUrls.slice(0, 20), script_nodes: scriptNodes,
          traversal_limited: traversed > 10000};
}"""


CONSUME_JS = """({consumer, serial}) => {
  const host = document.createElement('div');
  document.body.appendChild(host);
  if (consumer === 'append') host.appendChild(window.__cshOutput);
  else if (consumer === 'serialize-reparse') host.innerHTML = serial;
  else throw new Error('UnknownConsumer');
}"""


def run_case(browser, adapter: str, item: dict, api_mode: str,
             consumer: str, settle_ms: int) -> dict:
    result = {"id": item["id"], "spec_hash": digest(json.dumps(item["spec"], sort_keys=True)),
              "api_mode": api_mode, "consumer": consumer, "browser_version": browser.version}
    context = browser.new_context(offline=True, service_workers="block", accept_downloads=False)
    page = context.new_page()
    dialogs = []
    page.on("dialog", lambda dialog: (dialogs.append(dialog.type), dialog.dismiss()))
    stage = "load_adapter"
    try:
        page.add_script_tag(content=adapter)
        page.evaluate("window.__cshProof = 0")
        stage = "build_input"
        page.evaluate(BUILD_JS, item["spec"])
        # Settle at every stage, not only after the consumer. An error event
        # queued while building takes a task to fire, so reading the flag
        # immediately would blame the sanitizer or the consumer for execution
        # that the builder already caused.
        page.wait_for_timeout(settle_ms)
        proof_before_transform = page.evaluate("Boolean(window.__cshProof)")
        stage = "sanitize"
        page.evaluate(SANITIZE_JS, api_mode)
        page.wait_for_timeout(settle_ms)
        proof_after_transform = page.evaluate("Boolean(window.__cshProof)")
        stage = "snapshot_output"
        snapshot = page.evaluate(SNAPSHOT_JS)
        serial = snapshot.pop("serial")
        stage = "consume_output"
        page.evaluate(CONSUME_JS, {"consumer": consumer, "serial": serial})
        stage = "settle_and_observe"
        page.wait_for_timeout(settle_ms)
        result.update({
            "output_hash": digest(serial), "output_node_type": snapshot["node_type"],
            "output_connected": snapshot["connected"],
            "output_same_as_input": snapshot["same_as_input"],
            "event_attributes": snapshot["event_attributes"],
            "script_urls": snapshot["script_urls"], "script_nodes": snapshot["script_nodes"],
            "traversal_limited": snapshot["traversal_limited"],
            "proof_before_transform": proof_before_transform,
            "proof_after_transform": proof_after_transform,
            "proof_after_consume": page.evaluate("Boolean(window.__cshProof)"),
            "dialogs": dialogs[:10],
        })
    except Exception as error:
        result["error"] = type(error).__name__
        result["error_stage"] = stage
    finally:
        context.close()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter-js", required=True, type=Path)
    parser.add_argument("--cases", required=True, type=Path)
    parser.add_argument("--api-mode", action="append", required=True,
                        help="Adapter-defined library mode; repeatable")
    parser.add_argument("--consumer", action="append", choices=CONSUMERS,
                        help="Output consumer; repeatable (default: both)")
    parser.add_argument("--browser", choices=("chromium", "firefox", "webkit"), default="chromium")
    parser.add_argument("--browser-executable", help="Optional browser executable path")
    parser.add_argument("--settle-ms", type=int, default=250,
                        help="Wait after each of build, sanitize, and consume (default: 250)")
    args = parser.parse_args()
    if not 0 <= args.settle_ms <= 5000:
        parser.error("settle-ms must be 0–5000")
    api_modes = list(dict.fromkeys(args.api_mode))
    consumers = list(dict.fromkeys(args.consumer or CONSUMERS))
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
                for api_mode in api_modes:
                    for consumer in consumers:
                        print(json.dumps(run_case(browser, adapter, item, api_mode, consumer, args.settle_ms),
                                         ensure_ascii=False), flush=True)
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
