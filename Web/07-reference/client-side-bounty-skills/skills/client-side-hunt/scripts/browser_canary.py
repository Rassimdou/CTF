#!/usr/bin/env python3
"""Compare one baseline URL with one canary URL in fresh browser contexts.

This is a discovery aid, not a taint tracker or vulnerability proof. It does not
save response bodies, screenshots, cookies, or request payloads.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit


def origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("URLs must be absolute HTTP(S) URLs without embedded credentials")
    return parsed.scheme, parsed.hostname.lower(), parsed.port or (443 if parsed.scheme == "https" else 80)


def inert_marker(marker: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9_-]{4,80}", marker) is not None


def request_summary(url: str, method: str, marker: str, body: str | None,
                    target_hosts: set[str], blocked: bool = False,
                    navigation: bool = False) -> dict:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    return {
        "method": method,
        "host": host,
        "host_group": "target_host" if host in target_hosts else "other_host",
        "path": parsed.path[:160],
        "query_keys": sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}),
        "marker_in_url": marker in unquote(url),
        "marker_in_body": bool(body and marker in body),
        "blocked": blocked,
        "navigation": navigation,
    }


DOM_MARKER_SCRIPT = """marker => {
  const result = {text: [], attributes: [], values: []};
  const root = document.body || document.documentElement;
  if (!root) return result;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let node; (node = walker.nextNode()); ) {
    const tag = node.parentElement?.tagName?.toLowerCase() || '';
    if (!['script', 'style', 'noscript', 'template'].includes(tag) &&
        node.nodeValue?.includes(marker) && result.text.length < 12) result.text.push(tag);
  }
  for (const element of root.querySelectorAll('*')) {
    const tag = element.tagName.toLowerCase();
    for (const attribute of element.attributes) {
      if (attribute.value.includes(marker) && result.attributes.length < 12)
        result.attributes.push({tag, attribute: attribute.name});
    }
    if ('value' in element && String(element.value).includes(marker) && result.values.length < 12)
      result.values.push(tag);
  }
  return result;
}"""


def capture(browser, url: str, marker: str, target_hosts: set[str],
            researcher: str | None, storage_state: str | None,
            timeout_ms: int, settle_ms: int, allow_non_get: bool) -> dict:
    context = browser.new_context(storage_state=storage_state, service_workers="block")
    page = context.new_page()
    page_origin = origin(url)
    requests: list[dict] = []
    blocked_methods: list[str] = []
    blocked_navigations: list[str] = []
    page_errors = []
    csp_errors = []

    def route_request(route) -> None:
        request = route.request
        parsed = urlsplit(request.url)
        host = (parsed.hostname or "").lower()
        body = request.post_data
        navigation = request.is_navigation_request()
        blocked_navigation = navigation and request.frame == page.main_frame and origin(request.url) != page_origin
        blocked_method = not allow_non_get and request.method not in {"GET", "HEAD"}
        blocked = blocked_navigation or blocked_method
        if len(requests) < 500 and (host in target_hosts or marker in unquote(request.url) or body and marker in body):
            requests.append(request_summary(request.url, request.method, marker, body,
                                            target_hosts, blocked, navigation))
        if blocked_navigation:
            blocked_navigations.append(f"{host}:{parsed.port}" if parsed.port else host)
            route.abort()
            return
        if blocked_method:
            blocked_methods.append(f"{request.method} {host}")
            route.abort()
            return
        if researcher and parsed.scheme in {"http", "https"} and origin(request.url) == page_origin:
            route.continue_(headers={**request.headers, "X-HackerOne-Research": researcher})
        else:
            route.continue_()

    page.route("**/*", route_request)
    page.on("pageerror", lambda error: page_errors.append(type(error).__name__))
    page.on("console", lambda message: csp_errors.append(True)
            if message.type == "error" and "Content Security Policy" in message.text else None)
    try:
        response = None
        load_error = None
        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        except Exception as error:
            load_error = type(error).__name__
        page.wait_for_timeout(settle_ms)
        try:
            dom = page.evaluate(DOM_MARKER_SCRIPT, marker)
        except Exception:
            dom = {"text": [], "attributes": [], "values": []}
        final = urlsplit(page.url)
        return {
            "status": response.status if response else None,
            "load_error": load_error,
            "final_host": final.hostname,
            "final_path": final.path[:160],
            "dom_marker": dom,
            "requests": requests,
            "requests_truncated": len(requests) >= 500,
            "blocked_methods": blocked_methods[:20],
            "blocked_navigations": blocked_navigations[:20],
            "page_error_count": len(page_errors),
            "csp_error_count": len(csp_errors),
        }
    finally:
        context.close()


def compare(baseline: dict, probe: dict) -> dict:
    def key(request: dict) -> tuple:
        return request["method"], request["host"], request["path"], tuple(request["query_keys"])

    baseline_keys = {key(request) for request in baseline["requests"]}
    new_requests = [request for request in probe["requests"] if key(request) not in baseline_keys]
    marker_requests = [request for request in probe["requests"]
                       if request["marker_in_url"] or request["marker_in_body"]]
    new_target_client_requests = [request for request in new_requests
                                  if request["host_group"] == "target_host" and not request["navigation"]]
    marker_target_client_requests = [request for request in marker_requests
                                     if request["host_group"] == "target_host" and not request["navigation"]]
    other_host_marker_requests = [request for request in marker_requests if request["host_group"] == "other_host"]
    return {
        "baseline": {name: value for name, value in baseline.items() if name != "requests"},
        "probe": {name: value for name, value in probe.items() if name != "requests"},
        "new_request_shapes": new_requests[:30],
        "new_target_client_requests": new_target_client_requests[:30],
        "marker_target_client_requests": marker_target_client_requests[:30],
        "marker_requests": marker_requests[:30],
        "other_host_marker_requests": other_host_marker_requests[:30],
        "new_request_count": len(new_requests),
        "marker_request_count": len(marker_requests),
        "interpretation": "Other-host is not a scope judgment. Records include blocked attempts. Canary propagation alone is not a vulnerability.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, help="Unmodified page URL")
    parser.add_argument("--probe", required=True, help="Same-origin URL containing the unique marker")
    parser.add_argument("--marker", required=True, help="Unique inert marker present in the probe URL")
    parser.add_argument("--target-host", action="append", required=True, help="Exact in-scope host; repeat for API hosts")
    parser.add_argument("--researcher", help="HackerOne username for the research header on same-origin requests")
    parser.add_argument("--storage-state", type=Path, help="Own-account Playwright storage state; keep it private")
    parser.add_argument("--chromium", help="Chromium executable path; otherwise use Playwright's browser")
    parser.add_argument("--timeout-ms", type=int, default=15000)
    parser.add_argument("--settle-ms", type=int, default=800)
    parser.add_argument("--allow-non-get", action="store_true", help="Permit POST/PUT/etc to any host after reviewing the feature")
    args = parser.parse_args()
    try:
        baseline_origin = origin(args.baseline)
        if origin(args.probe) != baseline_origin:
            raise ValueError("baseline and probe must have the same origin")
        target_hosts = {host.lower() for host in args.target_host}
        if baseline_origin[1] not in target_hosts:
            raise ValueError("the page host must be listed with --target-host")
        if args.marker in unquote(args.baseline) or args.marker not in unquote(args.probe):
            raise ValueError("marker must occur in the probe URL and not the baseline URL")
        if not inert_marker(args.marker):
            raise ValueError("marker must be 4–80 ASCII letters, digits, underscores, or hyphens")
        if args.timeout_ms < 1000 or not 0 <= args.settle_ms <= 10000:
            raise ValueError("timeout-ms must be at least 1000; settle-ms must be 0–10000")
        if args.storage_state and not args.storage_state.is_file():
            raise ValueError("storage-state file does not exist")
    except ValueError as error:
        parser.error(str(error))
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        parser.error("Install the optional playwright package and a Chromium browser to use this helper")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chromium, headless=True)
        try:
            options = (args.marker, target_hosts, args.researcher,
                       str(args.storage_state) if args.storage_state else None,
                       args.timeout_ms, args.settle_ms, args.allow_non_get)
            baseline = capture(browser, args.baseline, *options)
            probe = capture(browser, args.probe, *options)
            print(json.dumps(compare(baseline, probe), ensure_ascii=False, indent=2))
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
