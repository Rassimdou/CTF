#!/usr/bin/env python3
"""List route-relevant JavaScript assets from saved HTML without fetching them."""

from __future__ import annotations

import argparse
import json
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit


JAVASCRIPT_TYPES = {
    "application/ecmascript", "application/javascript", "application/x-ecmascript",
    "application/x-javascript", "text/ecmascript", "text/javascript",
    "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript",
} | {f"text/javascript1.{minor}" for minor in range(6)}
FETCHABLE_SCRIPT_TYPES = JAVASCRIPT_TYPES | {"", "module"}


class AssetParser(HTMLParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = page_url
        self.has_base = False
        self.inert_stack: list[str] = []
        self.references: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]) -> None:
        if tag in {"template", "noscript"}:
            self.inert_stack.append(tag)
            return
        if self.inert_stack:
            return
        attrs = {}
        for name, value in attributes:
            attrs.setdefault(name.lower(), value)
        if tag == "base" and not self.has_base and attrs.get("href") is not None:
            self.base_url = urljoin(self.base_url, attrs["href"])
            self.has_base = True
        elif tag == "script" and attrs.get("src"):
            script_type = (attrs.get("type") or "").strip(" \t\n\f\r").lower()
            if script_type in FETCHABLE_SCRIPT_TYPES:
                self.references.append(("script", attrs["src"], self.base_url))
        elif tag == "link" and attrs.get("href"):
            rel = set((attrs.get("rel") or "").lower().split())
            if "modulepreload" in rel or ("preload" in rel and (attrs.get("as") or "").lower() == "script"):
                self.references.append(("preload", attrs["href"], self.base_url))

    def handle_endtag(self, tag: str) -> None:
        if self.inert_stack and tag == self.inert_stack[-1]:
            self.inert_stack.pop()


def inventory_html(html: str, page_url: str, allowed_hosts: set[str],
                   include_external: bool = False, max_assets: int = 200) -> list[dict]:
    page = urlsplit(page_url)
    if page.scheme not in {"http", "https"} or not page.hostname or page.username or page.password:
        raise ValueError("page_url must be an absolute HTTP(S) URL without credentials")
    parser = AssetParser(page_url)
    parser.feed(html)
    allowed = {host.lower() for host in allowed_hosts} | {page.hostname.lower()}
    results = []
    seen = set()
    for kind, reference, base_url in parser.references:
        url = urljoin(base_url, reference)
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            continue
        # Fragments do not change the requested asset; discard them for deduplication.
        url = parsed._replace(fragment="").geturl()
        if url in seen:
            continue
        seen.add(url)
        host = parsed.hostname.lower()
        is_allowed = host in allowed
        if not is_allowed and not include_external:
            continue
        same_origin = (
            parsed.scheme == page.scheme and host == page.hostname.lower() and
            (parsed.port or (443 if parsed.scheme == "https" else 80)) ==
            (page.port or (443 if page.scheme == "https" else 80))
        )
        results.append({
            "url": url,
            "host": host,
            "kind": kind,
            "allowed_host": is_allowed,
            "same_origin": same_origin,
        })
        if len(results) >= max_assets:
            break
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("html", type=Path, help="Previously saved HTML file")
    parser.add_argument("--page-url", required=True, help="URL where the HTML was obtained")
    parser.add_argument("--allowed-host", action="append", default=[], help="Additional exact host to include (repeatable)")
    parser.add_argument("--include-external", action="store_true", help="Show scripts on undeclared hosts too; never fetches them")
    parser.add_argument("--max-assets", type=int, default=200)
    args = parser.parse_args()
    if args.max_assets < 1:
        parser.error("max-assets must be positive")
    try:
        html = args.html.read_text(encoding="utf-8", errors="replace")
        assets = inventory_html(html, args.page_url, set(args.allowed_host), args.include_external, args.max_assets)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    for asset in assets:
        print(json.dumps(asset, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
