#!/usr/bin/env python3
"""Rank nearby client-side source/sink leads in local JavaScript and HTML files.

This is a byte-proximity index, not a taint analysis engine. It never fetches URLs.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from pathlib import Path
from typing import Iterable


PATTERNS = {
    "route_source": r"(?:location\.(?:hash|search|pathname)|URLSearchParams\s*\(|use(?:Params|SearchParams|Location|Route)\s*\(|\$page\.params|route\.(?:params|query|hash))",
    "message_source": r"(?:addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=|event\.data|event\.ports\s*\[)",
    "storage_source": r"(?:localStorage\.|sessionStorage\.|window\.name|document\.referrer)",
    "html_sink": r"(?:\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(|dangerouslySetInnerHTML|\{@html|\.srcdoc\s*=)",
    "request_sink": r"(?:\bfetch\s*\(|\baxios\s*\.|XMLHttpRequest\s*\(|\.open\s*\(\s*['\"](?:GET|POST|PUT|PATCH|DELETE)['\"]|sendBeacon\s*\()",
    "navigation_sink": r"(?:window\.open\s*\(|navigateTo\s*\(|reloadNuxtApp\s*\(|location\.(?:href|assign|replace)\s*(?:=|\())",
    "channel_sink": r"(?:postMessage\s*\(|new\s+MessageChannel\s*\(|serviceWorker\.register\s*\(|importScripts\s*\()",
    "code_sink": r"(?:\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['\"]|setInterval\s*\(\s*['\"])",
}
COMPILED = {name: re.compile(pattern) for name, pattern in PATTERNS.items()}
SOURCE_TYPES = {"route_source", "message_source", "storage_source"}
EXTENSIONS = {".js", ".mjs", ".cjs", ".html", ".htm"}


def iter_files(paths: Iterable[Path]) -> Iterable[Path]:
    for path in paths:
        if path.is_file() and path.suffix.lower() in EXTENSIONS:
            yield path
        elif path.is_dir():
            yield from (p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONS)


def script_only(text: str, path: str) -> str:
    if Path(path).suffix.lower() not in {".html", ".htm"}:
        return text
    masked = ["\n" if char == "\n" else " " for char in text]
    for match in re.finditer(r"<script\b[^>]*>(.*?)</script\s*>", text, re.I | re.S):
        start, end = match.span(1)
        masked[start:end] = text[start:end]
    return "".join(masked)


# A slash starts a regex literal only where an expression may begin. After these
# keywords it can; after an identifier, number, `)` or `]` the slash is division.
REGEX_PRECEDING_KEYWORDS = frozenset({
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
    "throw", "case", "do", "else", "yield", "await",
})


def regex_allowed(text: str, index: int) -> bool:
    """Heuristically decide whether the `/` at `index` opens a regex literal."""
    j = index - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return True
    char = text[j]
    if char in ")]":
        return False
    if char.isalnum() or char in "_$":
        start = j + 1
        while start > 0 and (text[start - 1].isalnum() or text[start - 1] in "_$"):
            start -= 1
        return text[start:j + 1] in REGEX_PRECEDING_KEYWORDS
    # `}` usually closes a block, after which an expression may begin.
    return True


def skip_regex(text: str, index: int) -> int:
    """Return the offset just past a regex literal opening at `index`.

    A character class suspends the closing delimiter, so `/["\']/` stays one
    token instead of opening a string. An unterminated literal falls back to
    treating the slash as an ordinary character.
    """
    i = index + 1
    in_class = False
    while i < len(text):
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char == "\n":
            return index + 1
        if in_class:
            if char == "]":
                in_class = False
        elif char == "[":
            in_class = True
        elif char == "/":
            i += 1
            while i < len(text) and text[i].isalpha():
                i += 1
            return i
        i += 1
    return index + 1


def block_paths(text: str, offsets: set[int]) -> dict[int, tuple[int, ...] | None]:
    """Approximate enclosing brace paths, including code in template expressions.

    This is intentionally a lexer heuristic, not a JavaScript parser. Regex
    literals, strings, templates and comments are skipped so that a quote
    inside any of them cannot desynchronize the rest of the file.
    """
    result = {}
    stack = [0]
    # A template's raw text is inert, while ${...} is code. Its outer braces
    # do not define a JavaScript block and should not hide nearby sinks.
    frames: list[tuple[str, int]] = [("code", 0)]
    i = 0
    while i < len(text):
        mode = frames[-1][0]
        if i in offsets:
            result[i] = tuple(stack) if mode in {"code", "expression"} else None
        char = text[i]
        next_char = text[i + 1] if i + 1 < len(text) else ""
        if mode == "line_comment":
            if char == "\n":
                frames.pop()
        elif mode == "block_comment":
            if char == "*" and next_char == "/":
                i += 1
                frames.pop()
        elif mode in {"'", '"'}:
            if char == "\\":
                i += 1
            elif char == mode:
                frames.pop()
        elif mode == "template":
            if char == "\\":
                i += 1
            elif char == "`":
                frames.pop()
            elif char == "$" and next_char == "{":
                frames.append(("expression", 0))
                i += 1
        elif char == "/" and next_char == "/":
            frames.append(("line_comment", 0))
            i += 1
        elif char == "/" and next_char == "*":
            frames.append(("block_comment", 0))
            i += 1
        elif char == "/" and regex_allowed(text, i):
            i = skip_regex(text, i)
            continue
        elif char in {"'", '"', "`"}:
            frames.append(("template" if char == "`" else char, 0))
        elif char == "{":
            stack.append(i + 1)
            if mode == "expression":
                frames[-1] = (mode, frames[-1][1] + 1)
        elif char == "}":
            if mode == "expression" and frames[-1][1] == 0:
                frames.pop()
            else:
                if len(stack) > 1:
                    stack.pop()
                if mode == "expression":
                    frames[-1] = (mode, frames[-1][1] - 1)
        i += 1
    return result


def scan_text(text: str, path: str, max_distance: int = 1800, max_pairs: int = 50,
              include_cross_block: bool = False) -> list[dict]:
    """Return close source/sink leads; brace scope is heuristic, never a flow proof."""
    text = script_only(text, path)
    matches = []
    for kind, pattern in COMPILED.items():
        matches.extend((m.start(), m.end(), kind) for m in pattern.finditer(text))
    matches.sort()
    paths = block_paths(text, {m[0] for m in matches})
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    sources = [m for m in matches if m[2] in SOURCE_TYPES and paths.get(m[0]) is not None]
    sinks = [m for m in matches if m[2] not in SOURCE_TYPES and paths.get(m[0]) is not None]
    sink_offsets = [m[0] for m in sinks]
    candidates = []
    for source in sources:
        left = bisect.bisect_left(sink_offsets, source[0] - max_distance)
        right = bisect.bisect_right(sink_offsets, source[0] + max_distance)
        for sink in sinks[left:right]:
            distance = abs(source[0] - sink[0])
            if distance > max_distance:
                continue
            source_path = paths.get(source[0], (0,))
            sink_path = paths.get(sink[0], (0,))
            shared = source_path == (0,) and sink_path == (0,) or bool(set(source_path[1:]) & set(sink_path[1:]))
            if not shared and not include_cross_block:
                continue
            def context(match: tuple[int, int, str]) -> str:
                start = max(0, match[0] - 65)
                end = min(len(text), match[1] + 65)
                return " ".join(text[start:end].split())[:145]

            excerpt = f"source: {context(source)} | sink: {context(sink)}"[:320]
            candidates.append({
                "file": path,
                "source": source[2],
                "sink": sink[2],
                "source_line": bisect.bisect_right(line_starts, source[0]),
                "sink_line": bisect.bisect_right(line_starts, sink[0]),
                "source_offset": source[0],
                "sink_offset": sink[0],
                "distance": distance,
                "scope": "shared" if shared else "cross-block",
                "excerpt": excerpt,
            })
    candidates.sort(key=lambda x: (x["distance"], x["source_offset"], x["sink_offset"]))
    # One nearby source/sink category pair is enough to direct manual review.
    seen = set()
    result = []
    for item in candidates:
        key = (item["file"], item["source"], item["sink"], item["source_offset"] // 500, item["sink_offset"] // 500)
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
        if len(result) >= max_pairs:
            break
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="Local JS/HTML files or directories")
    parser.add_argument("--distance", type=int, default=1800, help="Maximum source/sink byte distance (default: 1800)")
    parser.add_argument("--max-pairs", type=int, default=50, help="Maximum pairs per file (default: 50)")
    parser.add_argument("--max-file-mb", type=int, default=8, help="Skip files larger than this size (default: 8)")
    parser.add_argument("--include-cross-block", action="store_true", help="Include nearby pairs in different brace blocks (noisier)")
    args = parser.parse_args()
    if args.distance < 0 or args.max_pairs < 1 or args.max_file_mb < 1:
        parser.error("distance must be nonnegative; other limits must be positive")
    count = 0
    for path in sorted(set(iter_files(args.paths))):
        try:
            size = path.stat().st_size
            if size > args.max_file_mb * 1024 * 1024:
                # Say so on stderr: a silent skip is indistinguishable from "no leads".
                print(f"skipped {path} ({size // (1024 * 1024)} MB > --max-file-mb "
                      f"{args.max_file_mb})", file=sys.stderr)
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            print(json.dumps({"file": str(path), "read_error": str(error)}))
            continue
        for item in scan_text(text, str(path), args.distance, args.max_pairs, args.include_cross_block):
            print(json.dumps(item, ensure_ascii=False))
            count += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
