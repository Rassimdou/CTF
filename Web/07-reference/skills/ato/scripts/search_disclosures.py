#!/usr/bin/env python3
"""Search a disclosure catalog offline; never execute catalog JavaScript or report content."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

DEFAULT_CORPUS = Path.home() / "recon/_playbook/corpus/disclosures"

def read_catalog(path):
    raw = path.read_bytes()
    content = raw.decode("utf-8-sig").strip()
    if content.startswith("window.DISCLOSURE_REPORTS"):
        match = re.fullmatch(r"window\.DISCLOSURE_REPORTS\s*=\s*(\[.*\])\s*;?", content, re.S)
        if not match:
            raise ValueError("Unsupported catalog wrapper; JavaScript is never executed")
        content = match.group(1)
    rows = json.loads(content)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Catalog must be an array of record objects")
    return rows, hashlib.sha256(raw).hexdigest()

def body_index(folder):
    result = {}
    if folder.is_dir():
        for path in sorted(folder.glob("*.json")):
            match = re.fullmatch(r"(?:rep|ato|oauth)_(\d+)\.json", path.name)
            if match:
                result.setdefault(match.group(1), []).append(path)
    return result

def body_evidence(row, index):
    match = re.fullmatch(r"https://(?:www\.)?hackerone\.com/reports/(\d+)/?", str(row.get("url", "")))
    if not match:
        return {}, None
    best, best_path, best_score = {}, None, -1
    for path in index.get(match.group(1), []):
        try:
            body = json.loads(path.read_text())
        except (OSError, ValueError):
            print(f"Warning: unreadable body {path.name}", file=sys.stderr)
            continue
        if not isinstance(body, dict) or str(body.get("id")) != match.group(1):
            continue
        summaries = [s for s in body.get("summaries", []) if isinstance(s, dict) and s.get("content")]
        score = 2 * bool(body.get("vulnerability_information")) + bool(summaries)
        if score > best_score:
            best, best_path, best_score = body, str(path), score
    return best, best_path

def classify(body):
    if not body:
        return "unknown", "catalog-only"
    status = str(body.get("substate") or body.get("state") or "unknown").lower()
    if body.get("vulnerability_information"):
        visibility = "report-body"
    elif any(s.get("content") and s.get("category") == "team" for s in body.get("summaries", []) if isinstance(s, dict)):
        visibility = "team-summary"
    elif any(s.get("content") for s in body.get("summaries", []) if isinstance(s, dict)):
        visibility = "researcher-summary"
    else:
        visibility = "metadata-only"
    return status, visibility

def search(rows, index, query="", platform=None, accepted_only=False, full_text=False):
    terms = query.casefold().split()
    seen = set()
    for row in rows:
        if platform and str(row.get("platform", "")).casefold() != platform.casefold():
            continue
        url = str(row.get("url", "")).rstrip("/")
        key = url or str(row.get("id", ""))
        if key in seen:
            continue
        seen.add(key)
        text = " ".join(str(row.get(k) or "") for k in ("title", "program", "weakness", "vulnerabilityClass", "id"))
        body, path = ({}, None)
        if full_text:
            body, path = body_evidence(row, index)
            text += " " + str(body.get("vulnerability_information") or "")
            text += " " + " ".join(str(s.get("content") or "") for s in body.get("summaries", []) if isinstance(s, dict))
        if not all(term in text.casefold() for term in terms):
            continue
        if not full_text:
            body, path = body_evidence(row, index)
        status, visibility = classify(body)
        # A catalog title, bounty, or researcher claim never establishes acceptance.
        if accepted_only and status != "resolved":
            continue
        yield {
            "id": row.get("id"), "platform": row.get("platform"),
            "title": row.get("title"), "url": row.get("url"),
            "kind": row.get("kind"), "indexed_via": row.get("indexedVia"),
            "source_status": status, "evidence_visibility": visibility,
            "body_path": path,
            "catalog_bounty_unverified": row.get("bounty"),
            "body_bounty_present": body.get("has_bounty?"),
        }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CORPUS / "catalog_2026-08-21.json")
    parser.add_argument("--bodies", type=Path, default=DEFAULT_CORPUS / "bodies")
    parser.add_argument("--query", default="", help="Space-separated terms; all must match")
    parser.add_argument("--platform", help="Exact platform name, case-insensitive")
    parser.add_argument("--full-text", action="store_true", help="Also search cached HackerOne bodies and summaries")
    parser.add_argument("--accepted-only", action="store_true", help="Only cached HackerOne records with resolved status; other platforms require manual review")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--stats", action="store_true")
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 200:
        parser.error("--limit must be between 1 and 200")
    try:
        rows, digest = read_catalog(args.catalog)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Cannot read catalog: {error}\nProvide --catalog with an existing JSON or supported catalog.js file.\n")
    if args.stats:
        print(json.dumps({"records": len(rows), "platforms": dict(sorted(Counter(str(r.get("platform", "Unknown")) for r in rows).items())),
                          "sha256": digest, "catalog": str(args.catalog),
                          "note": "Counts are index records, not validated findings, unique bugs, or hunter competition."}, indent=2))
        return
    matches = list(search(rows, body_index(args.bodies), args.query, args.platform, args.accepted_only, args.full_text))
    print(json.dumps({"matches": len(matches), "shown": min(len(matches), args.limit),
                      "records": matches[:args.limit],
                      "note": "Review source content and prerequisites. Unknown means not verified, not rejected. Bounty values are unverified catalog metadata."},
                     indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()

