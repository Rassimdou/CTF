# GitHub disclosure lessons

These six maintainer-published advisory descriptions were read in full on
2026-09-14. Local snapshots and hash-bound notes are in
`~/recon/_playbook/corpus/disclosure-review/external/`. They are real disclosures,
not locally reproduced findings. Referenced commits, videos and hosted proof
pages were not automatically executed or treated as reviewed.

Version ranges below describe the individual historical advisory, not a current
minimum secure version. Check the deployed dependency and current maintainer
guidance before recommending an upgrade. A patched version for one issue can
remain affected by another.

## 1. An image preview and an opened SVG are different consumers

[PrivateBin GHSA-cqcc-mm6x-vmvw](https://github.com/PrivateBin/PrivateBin/security/advisories/GHSA-cqcc-mm6x-vmvw)
affects versions from 0.21 before 1.4.0. The described inline SVG image preview
did not execute script. Opening it in a new tab as a blob document did, with
attachments enabled and an insufficient CSP. The maintainer explicitly limits
the impact: this did not expose the original paste's encryption key or contents.
Other applications sharing the origin require separate analysis.

Assessment: record preview, open-in-new-tab and download contexts separately.
Capture origin, CSP and user interaction for each. Do not assign the source
application's origin to a downloaded local file. A local fixture can compare an
SVG used as an image with the same bytes used as a document, using only a DOM
marker. Do not assume either result establishes the other.

## 2. Sanitized strings can change during library insertion

[jQuery GHSA-jpcq-cgw6-v4j6](https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6)
describes untrusted HTML containing option elements reaching DOM manipulation
APIs in jQuery 1.0.3–before 3.5.0. Sanitizing before that step was not necessarily
sufficient. The advisory identifies 3.5.0 as its fix.

[jQuery GHSA-gxr4-xjj5-5px2](https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2)
separately covers `htmlPrefilter`-related manipulation in versions 1.2–before
3.5.0. Its workaround had its own version prerequisites. Neither short advisory
provides enough detail to infer every affected payload.

Assessment: trace sanitizer output through the actual library API, not just
native `innerHTML`. Compare final DOM and execution against the supported fixed
version in an isolated fixture. Do not copy historical `SAFE_FOR_JQUERY` advice
or override a library method in production without checking current support and
compatibility. Distinct advisories can describe related processing stages; keep
their identifiers and prerequisite ranges separate.

## 3. Hidden measurement DOM can execute before the final diagram exists

[Mermaid GHSA-7rqq-prvp-x9jh](https://github.com/mermaid-js/mermaid/security/advisories/GHSA-7rqq-prvp-x9jh)
identifies sequence labels with KaTeX delimiters entering `innerHTML` inside
`calculateMathMLDimensions`. A hidden element is attached for measurement and
then removed. The advisory lists fixes in 10.9.4 and 11.10.0 for the affected
release lines.

Assessment: instrument all intermediate DOM writes during rendering, including
offscreen measurement, font sizing and temporary previews. Record events across
the render lifecycle. A sanitized final SVG or removal of a temporary node does
not establish that earlier insertion was safe. Regression tests should observe
an execution marker during rendering, not only compare the returned string.
Retain the KaTeX/configuration and affected-version prerequisites.

## 4. SVG can contain an HTML-rendering branch

[Mermaid GHSA-8gwm-58g9-j8pw](https://github.com/mermaid-js/mermaid/security/advisories/GHSA-8gwm-58g9-j8pw)
describes architecture `iconText` entering D3's `html()` method within a
`foreignObject` path. The listed affected range is 11.1.0–11.9.0, fixed in
11.10.0.

Assessment: distinguish textual icons, registered icons and icon markup.
Inspect library aliases for HTML insertion, not only literal `innerHTML` uses.
Track namespace transitions from SVG to HTML. A generic claim that the renderer
“only produces SVG” is not evidence that every text field stays text. Test the
actual architecture-diagram branch with an owned fixture and harmless marker.

## 5. Confirmed HTML injection is not automatically confirmed script execution

[Mermaid GHSA-ghcm-xqfw-q4vr](https://github.com/mermaid-js/mermaid/security/advisories/GHSA-ghcm-xqfw-q4vr)
documents state-diagram `classDef` markup escaping the SVG and affecting the
surrounding document. Its supplied proof is an HTML/CSS overlay; the advisory
states scripts are removed. Fixes are listed in 10.9.6 and 11.15.0.

Assessment: classify the shown effect as HTML/CSS injection. Do not infer that
script-tag removal universally prevents XSS, but do not invent an event-handler
bypass either. Record whether injected styling affects content outside the
diagram. Review the actual sandbox configuration when isolation is proposed.

## Discovery is not evidence review

The [GitHub XSS index](https://github.com/reddelexc/hackerone-reports/blob/master/docs/tops_by_bug_type/TOPXSS.md)
contained 2,396 distinct HackerOne report links in the fetched snapshot. It added
983 IDs outside the original catalog and 11 existing records missed by the
initial XSS keyword queue. These are candidate links, not 2,396 reviewed bugs.
Ignore ranking, upvotes and zero-valued bounty placeholders when deciding
technical validity. Read the primary body or label the available summary.

The first supplementary retrieval produced one report body and five summaries.
The summaries for [488147](https://hackerone.com/reports/488147) and
[510152](https://hackerone.com/reports/510152) are identical, despite one title
describing a bypass of the other. This establishes duplicated summary text,
not proof that both records are the same vulnerability. Their linked full
research writeup remains a separate unread source.
