# Local parser-library research loop

## Reconstruct the application contract

Record the deployed version or bundle hash, exact API call, input type (`string`, parsed fragment, live cross-realm node), options and hooks, output type (`string`, TrustedHTML, DOM node, fragment), and the consumer's insertion context. A sanitization call followed by string concatenation and `innerHTML` is a different pipeline from direct DOM insertion. Include browser build and CSP/Trusted Types policy when evaluating target impact.

| Branch | Local research question | Target-side prerequisite |
| --- | --- | --- |
| String reparse | Does output become active when parsed again as `innerHTML`, a template, a range fragment, or a rawtext wrapper? | The application performs that second parse with attacker-controlled output. |
| Live DOM / return mode | Do `IN_PLACE`, `RETURN_DOM`, fragments, hooks, or cross-realm nodes skip an intended check? | The application invokes the affected mode on lower-trust nodes or inserts the returned node. |
| URL / Markdown / template | Do one parser's normalized text or URL tokens gain new meaning in the next parser or renderer? | The attacker can supply that syntax and the resulting link, HTML, or template expression reaches a meaningful sink. |

These branches reflect distinct vendor-confirmed patterns: [DOMPurify's 2026 re-contextualization advisory](https://github.com/cure53/DOMPurify/security/advisories/GHSA-h8r8-wccr-v5f2), [its `RETURN_DOM` template-mode advisory](https://github.com/cure53/DOMPurify/security/advisories/GHSA-crv5-9vww-q3g8), and [its live-node `IN_PLACE` advisory](https://github.com/cure53/DOMPurify/security/advisories/GHSA-x4vx-rjvf-j5p4). The [maintainer threat model](https://github.com/cure53/DOMPurify/wiki/Security-Goals-&-Threat-Model) separates intended guarantees from unsupported uses. Use those advisories as research patterns and regression controls, not as universal payloads or claims about the latest release.

Two [September 2026](https://github.com/cure53/DOMPurify/security/advisories/GHSA-p98j-92pf-mc4p) [advisories](https://github.com/cure53/DOMPurify/security/advisories/GHSA-6688-9rhm-gjv2) add two useful checks for a live-node audit: whether a hook-detached subtree remains active after the sanitizer returns, and whether a removed rawtext root becomes active only after serialization and reparse. These are published findings with narrow preconditions. Test the actual deployed build and consumer rather than assuming that moving a returned node has the same effect as reparsing its markup.

## Generate and evaluate candidates locally

Before mutating input, inspect the pinned library source around the reachable API call. Map the tokenizer or parser state transitions, sanitization allow/deny decisions, entity and URL decoding order, namespace changes, output serialization, and any hooks that can replace nodes or strings. Diff those paths against the next released version and recent security fixes. A regression test copied from an advisory is a useful control, but a previously fixed input alone is not evidence of a new issue.

1. Begin with a small corpus of valid and near-valid structures at the observed grammar boundary. Change one feature at a time: namespace crossing, nesting depth, entity decoding, attribute quotes, rawtext terminators, table foster-parenting, template syntax, or protocol spelling. Keep an ordinary text control and a known unsafe control.
2. For string-returning browser adapters, define `window.cshTransform(input)` in a local JavaScript file and run [the parser matrix](../scripts/parser_matrix.py). It deliberately provides only insertion modes; the adapter must implement the target's exact parser/sanitizer options. A minimal identity adapter for checking the harness is `window.cshTransform = input => input;`.
3. Compare the input, transform output, and final DOM tree after each insertion. A changed serialization or an event-handler attribute is an **anomaly**. `proof_fired` is stronger locally, but still does not prove a target bug because the matrix has no target CSP, role, or delivery path.
4. Retest an anomaly in a fresh page, the deployed library build, the latest relevant build, and at least one other browser engine when parser behavior may differ. If it occurs only with a special option, return mode, wrapper, or cross-realm object, record that exact precondition.
5. Minimize by removing elements, attributes, namespace switches, and encodings one at a time while preserving the observed effect. Save the smallest input, library version, adapter, browser build, output mode, and final DOM/effect. Confirm the bug is not a documented unsupported operation or an already patched advisory.
6. Trace the minimized candidate through the application's actual attacker input and victim journey with normal CSP and Trusted Types. A dependency-only proof or self-XSS is not enough for a bug bounty claim.

Use three complementary oracles for each promising mutation: the library's return value, the browser's parsed DOM after the actual consumer step, and an observable security effect. Record whether a proof flag fired **during** the transform or only after insertion, since the latter is needed for a reparse claim. Treat output hashes, changed trees, dangerous-looking attributes, and cross-browser differences as leads; they can occur without execution. When a candidate relies on a particular insertion mode, repeat it with the application's real wrapper and policy before assigning impact.

Run the matrix from the repository root with a local adapter and JSONL corpus of `{ "id": "case-name", "input": "..." }` records:

```bash
python3 skills/client-parser-zero-day/scripts/parser_matrix.py \
  --adapter-js /path/to/local-adapter.js --cases /path/to/cases.jsonl \
  --browser-executable /usr/bin/chromium --mode div --mode template --mode range
```

The adapter can load a pinned library build by concatenating its local browser bundle and a short `window.cshTransform` definition into one file. The matrix is intentionally limited to 100 cases and a few modes per run. It prints hashes and observations, not the candidate strings or transformed HTML. Keep the corpus and any unpublished exploit private.

## Test live-node and DOM-return modes separately

The [DOM mode matrix](../scripts/dom_mode_matrix.py) accepts a local adapter defining `window.cshBuild(spec) -> Element` and `window.cshSanitize(element, apiMode) -> Element|DocumentFragment`. The builder creates the exact node type the application supplies, including any DOM API, template, XML, shadow-root, or cross-realm construction that matters. The sanitizer adapter maps each `--api-mode` string to the library's real options and hooks. It runs the same case in a fresh offline page for each API mode and consumer:

```bash
python3 skills/client-parser-zero-day/scripts/dom_mode_matrix.py \
  --adapter-js /path/to/local-dom-adapter.js --cases /path/to/dom-cases.jsonl \
  --api-mode in_place --api-mode return_dom \
  --consumer append --consumer serialize-reparse \
  --browser-executable /usr/bin/chromium
```

Each JSONL line has an `id` and a `spec` object passed unchanged to the builder. The result records whether the proof fired before sanitization, after sanitization, or after the consumer; whether the returned node is the input; whether it was connected; and dangerous-looking attributes in the returned subtree. The adapter is responsible for modelling the application. Browser events can be queued before sanitization and fire later, so compare the same input with both consumers and with a neutralized control before attributing a late proof to reparse. Attribute retention, a detached node, or a changed hash is a lead, not proof of script execution. The matrix does not assert that the target uses either consumer, and it cannot model server-side DOM behavior or CSP.

## Decide whether it is a zero-day and a valid target bug

A new parser anomaly may be a design choice, a browser difference, a known patched regression, or a new library bug. Verify source history and public advisories before calling it zero-day. For a target report, show the exact deployed call site, attacker-controlled source, victim trigger, output context, browser effect, and concrete impact with your own accounts. The [Hulk client-side library study](https://www.usenix.org/system/files/conference/usenixsecurity25/sec25cycle1-prepub-858-liu-zhengyu.pdf) found library gadgets and then separately validated end-to-end website exploits; preserve that distinction. If the program excludes third-party issues without target impact, do not submit a version-only finding.
