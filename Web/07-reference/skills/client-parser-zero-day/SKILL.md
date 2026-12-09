---
name: client-parser-zero-day
description: Research new flaws in client-side parsers, sanitizers, and rich-text renderers using a pinned local library build, browser differential tests, and target-specific impact validation.
---

# Client parser zero-day research

Use this when a real application accepts attacker-controlled HTML, Markdown, SVG, MathML, URL, or template input and a client-side library parses or sanitizes it before a meaningful sink. First identify the deployed library build, call site, options, hooks, input type, return mode, browser, and **every subsequent parse or render step**. A bug in a standalone dependency is not automatically a bug in the target application.

Reproduce the application's exact pipeline in a local harness. Compare pinned vulnerable-candidate and current builds with the same input, configuration, browser, and insertion context. Generate candidates from structural grammar boundaries rather than a generic XSS wordlist: namespace transitions, comments and CDATA, rawtext/RCDATA, tables and templates, URL normalization, and live-DOM object properties. Select only axes the target pipeline actually reaches. Run broad mutations on local fixtures, never as live-site fuzzing.

The optional [offline parser matrix](scripts/parser_matrix.py) tests a local string-transform adapter across browser insertion contexts. The separate [DOM mode matrix](scripts/dom_mode_matrix.py) accepts adapter-built live elements and compares returned-node movement with serialization and reparse. Both record a harmless `window.__cshProof` flag while blocking network access. Neither implements a library's `IN_PLACE`, `RETURN_DOM`, hooks, server-side DOM, or target CSP automatically: the local adapter must reproduce the relevant call and configuration. Read the [library research loop](references/library-research.md) for adapter setup, candidate minimization, and the evidence required to distinguish a new library issue from a known patched regression.

Promote a candidate only after a fresh browser run proves execution or another security effect through a realistic attacker-controlled input in the target's configuration. Preserve the earliest failing gate if the library anomaly is not reachable, is already patched in the deployed build, or is blocked by the target's output context or browser policy. Coordinate a genuinely new library vulnerability privately with its maintainer; a bounty report still needs demonstrated target-specific impact and must follow the program's third-party software rules.
