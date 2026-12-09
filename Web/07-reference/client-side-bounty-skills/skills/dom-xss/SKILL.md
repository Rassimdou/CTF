---
name: dom-xss
description: Hunt and validate DOM-based XSS when attacker-controlled browser input may reach HTML, JavaScript, or executable URL sinks.
---

# DOM XSS

Start from a victim-reachable source such as URL path/query/hash, `window.name`, storage writable through an earlier step, `postMessage`, or attacker-controlled API content. Give each source a distinct canary and follow it through decoding and rendering. Search for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `srcdoc`, executable URL assignments, string-based timers, and framework escape hatches; also inspect template libraries and sanitizer calls. Use DOM Invader to locate flows, then reproduce without instrumentation.

At the sink, identify the actual parser context: text, HTML element, quoted/unquoted attribute, URL, CSS, JavaScript string, or nested parser. Probe a few neutral delimiters to learn what survives. Construct the smallest harmless execution proof that works under the page's real CSP, Trusted Types policy, browser, and interaction requirements. Current parser research shows that tag-name properties such as `localName` can introduce unexpected transformations; use such techniques only after a real injection context is established ([PortSwigger, 2026](https://portswigger.net/research/whats-in-a-tag-name-javascript-apparently)).

Show an external attacker-controlled input opening in a clean victim session and causing script execution in the target origin. A canary reaching `innerHTML` or a payload working only with CSP disabled is insufficient. If the sink sanitizes or inertly displays the value, document that result and stop. Do not claim cookie theft from an `HttpOnly` cookie or account takeover without proving the necessary capability.

For concrete parser probes and a recent tag-name technique, read the [payload workbench](references/payload-workbench.md). For source-to-sink proof and defense interpretation, read [validation](references/validation.md). When the question is a **new flaw inside a parser or sanitizer library**, use [`client-parser-zero-day`](../client-parser-zero-day/SKILL.md) with a pinned local build. For a published real-world example where a CSS selector context and CSP mattered, see [case studies](../../research/CASE_STUDIES.md).
