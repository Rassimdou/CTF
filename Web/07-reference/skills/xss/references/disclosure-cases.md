# Curated XSS and adjacent disclosure cases

Reviewed 2026-09-14. Historical targets were not tested. These concise notes
separate acceptance, visible mechanics and impact; read [evidence rules](disclosure-evidence.md).
Do not treat the included non-XSS examples as confirmed script execution.

## XSS-01 — Named DOM property bypasses sanitizer state

[html-janitor, HackerOne 308158](https://hackerone.com/reports/308158):
resolved, cached full body. The report shows a named form descendant shadowing
the sanitizer's processed-node marker, causing content to skip cleaning.
Applicability depends on the affected sanitizer version and consumption of
untrusted HTML. Generalize to explicit state independent of named DOM lookup;
property clobbering alone does not prove XSS in every consumer.

## XSS-02 — Structured message object evades escaping assumptions

[Shopify, HackerOne 231053](https://hackerone.com/reports/231053):
resolved, cached full body and vendor summary. A cross-origin message reached
HTML construction; a clone-compatible object exposed a field outside the
escaping loop's assumptions. Preserve recipient route, message shape and browser
behavior. The vendor confirms XSS; suggested further admin escalation in the
researcher's prose is not independently established by that summary.

## XSS-03 — Reference redaction reinterprets encoded content

[GitLab, HackerOne 836649](https://hackerone.com/reports/836649):
resolved, cached full body. A reference-redaction filter recovered encoded
original content and used it as markup. The report distinguishes initial HTML
injection blocked by CSP from a separate click-dependent permitted-script path.
Preserve the private-reference/redaction condition and required click rather
than describing every payload as automatic execution.

## XSS-04 — Diagram configuration types split sanitizing and rendering

[GitLab Mermaid, HackerOne 1212822](https://hackerone.com/reports/1212822):
resolved, cached full body. A string/boolean interpretation mismatch changed
whether labels were sanitized versus rendered as HTML. The browser proof used
an accessible same-origin pipeline artifact to satisfy the deployed policy.
Preserve artifact access and page-view prerequisites. The visible browser-token
proof is not evidence of server command execution despite “RCE” wording in the
report, nor a complete fresh-login takeover demonstration.

## XSS-05 — Sanitizer allowlist interacts with namespace parsing

[Rails HTML sanitizer, HackerOne 1656627](https://hackerone.com/reports/1656627):
resolved, cached full body with a local Rails fixture. Particular style plus
SVG/MathML allowlists in the reported version left active content through the
sanitizer; parser mode was relevant to the proposed fix.
Generalize to configuration-specific final browser parsing, not “all Rails
sanitization is bypassable.” Verify current affected versions independently.

## XSS-06 — Rich-editor attachment expansion and paste path

[Trix, HackerOne 2819573](https://hackerone.com/reports/2819573):
resolved, cached full body. The demonstration copied specially formatted
attachment content into a reported editor version and observed script execution.
Preserve the paste interaction and editor parsing path. The supplied local
example does not independently prove every hosted editor's cross-user stored
delivery or read-back behavior.

## XSS-07 — Chat greeting Markdown accepts code-capable URL

[Shopify Help Center, HackerOne 2509022](https://hackerone.com/reports/2509022):
resolved, cached vendor summary reviewed for this note. A cross-site request
influenced greeting data later rendered as Markdown. The vendor describes
execution in an authenticated Help Center session after the viewer opened the
crafted page and activated the greeting link.
Preserve both delivery and activation. Model output/AI UI does not make rendered
content trustworthy; this is a rendering-chain precedent, not prompt injection.

## XSS-08 — Browser/parser-dependent sanitizer maintenance

[DOMPurify notification, HackerOne 225777](https://hackerone.com/reports/225777):
resolved, cached body reproducing an upstream release notice. The notice
describes historical Safari DOMParser and Firefox document.write mutation
handling. It supplies maintenance context, not a complete current exploit.
Use current vendor guidance and deployed-version tests; do not count the release
notice as proof of XSS in an arbitrary application using DOMPurify.

## XSS-09 — Accepted HTML email injection, not proven JavaScript

[RelateIQ, HackerOne 2735](https://hackerone.com/reports/2735):
resolved, cached full body. An inviter-controlled name influenced HTML email
content. The demonstrated result is email content injection; the visible report
does not demonstrate JavaScript in a recipient browser.
Acceptance and class are independent. Use a local mail fixture, not real
recipient deception, when reviewing an analogous template.

## XSS-10 — postMessage controls an auto-submitted form destination

[Tesla Bugcrowd disclosure](https://bugcrowd.com/disclosures/aac249ea-fe92-4b43-98e9-dda021c0ff4d/postmessage-xss-in-tesla-payment-page):
live primary page reports Resolved; full textual researcher details inspected.
The handler accepted cross-domain messages and used a supplied URL in a
constructed auto-submitted form. The report describes execution in the Tesla
document origin; viewing the initiating page was a prerequisite.
Do not adopt its general claim that DOM XSS inherently bypasses CSP: evaluate
the actual policy and browser. Account/payment impact requires its own evidence.

## Excluded acceptance inference

[SVG upload, HackerOne 212253](https://hackerone.com/reports/212253):
cached status is duplicate, not resolved. The body alleges SVG execution and
cookie impact but does not justify relabeling its acceptance or treating all SVG
embedding modes as equivalent. Keep it out of the resolved-precedent count.
