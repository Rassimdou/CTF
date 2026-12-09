# Sanitization, editor transformations and mutation XSS

## Model the whole pipeline

Record sanitizer package/version, configuration, hooks, return type, runtime DOM
implementation and every later consumer. “Uses DOMPurify” is not proof all paths
are protected; “uses an old version” is not proof a particular bypass is reachable.
Compare deployed source and current vendor advisories, not a remembered payload.

For a suspected flaw save:

```text
untrusted bytes -> parser A tree -> sanitizer output -> plugin/formatter output
  -> serialization -> parser B tree -> actual execution event
```

Repeat with valid intended formatting. A sanitized string changing representation
is not alone mutation XSS; the change must create executable behavior in the
relevant browser context.

## Post-sanitization changes

Linkifiers, syntax highlighters, mention/reference filters, translation widgets,
editor attachment expansion and Markdown converters may reinterpret text or
attributes after sanitization. Trace the exact last transformation before the
active sink. Re-inserting original untrusted data can invalidate earlier work.

[DOMPurify's vendor documentation](https://github.com/cure53/DOMPurify) cautions
about modification after sanitization and the underlying server-side DOM
implementation. Treat both as parts of the deployed trust boundary.

Do not “fix” this with an arbitrary repeated-sanitization loop. Determine where
HTML is legitimately produced, which parser will consume it, and sanitize or
encode at the appropriate final boundary without destroying required content.

## Namespaces and reparsing

HTML, SVG and MathML can parse identical-looking text differently. Integration
points, nested tables/forms, templates and raw-text elements can change the
resulting tree. Test only meaningful combinations allowed by the application.
Compare the real browser with the server parser where they differ; a server DOM
emulator is not proof of every browser's behavior.

An editor's copy/paste sanitizer can be separate from storage and read rendering.
Use owned local clipboard content and show each path independently. Preserve
paste/drag/drop or import prerequisites. Do not relabel a required paste as a
silent remote trigger.

## Policy mistakes and clobbering

Allowlist widening, attribute hooks, custom elements and trusted-content flags
can create application-specific defects. A value labeled “safe” or returned as
TrustedHTML is only as good as the producing policy. Sanitizers that consult
named DOM properties may be affected by clobbering; prove which lookup changes
and whether it bypasses filtering before claiming execution.

## Repair and regression

Pin the affected revision in an isolated harness. Add a regression for original
bytes, intermediate serialized form, reparsed DOM and execution outcome.
Retain legitimate formatting and test relevant viewer/editor modes. Upgrade
affected dependencies and fix unsafe configuration or downstream mutation;
upgrading alone may not remove a misuse. Do not ship historic bypass collections
as universally valid browser payloads.
