# Parser contexts and controlled probes

Choose tests from the actual surrounding bytes and runtime sink, not a universal
polyglot. Begin with an inert marker such as xss_case_17. In a disposable fixture,
use a code-caused marker such as setting document.documentElement.dataset.proof
to a unique value. Make sure markup alone cannot satisfy the same oracle.

## Context matrix

| Context | Inspect first | Controlled test direction | Frequent mistaken conclusion |
| --- | --- | --- | --- |
| HTML text | Initial parser versus DOM insertion | Does input form an element or remain text? | A visible string proves execution |
| Quoted attribute | Exact quote, attribute purpose, encoding | Does value remain one attribute? | Angle-bracket encoding protects every grammar |
| Unquoted attribute | Whitespace/delimiters and attribute construction | Compare parsed attribute set with intended one | Only quotes can change parsing |
| URL attribute/property | Parsed scheme, consumer and navigation trigger | Controlled navigation or harmless execution fixture | URL encoding is scheme validation |
| JS quoted string | JS escaping plus enclosing HTML parser | Preserve surrounding grammar and test one boundary | JSON serialization alone makes script embedding safe |
| JS template literal | Literal text versus expression interpolation | Controlled expression path in local fixture | Escaping quotes covers interpolation |
| Event attribute | HTML decoding then JavaScript compilation | Record both representations and actual event | Entity-encoded text can never become JS syntax |
| CSS value/style block | CSS grammar, resource effects, HTML outer context | Distinguish style influence from script execution | CSS injection is automatically XSS |
| SVG/MathML | Namespace and embedding mode | Inspect the resulting tree and allowed active behavior | All SVG contexts execute scripts identically |
| Raw-text/script block | HTML end-tag parsing before language parsing | Compare raw response and resulting elements | A JS string quote protects the enclosing HTML parser |
| RCDATA (textarea/title) | End-tag handling and character references | Inspect the intended element and following DOM | RCDATA and script raw-text have identical rules |

For HTML text, use a text node/textContent if markup is not required. For allowed
rich HTML, use an appropriate maintained sanitizer at the final relevant
boundary. Attribute safety requires a fixed safe attribute name and the right
value constraints, not merely calling setAttribute. These context distinctions
are covered by [OWASP's prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).

## Minimal local examples, not production payload guarantees

An event-handler fixture can use:

```html
<img src="/fixture-missing" onerror="document.documentElement.dataset.proof='case-event'">
```

It requires an actual image error event, a compatible insertion path and a policy
that permits that handler. Do not infer execution merely from the onerror
attribute surviving in the DOM.

For a URL consumer, first compare a legitimate allowed HTTPS destination and an
invalid scheme under the real validator. Only a controlled fixture or authorized
viewer should activate a code-capable URL; preserve the click/navigation
prerequisite. Do not apply URL-decoding repeatedly until an arbitrary string
looks executable unless the application actually performs those decodes.

## Nested grammars and decoding

Write each stage explicitly: URL decode -> application string -> template
escaping -> HTML parse -> attribute entity decode -> JS compile, for example.
Escapes belong to the parser consuming them, not to the abstract idea of “input.”
Double encoding may indicate a bug, benign literal text or a later decode; trace
it. Browser normalization can change the tree without executing anything.

Avoid placing dynamic untrusted values in executable grammars where data APIs
exist. When embedding data in a script element, use a framework's HTML-safe data
serialization facility and test closing-tag handling. A JSON API response with
the proper media type is not the same context as JSON spliced into HTML.
