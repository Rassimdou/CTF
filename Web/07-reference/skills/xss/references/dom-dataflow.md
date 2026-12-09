# DOM data flow and sink semantics

## Sources

Trace query/hash values, document.referrer, window.name, messages, browser
storage, API/GraphQL/WebSocket responses and existing DOM attributes only where
the application reads them. The URL fragment normally does not travel in the
HTTP request, but client code can copy it into a request or sink.

Establish attacker control for each source. Reading a value from localStorage
does not tell you who can write it. “An attacker already has same-origin script
execution” is not a novel path to XSS unless a separate persistence or authority
boundary is shown.

## Consumers

Separate HTML parsing (innerHTML, outerHTML, insertAdjacentHTML, document.write,
srcdoc or library wrappers), code evaluation, script URL loading, ordinary URL
navigation and text assignment. A string reaching textContent remains text at
that operation but can become dangerous if later read and reparsed.

Script elements inserted through innerHTML do not normally execute merely from
that insertion, while other active markup can execute when its trigger fires.
Therefore a failed script-tag test does not clear innerHTML.
[MDN documents this sink distinction](https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML).
Record whether a framework/library subsequently creates fresh script elements;
do not generalize a native method's behavior to every wrapper.

## Runtime proof

Set breakpoints on the actual consumer and record the input, caller stack and
post-transformation value. Instrumentation should observe the application,
not inject a substitute vulnerable path. Disable unrelated extensions and start
fresh browser contexts when validating.

A useful sequence:

1. Deliver an inert unique value through the normal entry point.
2. Confirm where it arrives and which transformation applies.
3. Build a minimal context-appropriate local test with no external data movement.
4. Observe execution via a code-only marker in the target frame.
5. Repeat the actual delivery in a fresh controlled viewer; compare a safe value.

Save raw response, DOM snapshot and events as different artifacts. The browser
may repair malformed markup or application code may replace nodes after an
initial render. A source-code search and an HTML snapshot are not substitutes for
the execution trace.

## Asynchronous and alternate paths

Check lazy components, route transitions, search-as-you-type, optimistic updates,
realtime feeds and error rendering when reachable. A value may be escaped at
initial hydration and then inserted unsafely during editing. Identify the final
sink after all decoding/rendering helpers, including code in third-party plugins
that the application genuinely invokes.

Avoid exporting browser profiles or traces containing credentials. Redact
request headers and owned-account private data before sharing evidence.
