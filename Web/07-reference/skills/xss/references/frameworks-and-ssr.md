# Frameworks, template compilation and server rendering

## Follow the actual escape boundary

Framework text interpolation commonly escapes text, while explicit raw-HTML
helpers, third-party renderers and direct DOM methods can bypass that protection.
Inspect the deployed framework version and the exact API. A framework name is
neither proof of security nor a vulnerability.

For React-style raw HTML, Vue-style HTML directives, Angular trust-bypass APIs,
Lit unsafe HTML or template engines' safe/raw markers, trace who supplies the
value and whether sanitization matches its final context. Type assertions and
trusted-content wrappers are not sanitizers.

When implementing a fix, read the framework's current primary documentation and
project conventions. Useful official entry points are
[React's raw HTML reference](https://react.dev/reference/react-dom/components/common#dangerously-setting-the-inner-html),
[Vue security guidance](https://vuejs.org/guide/best-practices/security.html)
and [Angular security guidance](https://angular.dev/best-practices/security).
Do not transpose legacy AngularJS expression payloads onto modern Angular.

## Template compilation

Determine whether user input is treated as data or compiled as template source.
A harmless arithmetic result can show expression interpretation without proving
arbitrary JavaScript execution. Identify the available expression capabilities,
runtime and browser effect before claiming XSS. Server-side template execution
is a distinct class and may require a different assessment.

Do not load untrusted template libraries or arbitrary exploit packages merely to
test a speculative expression. Use the existing local application harness.

## SSR data and hydration

Trace database/API value -> serializer -> HTML template -> browser parser ->
hydration state -> rendered component. Valid JSON can be unsafe when embedded in
an HTML script element because the HTML parser handles closing tags first.
Conversely, a normal JSON response is not executable merely because it contains
markup-looking strings.

Use an HTML-safe serializer appropriate to the framework and preserve the
intended data after parsing. Test the initial response and later client renders.
Hydration warnings are not evidence of code execution; a local DOM modification
by the tester does not establish that A can influence the server response.

## Secondary renderers

Markdown, Mermaid/diagram components, math renderers, syntax highlighters and
rich-text plugins may have independent security options and configuration
directives. Trace coercion of booleans/strings and which options untrusted content
can override. A directive that changes appearance is not necessarily a trust
escape; show the change that reaches executable markup.

Preserve CSP and frame isolation during the proof. Browser script execution is
not server RCE, even if a historical researcher uses “RCE” loosely.

## Regression boundary

Fix the responsible source-to-consumer contract and retain legitimate formatting,
SSR hydration, preview and edit behavior. Test a raw-HTML path separately from
ordinary interpolation. Avoid blanket double encoding that corrupts data while
leaving another unsafe renderer untouched.
