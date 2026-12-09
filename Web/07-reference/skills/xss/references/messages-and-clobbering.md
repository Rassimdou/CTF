# Messages, frames and DOM clobbering

## postMessage is a transport, not a vulnerability

Map sender A -> recipient window/frame -> handler -> schema/type conversion ->
consumer -> execution realm. Check the exact expected origin and source window,
and validate message structure before dispatch. Origin checks are not substring
searches. Validate real event provenance: a test that manually calls a handler
with a fabricated MessageEvent can bypass browser guarantees and is not a
cross-origin delivery proof.

Send from a second controlled origin/window through actual postMessage. Use a
legitimate permitted message as a positive control, an unrelated sender as a
denial control, and a harmless marker. A missing origin check with a text-only
sink does not establish XSS, though it may violate a separate message-authority
requirement.

[MDN's postMessage documentation](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage)
describes origin/source checks and structured message transport. Distinguish
the sender's targetOrigin (where it will send) from recipient authentication of
who sent the message. A wildcard sender is not evidence the receiver trusts
arbitrary origins.

## Schema and coercion

Check supported message types, object nesting and primitive constraints. A
structured-clone-compatible object can expose properties differently from a plain
JSON object. Do not infer modern browser clone behavior from an old report.
Reproduce the relevant type with the deployed browser and follow the value into
the sink. JSON parsing alone is not schema validation or output encoding.

Navigation commands, form actions, script loaders, template updates and arbitrary
method dispatch have distinct impact. Confirm the invoked operation rather than
equating any message acceptance with script execution.

## Frame authority

Record the affected document's origin, sandbox flags and accessible capabilities.
Execution inside an intentionally isolated content frame is not automatically
XSS in the authenticated parent. A sandboxed frame can execute scripts while
being unable to read the parent; demonstrate any bridge separately.

An opaque origin or the string null needs careful provenance. Do not solve
trusted-message authentication by allowing every null-origin sender. A same-origin
frame may still be application-untrusted content; origin alone is not a complete
authorization model when the design requires a specific source window/session.

## DOM clobbering

Named elements can influence global/document/form property lookup. Record the
injected id/name, actual resolved property, trusted script that reads it and
subsequent action. A changed property is a DOM-clobbering primitive, not
automatically XSS. A benign displayed URL or missing object may yield UI
corruption or denial of service instead.

Use a local fixture to compare explicit trusted configuration with a named-DOM
fallback. If the value reaches script.src or unsafe HTML insertion, prove the
load/execution under unchanged policy. Do not require a real remote script:
an intercepted synthetic local resource is sufficient for the harness.

Repair by separating DOM content from trusted configuration, using explicit
references and validating expected types/URLs at the consumer. Preserve
legitimate element naming while regressing the demonstrated property collision.
