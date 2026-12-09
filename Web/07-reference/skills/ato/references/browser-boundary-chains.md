# Browser boundaries in ATO chains

Use this module only when a browser-origin or navigation mechanism is already relevant to the authorized account-control flow. It does not expand a review into a general XSS, CSRF, cache, or infrastructure hunt.

## CSRF and account-control actions

For a controlled browser B, establish whether another controlled origin can cause a sensitive action with B's ambient credentials. Inspect origin checks, anti-CSRF binding, cookie delivery, content type, and the final credential/identity change.

A missing token is not enough when other defenses prevent the action. A login request that signs B's browser into A can be login CSRF; it is not automatically access to B. Connect the action to an actual credential or linking consequence and preserve interaction prerequisites.

## Script execution and account authority

Demonstrate script execution with a harmless marker in the relevant origin before investigating a permitted account-control operation. HttpOnly prevents script reads of a cookie but may not prevent authenticated actions; conversely, script execution in a separate origin may lack access to the target's credentials.

Do not insist on stealing cookies or real private data as the proof. A controlled harmless operation and immutable principal evidence can be sufficient. A self-XSS scenario needs an independently established path affecting another controlled principal before it becomes a cross-account chain.

## postMessage and embedded login widgets

Trace sender origin/window -> message handler -> account selector/token acceptance -> authenticated action. Test messages from a controlled unexpected origin or source window using synthetic artifacts. Check origin and source validation plus transaction binding. Accepting a benign message is not the same as accepting a login credential or linking decision.

For embedded authentication, compare top-level and widget routes under the same intended assurance requirement. A different UI is not proof of a missing server guard.

## Cookies and session precedence

Inspect which cookie/Authorization source the backend uses when duplicates or multiple credential types are present. A sibling host's ability to set a parent-domain cookie can matter, but owning that host is a prerequisite that must be in scope. Use local host fixtures when ownership is unavailable.

Separate session fixation, cookie replacement, logout annoyance, and authenticated impersonation. Browser-specific cookie ordering can confound a request; capture the actual request and backend selection rather than assuming the first visible cookie wins.

## Redirects, fragments, and leaked artifacts

Follow the complete navigation path and actual location of the artifact: query, fragment, form body, message, or server session. Fragment inheritance and referrer behavior depend on the redirect chain, browser, and policies. Do not claim every redirect preserves or leaks every artifact.

An OAuth registered callback, SAML RelayState, and generic post-login destination have different semantics. Measure whether a secret actually reaches an A-controlled receiver and remains redeemable. A harmless open redirect remains a narrower result if no account-control edge exists.

## Shared caches and logs

Use two controlled accounts and unique harmless markers to determine whether an authentication response, recovery artifact, or personalized redirect is shared across identities. A public caching header alone does not prove another account receives the response. Do not poison a public cache with credentials or collect third-party tokens.

If an application log or diagnostic endpoint exposes a token, distinguish accessible evidence from permission to use it. Prefer a synthetic credential or owner-approved revocation/verification path. A found real third-party credential is not an invitation to enumerate its access.

## Non-mutating verification

Use documented read operations or isolated fixtures. Neither OPTIONS nor a generic HTTP status proves authorization. No conditional-write header guarantees a dry-run against an arbitrary implementation: `If-Match: *` can explicitly permit the write when the target exists, per [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-if-match). Use a sanctioned sandbox write only when a read cannot prove the required effect and the write is authorized.
