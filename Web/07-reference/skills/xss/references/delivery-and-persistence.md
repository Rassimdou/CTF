# Delivery, persistence and blind observations

## Reflected paths

Record the request actually available to A and the victim navigation needed to
produce it. A header-only reflection may not be settable by an ordinary
cross-origin browser request. A POST route may need a realistic delivery form
and account state. DevTools request replay using B's session is not an attacker
delivery mechanism.

Compare the raw response marker with the final DOM after application scripts run.
Reflection in JSON can remain data or become DOM XSS later. An escaped value in
one response may be unsafe in another renderer; classify the path tested.

## Stored paths

Use disposable objects with stable IDs and clean A/B browser contexts. Record:
A's authoring permissions, saved bytes, object revision, B's normal access route,
any rendering-time authorization and trigger, execution origin and cleanup.
Refresh or revisit through the product workflow to distinguish durable storage
from a temporary client DOM change.

Trace preview versus published view, edit versus read, comments versus activity
feeds, and imports versus manually created content where they share an object.
An unsafe editor paste can affect the pasting user without proving persistent
cross-user execution. Establish save/load and B viewing separately.

Stored injection into a privileged queue can reach real people unintentionally.
Do not use real moderators, support agents or administrators as test browsers.
Ask for a designated controlled viewer or use a local fixture. Stop if content
propagates beyond the approved object; this skill provides no self-propagation.

## Self-XSS and realistic prerequisites

Pasting code into the browser console is not a remote delivery mechanism. Editing
only one's own isolated page may be self-XSS. But shared user content is not
self-XSS merely because its author tested it first. Ask who can place the bytes
and who can encounter them through the normal UI.

Clipboard HTML, imported documents and browser-only local storage need explicit
actor capabilities. A user pasting formatted content is materially different
from pasting a script into DevTools. Preserve that interaction instead of
silently claiming zero-click behavior.

## Blind observations

A DNS lookup or HTTP hit can come from a server renderer, link preview, image
loader, malware scanner or browser without executing JavaScript. Even a fetched
script resource may have failed MIME/policy/execution checks.

Where explicitly authorized, use a controlled instrumented viewer and correlate
an execution-only marker with its frame, browser trace and initiation record.
Use local synthetic content or a designated first-party observation endpoint;
never include cookies, tokens, page dumps or user data. Without execution
evidence, report resource loading or an inconclusive blind-XSS lead, not
privileged-session compromise.

## Cleanup

Remove stored test values, verify ordinary and alternate views no longer contain
them, and revoke temporary sharing grants. Handle derived caches or queued
notifications through the application's authorized controls; do not purge broad
production data. Record any surface whose cleanup cannot be verified.
