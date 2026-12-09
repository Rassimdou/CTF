# Map input to the viewer's execution realm

## Work backwards and forwards

For source review, start at an observed renderer and trace data backwards to its
writers, then forward again through every transformation. A grep match for
innerHTML is a lead; a constant value or properly constrained value is not
automatically attacker-controlled. Conversely, a safe primary page may share its
stored data with an unsafe secondary renderer.

Capture a row per consequential path:

```text
A capability -> writer/object/version -> transformations -> renderer
  -> B role + document/frame origin -> trigger -> observed capability
```

Record whether edges are runtime-observed, source-supported, inferred or untested.
Do not join an observed input with an unrelated dangerous sink just because the
same marker word appears in both files. Preserve property aliases, async handlers,
type conversion and sanitation order.

## Writers worth mapping when actually present

Search, filters, error messages, profile fields, filenames, document titles,
comments, rich-text blocks, Markdown links/images, imports, issue references,
activity metadata, notifications, embedded widgets, remote integration data and
AI-generated output can all become rendering inputs. Generated or signed data is
not automatically safe HTML. Access tokens and secrets are not needed as markers.

List create/edit/import/bulk paths separately where validation differs. A UI
restriction may not match the application's API, but use only observed routes
and actual authorization. Test parameter shapes/types only when the receiver
supports or unexpectedly coerces them; do not run an indiscriminate payload spray.

## Renderers and trust

Inventory detail, list, search snippet, preview, edit mode, print, export, archived
revision, notification and controlled moderation views. Record whether rendering
occurs on an authenticated origin, user-content origin, opaque sandbox, local
desktop page or server-side conversion process.

A document preview becoming HTML is not enough: who chooses it, who opens it,
what origin serves it and which credentials are available? A powerful renderer
you cannot lawfully reach remains a deferred assessment item.

## Prioritization

Prefer reachable transitions that change grammar or trust: text to HTML, HTML
to a JavaScript attribute, sanitized markup through another plugin, messages into
navigation or script loaders, privileged viewers consuming low-privilege content.
Do not prioritize based on unverified payout or competition statistics.

For each path set a small test budget and explicit stop condition: working
execution proof, demonstrated safe consumption for the tested case, missing
viewer authorization, or insufficient evidence. Keep browser/version and source
revision with the result so it can be reproduced.
