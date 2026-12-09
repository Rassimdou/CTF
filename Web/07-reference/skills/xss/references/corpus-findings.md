# Report-derived rendering paths

These are lessons from individually read cached report text, not results of
keyword matching or claims of current exploitability. Sources below are
historical HackerOne disclosures. Attachments were not inspected and the
applications were not retested. An observed report claim is not a local proof.
Use the source to form a hypothesis, then establish the current rendering path.

## Follow each field beyond its primary page

| Historical source | Reported path | Controlled assessment lesson |
| --- | --- | --- |
| [2617](https://hackerone.com/reports/2617) | Stored post title/body → public share view | Compare private editor, saved view and public share renderer; use controlled viewers. |
| [2639](https://hackerone.com/reports/2639) | Profile name → helpdesk ticket display | A safe profile page does not establish safe helpdesk rendering. Only the reporter's own viewing context was established; do not assume administrator execution. |
| [2625](https://hackerone.com/reports/2625) | Uploaded filename → clicked title/image in group | File metadata and file bytes have different consumers. Preserve the click prerequisite and viewer permissions. |
| [7882](https://hackerone.com/reports/7882), [7886](https://hackerone.com/reports/7886) | Project name → recent visits and invitation requests | Trace one stored field into listings and workflow states; do not automatically count two renderers as two root causes. |
| [7887](https://hackerone.com/reports/7887) | Translator name → administrator invitation approval | Model who writes and who approves. Validate only with an explicitly authorized administrator test account. |
| [6409](https://hackerone.com/reports/6409), [6412](https://hackerone.com/reports/6412) | Class name → activity reload and grid | Trigger the actual delayed view, not just immediate submission. Exact template source was not available in these bodies. |
| [9774](https://hackerone.com/reports/9774) | Integration branch setting → saved configuration | Record integration-management privilege; own-settings execution does not establish lower-privilege delivery. |

For each path, record writer role, stored object, transformation, viewer role,
trigger, origin and cleanup. Start with a unique inert marker. Do not populate
real support queues, invitation inboxes or public broadcasts to discover viewers.

## Imported metadata is an independent input boundary

Photo album names from Facebook entered a photo picker in
[6002](https://hackerone.com/reports/6002). Imported Gmail contact names were
implicated in [7913](https://hackerone.com/reports/7913), but that short report
does not identify the exact consumer. GitHub gist filenames reached Slack
raw/new-window views in [11073](https://hackerone.com/reports/11073).

Inventory third-party titles, names, filenames and descriptions separately from
first-party form inputs. Authentication of the integration authenticates the
transport or service, not the safety of each user's text. Compare preview,
expanded, raw, new-window, search and notification renderers. Use an owned
upstream object and owned downstream viewer; stop at a harmless local marker.
Do not invent a DOM sink when a report supplies only a field name.

## Transformations and interaction alter the result

- [4561](https://hackerone.com/reports/4561) describes an onboarding autolink
  followed by a click. [4114](https://hackerone.com/reports/4114) describes URL
  whitespace handling in an editor setting. Trace formatting, normalization and
  scheme handling in order. Neither report establishes a general no-click chain.
- [7121](https://hackerone.com/reports/7121) describes paste behavior changing
  with a leading newline. Compare clipboard types, leading whitespace, parsing
  and post-paste serialization; the report does not prove a particular regex.
- [9735](https://hackerone.com/reports/9735) puts script-like content in a query
  parameter **name**. Include keys in input mapping, but this request-only body
  lacks response or browser proof. Do not reproduce its historical credentials.
- [2926](https://hackerone.com/reports/2926) concerns a textarea boundary in own
  preferences. Preserve the RCDATA context and own-session limitation; a useful
  parser lesson is not automatically a cross-user vulnerability.
- [321](https://hackerone.com/reports/321) describes user-agent-dependent CSP
  omission interacting with CDN caching. Compare effective headers and cache
  variants on controlled infrastructure. Missing CSP alone does not prove XSS,
  and shared-cache poisoning is not authorized by a normal account test.

## Evidence traps observed in actual reports

**Resolved does not mean independently demonstrated.** Reports
[12457](https://hackerone.com/reports/12457) and
[12506](https://hackerone.com/reports/12506) discuss missing `nosniff`, without
attacker-controlled response bytes or execution evidence. Their similar wording
does not establish the same affected asset. Informative
[5204](https://hackerone.com/reports/5204) discusses cookie flags, not proven XSS.

**Distinct records can describe one issue.**
[477](https://hackerone.com/reports/477) explicitly resubmits
[275](https://hackerone.com/reports/275) for payment under another account.
[4638](https://hackerone.com/reports/4638) points to
[4550](https://hackerone.com/reports/4550) as its original. Canonical URL
deduplication cannot detect these semantic relationships. Do not count them as
independent XSS precedents; the 275/477 issue is a routing collision, not XSS.

**A title is not a mechanism.**
[2652](https://hackerone.com/reports/2652),
[9391](https://hackerone.com/reports/9391) and
[10297](https://hackerone.com/reports/10297) rely on missing or uninspected
visual evidence. Retain the gap instead of reconstructing an imagined exploit.

**Historical prerequisites matter.**
[9522](https://hackerone.com/reports/9522) and
[10373](https://hackerone.com/reports/10373) depend on Flash. The latter involves
JSONP prefix control and plugin-mediated cross-origin behavior, not a universal
modern HTML XSS recipe. [9148](https://hackerone.com/reports/9148) is explicitly
Internet Explorer specific. Do not transfer old payloads, prevalence estimates
or browser behavior to a current deployment without fresh primary evidence.

## Additional lessons from the next full-text batches

**Secondary dialogs are independent consumers.** File names/titles reach delete
and property dialogs in [38890](https://hackerone.com/reports/38890); collection
names reach tax-override deletion in [62427](https://hackerone.com/reports/62427).
Forum titles reach image enlargement in [59015](https://hackerone.com/reports/59015).
Reproduce the dialog opening in staging without completing destructive actions.
The first report explicitly describes an incomplete earlier fix; check neighboring
renderers after fixing a list view.

**Input may originate in another application.** Google Play titles enter an ad
builder in [27846](https://hackerone.com/reports/27846). A site-grading tool renders
the inspected website's image source in a warning in
[56779](https://hackerone.com/reports/56779). A diagnostic result is still untrusted
text, even if a trusted backend fetched and analyzed it.

**Method and state change the path.**
[31187](https://hackerone.com/reports/31187) describes POST reaching a style context
that GET filtering protected, with a historical Firefox/Chrome difference.
[42393](https://hackerone.com/reports/42393) requires a fresh session.
[50134](https://hackerone.com/reports/50134) requires no Referer, a follow action,
then a return-link click. Preserve these prerequisites in tests instead of
reducing each finding to a standalone URL.

**JSON safety has multiple boundaries.**
[47280](https://hackerone.com/reports/47280) includes a vendor explanation of keys
losing HTML-safe escaping when serialized into an inline script, while values
were escaped. Test both keys and values and the containing HTML grammar.
[49652](https://hackerone.com/reports/49652) describes historical React interpreting
non-string JSON fields as element objects. Its demonstrated arbitrary HTML does
not prove modern React behaves identically or that CSP was bypassed. Validate
types before rendering, not only dangerous string characters.

**Safe text can become unsafe after another insertion.**
[65284](https://hackerone.com/reports/65284) supplies vendor code where sanitizer
output is parsed, `textContent` decodes an entity, and the result later reenters
HTML. Text extraction itself is not XSS: the later HTML interpretation is the
critical step. The vendor explicitly excluded its general SDKs; only classic
map share pages were affected. Do not generalize the affected-product scope.

**A customer's referrer is not a trusted admin link.**
[55842](https://hackerone.com/reports/55842) describes a completed order carrying
a script-scheme referrer into an administrator's clickable view. Use an owned
order and explicitly authorized admin viewer, with no real payment required in
the fixture. An admin click is part of the proof, not a detail to omit.

**Keep negative evidence.** The author of
[41758](https://hackerone.com/reports/41758) explicitly had not achieved JavaScript
execution in a key label. [45368](https://hackerone.com/reports/45368) only showed
FTP bypassing a title-input restriction. Neither becomes confirmed XSS because
the record is resolved. [49935](https://hackerone.com/reports/49935) concerns UJS
declarative actions forwarding a CSRF token across origins; record that effect
separately from arbitrary inline script execution.

## Derive the next controlled assessment

Write: source URL → supported historical mechanism → stated prerequisites →
current application analogue → controlled observation → bounded conclusion.
If any link is missing, label it unknown. Maintain negative examples in the skill
so Claude learns when a plausible payload or accepted title is insufficient.
