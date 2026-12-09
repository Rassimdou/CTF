# Uploads, SVG and isolated rendering

## Establish the document context

An uploaded file's extension is not its execution context. Capture response
Content-Type, Content-Disposition, nosniff, CSP, URL origin, frame sandbox,
embedding element and actual browser behavior. Image decoding, top-level
navigation, object/frame rendering and srcdoc have different semantics.

An SVG loaded as an image is not equivalent to the same bytes navigated as an
active SVG document. Test both only when reachable and authorized. A script
inside a downloaded file opened locally is not proof of execution in the
application's authenticated origin.

Use a harmless owned file with a local code marker. Do not collect real account
cookies, upload polyglots across unrelated services or inject a shared preview
queue without designated test viewers.

## Origin and capability

Compare the content origin with the main application and any sensitive
same-origin APIs. Script execution in a user-content domain may be intentionally
allowed. Determine whether it violates that domain's contract and whether
credentials, privileged messages or parent DOM access cross isolation.

Record unique/opaque sandbox origin behavior rather than trusting the visible
URL. The [iframe documentation](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/iframe)
describes the distinctions among sandbox capabilities. Do not automatically
claim a sandbox escape from the mere presence of allow-scripts; show a prohibited
capability. A same-origin unsandboxed srcdoc document requires different analysis.

## Pipeline variants

Map upload -> scanner -> thumbnail/converter -> metadata -> preview -> download.
Filenames, captions and metadata can reach HTML even if file contents never do.
A callback from a server-side converter does not prove browser XSS. Server
rendering or SSRF findings remain separate unless the browser chain is shown.

Archives, PDF viewers and office-document previews may use dedicated origins or
conversion tools. Test only their observed HTML/UI interface and owned data;
this skill does not authorize native-code exploitation of parsers.

## Email and native clients

HTML email injection can be an integrity issue without script execution. Record
the actual mail client or webmail rendering path, not a generic browser open of
the source. Use local mail fixtures; do not send deceptive email to people.

For desktop/mobile webviews, record the app build, effective origin, navigation
rules and exposed bridges. Web content execution is not native command execution.
A bridge capability needs separate source/runtime proof and explicit scope.
Do not assume all Electron applications enable Node integration.

## Repair

Where active content is unnecessary, serve a safe representation or download
under appropriate headers. Where user-controlled active content is intentional,
isolate it from authenticated application authority and validate bridges.
Also fix metadata renderers. Regress actual supported embedding modes, not only
an extension denylist or a successful file upload response.
