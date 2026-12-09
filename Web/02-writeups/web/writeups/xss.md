# XSS / DOM XSS

The useful CTF pattern is not merely reflection: it is the browser context,
sanitizer, bot, or client-side protocol that turns the payload into a flag leak.

## Quick reference

- **Typical sinks / entry points:** `innerHTML`, URL parameters, DOM templating, WebSocket messages, admin bots.
- **Detection signal:** attacker-controlled markup reaches an HTML sink or script-capable browser context.
- **Escalation path to flag:** steal an admin cookie, perform same-origin actions, or pivot through a bot.
- **Tooling:** browser devtools, Burp, DOM/source tracing, controlled callback server.

## Writeups

### 1. ChatUWU — Real World CTF 5th
- **Idea:** Abuse a client-side open redirect in the Socket.IO connection URL to connect the admin browser to an attacker-controlled Socket.IO server, then deliver HTML into an `innerHTML` sink and steal the admin cookie.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36057

### 2. DOM Validator — ångstromCTF 2019
- **Idea:** Stored XSS is deleted by a DOM checksum validator, so inject an element named `remove` to DOM-clobber `document.documentElement.remove()` and preserve the payload for the admin bot.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/14915

### 3. Magician — CTFZone 2018 Quals
- **Idea:** Use a short reflected XSS to load a same-origin iframe whose `srcdoc` is populated from persistent `window.name`, bypassing the payload-length and CSP constraints before submitting a privileged action.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10515

### 4. joe — Google CTF 2017 Quals
- **Idea:** Put a script URL in Joe’s stored name, then make the admin bot log into the attacker’s account through an ID-token link so the stored XSS runs in the admin context and leaks the flag cookie.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/6824

### 5. Cipher Preset Button — TSG CTF 2024
- **Idea:** Abuse an allowed `<base>` element to redirect the browser’s request for the result page to an attacker-controlled server, then use a controlled prefix oracle to recover the flag without direct script execution.
- **Difficulty:** high
- **Link:** https://ouuan.moe/post/2024/12/tsgctf-2024-web

### 6. Game Arcade — Google CTF 2024
- **Idea:** Exploit a double-hash validation bug in the sandbox origin, run attacker-controlled content under the game’s cookie-bearing origin, and use the resulting XSS to exfiltrate the administrator’s password from cookie/localStorage.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39221

### 7. Lost in Transliteration — Google CTF 2025
- **Idea:** Make a JavaScript response render as HTML with a non-ASCII charset, use the alternate encoding to evade the ASCII character filter and blacklist, then inject script to read the flag from localStorage.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40352

### 8. Purify — Mapna CTF 2024
- **Idea:** Trigger a WASM buffer overflow that changes the sanitizer’s `is_dangerous` function pointer to `escape_attr`, weakening DOMPurify enough to inject executable HTML/JavaScript.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38542

### 9. Securinets-TEKUP Ramadan CTF — 2025
- **Idea:** Bypass a duplicate-parameter sanitizer check, inject a `<base>` element through an unescaped template, and redirect a nonce-bearing script load to attacker-controlled JavaScript that reads the admin flag.
- **Difficulty:** high
- **Link:** https://khalil-420.github.io/ctf/2025/03/01/securinets-xss-challenge.html

### 10. ctf-wiki — LA CTF 2024
- **Idea:** Use stored XSS in an editable page, work around the logged-in admin’s view/edit distinction, and exfiltrate `/flag` through an image request allowed by the restrictive CSP.
- **Difficulty:** high
- **Link:** https://blog.bawolff.net/2024/02/la-ctf-write-up-ctf-wiki.html

### 11. corctf-challenge-dev — corCTF 2024
- **Idea:** Treat the CSP as a red herring and exploit a vulnerable Chrome extension loaded by the admin bot, registering a declarativeNetRequest rule that removes the CSP before reloading the stored XSS page.
- **Difficulty:** high
- **Link:** https://fireshellsecurity.team/corctf2024-challenge-dev/

### 12. Canvas — HITCON CTF 2023
- **Idea:** Escape a worker’s apparent global-scope restrictions through the default `this` binding, navigate to a same-origin blob URL with a meta redirect, and use a worker script to execute XSS under the main document’s origin.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#canvas-4-solves

### 13. blink — HITCON CTF 2023
- **Idea:** DOM-clobber `document.body` and `togglePopover` inside a sandboxed iframe so the victim’s `setInterval(target.togglePopover, ...)` call evaluates an attacker-controlled `javascript:` URL.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#blink-14-solves

### 14. SimpleCalc — SECCON CTF 2023
- **Idea:** Use a same-origin service worker to replace a CSP-protected JavaScript response, or exploit an oversized-header error page in a same-origin iframe, then fetch `/flag` with the required header and exfiltrate it.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#simplecalc-23-solves

### 15. Poemsss — CiberSec 0x2024
- **Idea:** Submit stored HTML/JavaScript in a poem, have the administrator review it, and use the resulting stored XSS to make same-origin requests to the admin dashboard and exfiltrate its flag-bearing content.
- **Difficulty:** high
- **Link:** https://xpnt0.github.io/posts/Web-Challenges-CTF-Cibersec-0x2024/

### 16. no-code — b01lersCTF 2025
- **Idea:** Inject a `<base>` element into a JSON-defined page to redirect relative script/resource URLs around the CSP, then use the admin bot’s flag cookie in an XSS chain to exfiltrate the secret.
- **Difficulty:** high
- **Link:** https://ctf.gg/blog/b01lersctf-2025/no-code

### 17. Reflected XSS protected by CSP, with CSP bypass — PortSwigger lab writeup
- **Idea:** Inject a semicolon into the reflected CSP report token, add `script-src-elem 'unsafe-inline'`, and execute reflected JavaScript despite the original `script-src 'self'` policy.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Cross-Site-Scripting/xss-30/

### 18. Strict CSP bypass with dangling markup — PortSwigger lab writeup
- **Idea:** Break out of a reflected email attribute, use a dangling `<base>`/link construct allowed by the page, and make the simulated victim navigate with the CSRF token exposed through `window.name`.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Cross-Site-Scripting/xss-29/

### 19. htmlsandbox — SekaiCTF 2024
- **Idea:** Exploit Chrome’s streamed-versus-non-streamed ISO-2022-JP parsing differential so the validator sees a safe CSP document while the admin bot sees executable HTML and XSS.
- **Difficulty:** high
- **Link:** https://blog.ankursundara.com/htmlsandbox-writeup/

### 20. QuickBlog — HTB Business CTF 2025
- **Idea:** Abuse a custom client-side Markdown parser to create stored XSS, then use browser-side DNS exfiltration to steal the admin session cookie.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/QuickBlog

### 21. Blackout Ops — HTB Business CTF 2025
- **Idea:** Bypass multipart validation with an SVG upload that carries an active script, turning an apparently image-only upload into stored XSS in the admin workflow.
- **Difficulty:** medium
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/Blackout%20Ops

### 22. Intigriti July 2025 XSS challenge
- **Idea:** Exploit the chat application’s unsafe HTML serialization in a Socket.IO/admin-bot flow, then use the bot’s cookie-bearing browser to execute script and retrieve the flag.
- **Difficulty:** high
- **Link:** https://skitty.xyz/blog/intigriti-0725/

### 23. DOM XSS in `document.write` — PortSwigger Web Security Academy
- **Idea:** Break out of an `img` attribute generated by `document.write` from `location.search`, then inject an SVG event handler through the search URL.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-document-write-sink

### 24. Reflected XSS through a WAF — PortSwigger Web Security Academy
- **Idea:** Enumerate permitted HTML tags and event attributes, then combine the surviving `body onresize` vector with an iframe delivery to execute `print()` without victim interaction.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-most-tags-and-attributes-blocked

### 25. DOM XSS in jQuery `href` sink — PortSwigger Web Security Academy
- **Idea:** Control the feedback page’s `returnPath` parameter, inject a `javascript:` URL into the back-link `href`, and execute code when the victim clicks the link.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-href-attribute-sink

### 26. Stored DOM XSS via one-shot replacement — PortSwigger Web Security Academy
- **Idea:** Exploit a sanitizer that calls `replace()` with a string and encodes only the first angle-bracket pair, then place a second unencoded pair containing an event handler in a stored comment.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-stored

### 27. Reflected XSS with all standard tags blocked — PortSwigger Web Security Academy
- **Idea:** Inject a custom HTML element with an autofocus-triggered event, bypassing a filter that blocks standard tags but permits custom ones.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-all-standard-tags-blocked

### 28. Reflected XSS with blocked event handlers and href — PortSwigger Web Security Academy
- **Idea:** Use SVG animation to assign a `javascript:` URL to an allowed anchor when ordinary event-handler and `href` payloads are filtered.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-event-handlers-and-href-attributes-blocked

### 29. DOM XSS through AngularJS expression injection — PortSwigger Web Security Academy
- **Idea:** Execute an AngularJS constructor expression inside a template context where angle brackets and quotes are HTML-encoded.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-angularjs-expression

### 30. Reflected XSS with CSP bypass — PortSwigger Web Security Academy
- **Idea:** Inject a CSP directive through a controllable report token, loosen `script-src-elem`, and execute the reflected script despite the original policy.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-csp-bypass

### 31. DOM XSS through jQuery selector and hashchange — PortSwigger Web Security Academy
- **Idea:** Trigger a vulnerable jQuery selector from a hashchange event and deliver the payload through an iframe whose source is modified after load.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-selector-hash-change-event

### 32. Reflected XSS with no encoding — PortSwigger Web Security Academy
- **Idea:** Inject a script directly into the search response where the application performs no contextual output encoding.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded

### 33. Reflected XSS with partial SVG allowlist — PortSwigger Web Security Academy
- **Idea:** Enumerate the remaining SVG tags and events accepted by a filter, then combine them into an executable reflected payload.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-some-svg-markup-allowed

### 34. JavaScript-string XSS with quote and backslash escaping — PortSwigger Web Security Academy
- **Idea:** Break out of a JavaScript string by closing the surrounding script element, bypassing escaping of single quotes and backslashes.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-single-quote-backslash-escaped

### 35. Reflected XSS in a canonical link tag — PortSwigger Web Security Academy
- **Idea:** Inject an `accesskey` and `onclick` attribute into a canonical tag, using a browser keyboard shortcut to trigger execution.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-canonical-link-tag

### 36. JavaScript-string XSS with escaped single quotes — PortSwigger Web Security Academy
- **Idea:** Neutralize the application’s escaped quote with an attacker-controlled backslash, then terminate the JavaScript string and call `alert`.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-double-quotes-encoded-single-quotes-escaped

### 37. The Phantom Thief — CAT Reloaded CTF 2025
- **Idea:** Submit feedback containing an event-handler payload to the administrator bot, then exfiltrate the bot’s cookie through an attacker-controlled webhook.
- **Difficulty:** medium
- **Link:** https://emp3r0r10.github.io/ctf%20writeups/CAT_Reloaded_CTF/

### 38. backdoor — UniVsThreats CTF 2025
- **Idea:** Turn a client-side injection into browser-devtools-protocol access, then chain XSS and SSRF to read local files from the headless browser environment.
- **Difficulty:** high
- **Link:** https://www.r4yan.com/blog/backdoor-univsthreatsctf2025

### 39. XSS via CSPT and Open Redirect — Intigriti August 2024 Challenge
- **Idea:** Chain client-side path traversal with an open redirect to load attacker-controlled JavaScript despite the application’s source restrictions, then execute XSS in the challenge origin.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=yGRRGUtT9MU

### 40. Multiple XSS — Defhawk CTF
- **Idea:** Solve three escalating reflected-DOM XSS levels by matching each payload to its sink and bypassing the level-specific filters and HTML/JavaScript context.
- **Difficulty:** medium
- **Link:** https://lsminusl.in/2026/03/28/defhawk-ctf-writeup-multiple-xss/

### 41. Masquerade-REVENGE — CODEGATE CTF 2025
- **Idea:** Obtain the required privileged state, then exploit a DOMPurify/HTML filtering bypass in the admin test route to execute JavaScript in the bot’s context.
- **Difficulty:** high
- **Link:** https://research.rewritelab.org/2025/08/25/%5BENG%5D%202025%20CODEGATE%20CTF%20Web%20Challenges%20Final%20Writeup/

### 42. Purify — Mapna CTF 2024 (alternate publication)
- **Idea:** Exploit a memory-corruption bug in the sanitizer’s WebAssembly helper to redirect a function pointer, weaken DOMPurify’s escaping, and inject executable HTML.
- **Difficulty:** high
- **Link:** https://www.ctfiot.com/158808.html

### 43. Notes — Securinets-TEKUP Ramadan CTF 2025 (author writeup)
- **Idea:** Smuggle a second duplicate parameter past the validation logic, inject a `<base>` element to hijack a nonce-bearing script URL, and execute XSS despite CSP.
- **Difficulty:** high
- **Link:** https://nanimokangaeteinai.hateblo.jp/entry/2024/01/23/091151

### 44. January 2025 challenge — Intigriti official writeup
- **Idea:** Chain URL-parser/path-traversal discrepancies with an attacker-controlled HTML response to reach an XSS sink and execute script in the challenge origin.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=Lt5hS-q2DqY

### 45. Warmdown — IERAE CTF 2025
- **Idea:** Abuse the Markdown renderer’s unsafe HTML path to inject script-capable markup, then use the admin bot’s cookie-bearing browser to retrieve the flag.
- **Difficulty:** medium
- **Link:** https://gmo-cybersecurity.com/blog/ierae-ctf-2025-writeup-web/

### 46. CTF Challenge 0824 — Intigriti August 2024
- **Idea:** Bypass the Markdown/DOMPurify filtering boundary through a debug JSON representation, then deliver blind XSS to the challenge bot.
- **Difficulty:** high
- **Link:** https://jorenverheyen.github.io/Intigriti-August-2024/intigriti_august_2024.pdf

### 47. hptla — LA CTF 2023
- **Idea:** Inject an event-handler XSS into a short list item, use URL fragments to bypass payload-length limits, and exfiltrate the admin cookie through a bot visit.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36192

### 48. Baby XSS again — HKCERT 2023
- **Idea:** Host JavaScript on an allowed paste service, abuse the challenge’s `src` parameter, and make the admin bot load a payload that sends its cookie to a webhook.
- **Difficulty:** medium
- **Link:** https://sportshead.dev/2023/11/15/hkcert23/

### 49. GoSweeper — openECSC 2024 Round 2
- **Idea:** Combine a client-side injection with redirect behavior and XS-Leak side channels to infer the protected state from the admin bot despite browser policy restrictions.
- **Difficulty:** high
- **Link:** https://diogotc.com/blog/openecsc-round2-writeup-gosweeper/

### 50. picoCTF 2024 web rundown
- **Idea:** Reverse-engineer the browser-based challenge’s element-combination logic to construct an XSS object, then use the admin-bot flow to retrieve the flag.
- **Difficulty:** high
- **Link:** https://voxal.dev/blog/pico-2024-web
