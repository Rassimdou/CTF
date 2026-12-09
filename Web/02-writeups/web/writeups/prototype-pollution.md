# Prototype Pollution

Prototype pollution challenges usually expose a recursive merge, object-path
setter, or unsafe deserialiser. The winning move is to turn a writable path
into a property inherited by a security-sensitive object, then find the
application-specific gadget that consumes it.

## Quick reference

- **Typical sinks / entry points:** `__proto__`, `constructor.prototype`, deep merge, lodash, query-string parsers.
- **Detection signal:** a property added to one object appears on unrelated objects.
- **Escalation path to flag:** authorization/property confusion, template or command options, or a Node.js RCE gadget.
- **Tooling:** browser console, Burp Repeater, source review, gadget search.

---

## Writeups

### 1. Blueprint — redpwnCTF 2019
- **Idea:** Abuse vulnerable lodash `defaultsDeep` to write `public` onto `Array.prototype`, making a private blueprint appear in the public listing.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/16201

### 2. Air Pollution — SecurityMB October 2021
- **Idea:** Chain server-side prototype pollution through the application’s object merge into a command-execution gadget, with the per-request reset forcing a careful multi-step exploit.
- **Difficulty:** high
- **Link:** https://www.creastery.com/blog/securitymb-october-2021-prototype-pollution-challenge/

### 3. Required Notes — bi0sCTF 2024
- **Idea:** Abuse server-side prototype pollution in `protobufjs` CVE-2023-36665 through a writable `.proto` file, then reach an EJS gadget for RCE; the writeup also discusses predicting `Math.random()` note IDs.
- **Difficulty:** high
- **Link:** https://mireactf.ru/posts/bios_web/

### 4. Anozer Blog — PwnMe Qualifications 2023
- **Idea:** Exploit Python class pollution in the blog’s recursive merge path, then combine the polluted attribute with the template engine to reach server-side code execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36991

### 5. Biohazard — Google CTF 2023
- **Idea:** Pollute a Node object through nested JSON fields, then use the resulting inherited property to bypass the Closure-based XSS defenses in the bio rendering flow.
- **Difficulty:** high
- **Link:** https://flyme2bluemoon.github.io/blog/posts/gctf-2023-web-biohazard/

### 6. Python Prototype Pollution — DownUnderCTF 2024
- **Idea:** Abuse a Python merge operation to inject `class`/`init`/`global` properties and reach the flag through Python’s class namespace, demonstrating a non-JavaScript class-pollution variant.
- **Difficulty:** medium
- **Link:** https://www.cyberdonald.com/post/downunderctf-web-co2

### 7. OnlyFreights — ALLES! CTF 2020
- **Idea:** Pollute Node child-process options through `env` and `shell`, set `NODE_OPTIONS=--require /proc/self/environ`, and turn a later `ps` spawn into JavaScript command execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23294

### 8. All The Little Things — Google CTF 2020
- **Idea:** Use JSON prototype pollution to alter the user theme, then combine it with DOM clobbering and a bot visit to exfiltrate a private note despite CSP.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23060

### 9. Captivating Canvas Contraption — SekaiCTF 2025
- **Idea:** Walk JavaScript prototypes from WebAssembly imports, manipulate the `__proto__` descriptor, and use object/property introspection to reach `document.cookie` despite the restricted browser environment.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40410

### 10. corctf-challenge-dev — corCTF 2024
- **Idea:** Inject dotted form keys into a browser extension’s serializer, use Lodash `merge` to alter a declarativeNetRequest rule, and exploit the object-merge/prototype-pollution path to remove CSP before triggering the XSS sink.
- **Difficulty:** medium
- **Link:** https://cor.team/posts/corctf-2024-corctf-challenge-dev/

### 11. node-ppjail — SECCON CTF 2023
- **Idea:** Pollute a Node.js prototype with a callable callback under an internal queue key, then trigger the runtime’s error/inspection path so the polluted function executes and reaches `child_process`.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#node-ppjail-5-solves

### 12. deno-ppjail — SECCON CTF 2023
- **Idea:** Adapt prototype pollution to Deno-specific gadgets, using inherited `return`/error properties (including the `cause` plus `circular.get` path) to execute code inside the jail.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#deno-ppjail-2-solves

### 13. Harmony — HITCON CTF 2023
- **Idea:** Use an Electron `file://` origin plus a `.localhost` hostname to bypass URL filtering, load same-origin local content, and combine the resulting access with prototype pollution for RCE.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#harmony-2-solves

### 14. ask-me-anything — HackPack CTF 2024 LLM Edition
- **Idea:** Pollute the Node.js prototype through an unsafe recursive clone of attacker-controlled prompt data, then set `spawnSync`-relevant inherited properties such as `NODE_OPTIONS` and `env` to reach code execution.
- **Difficulty:** high
- **Link:** https://powerpuffpwn.de/writeup/2024/04/13/ctf2024.hackpack.club.html

### 15. pp4 — SECCON CTF 13 Quals
- **Idea:** Abuse a recursive object clone to pollute the Node.js prototype, then combine the polluted state with a deliberately constrained four-character flag-reading step to bypass the challenge’s jail.
- **Difficulty:** high
- **Link:** https://qiita.com/claustra01/items/82f1741cab1b17cc79fe

### 16. Server-side prototype pollution to RCE — PortSwigger lab writeup
- **Idea:** Pollute `Object.prototype` through a JSON address merge, identify the maintenance-job child-process gadget, and inject `execArgv`/`NODE_OPTIONS` so a later job executes an arbitrary command.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Prototype-Pollution/prototype-9/

### 17. Exfiltrating data via server-side prototype pollution — PortSwigger lab writeup
- **Idea:** Pollute inherited child-process options in an address update, trigger a later asynchronous job, and use the resulting process gadget to send sensitive application data to an attacker-controlled endpoint.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Prototype-Pollution/prototype-10/

### 18. co2v2 — DownUnderCTF 2024
- **Idea:** Use Python class pollution to alter inherited application state, then chain the polluted state into stored XSS and bypass the challenge’s CSP.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/DownUnderCTF-2024/web/co2v2/

### 19. SNOWfall — San Diego CTF 2024
- **Idea:** Reach a server-side prototype-pollution primitive through JSON/object merging and turn polluted inherited properties into a privileged server-side action.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/San-Diego-CTF-2024/Web/SNOWfall/

### 20. no-code — b01lersCTF 2025
- **Idea:** Pollute `__proto__.children` through a custom query parser, inject a `<base>` element, and bypass Trusted Types/CSP by redirecting a later relative script load to attacker infrastructure.
- **Difficulty:** high
- **Link:** https://ctf.gg/blog/b01lersctf-2025/no-code

### 21. novacore client-side prototype pollution — HTB Business CTF 2025
- **Idea:** Chain DOM clobbering and client-side path traversal into a polluted object, then reach an unsafe `eval` sink and bypass CSP for code execution.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/novacore

### 22. Captivating Canvas Contraption — SekaiCTF 2025
- **Idea:** Abuse JavaScript prototype access exposed through a WebAssembly-to-JavaScript sandbox boundary, walk built-in prototypes and descriptors to recover `document.cookie`, then redirect it to an attacker endpoint.
- **Difficulty:** extreme
- **Link:** https://blog.badat.dev/blog/captivating-canvas-contraption/

### 23. Client-side prototype pollution via browser APIs — PortSwigger Web Security Academy
- **Idea:** Inject `__proto__[value]` through the query-string source, bypass a flawed `Object.defineProperty` patch, and use the inherited value as a dynamic script URL to trigger DOM XSS.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/prototype-pollution/client-side/browser-apis/lab-prototype-pollution-client-side-prototype-pollution-via-browser-apis

### 24. Server-side prototype pollution to RCE — PortSwigger Web Security Academy
- **Idea:** Pollute `Object.prototype` through JSON merging, identify the admin-triggered child-process gadget, and inject command-related properties so Node executes a command server-side.
- **Difficulty:** extreme
- **Link:** https://portswigger.net/web-security/prototype-pollution/server-side/lab-remote-code-execution-via-server-side-prototype-pollution

### 25. DOM XSS via client-side prototype pollution — PortSwigger Web Security Academy
- **Idea:** Pollute `Object.prototype` through a query-string source and identify a client-side gadget that turns an inherited property into JavaScript execution.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/prototype-pollution/client-side/lab-prototype-pollution-dom-xss-via-client-side-prototype-pollution

### 26. Prototype pollution in a third-party library — PortSwigger Web Security Academy
- **Idea:** Use a URL fragment to pollute a third-party library’s prototype and activate its hidden DOM-XSS callback gadget.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/prototype-pollution/client-side/lab-prototype-pollution-client-side-prototype-pollution-in-third-party-libraries

### 27. Privilege escalation via server-side prototype pollution — PortSwigger Web Security Academy
- **Idea:** Inject a server-side prototype property that changes an Express application’s authorization decision and exposes administrator functionality.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/prototype-pollution/server-side/lab-privilege-escalation-via-server-side-prototype-pollution

### 28. Co2 — DownUnderCTF 2024
- **Idea:** Trace a recursive merge in the Python web challenge, inject `class`/`__init__`/`__globals__` properties through prototype-pollution-like object mutation, and reach the flag path.
- **Difficulty:** high
- **Link:** https://www.cyberdonald.com/post/downunderctf-web-co2#entry-28

### 29. required notes — bi0sCTF 2024
- **Idea:** Pollute a server-side object through the note parameters, use the resulting error-based oracle to observe the polluted state, and iteratively recover the flag.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/bi0sCTF-2024/Web-Exploitation/required-notes/

### 30. ezpollute — NewStar CTF 2024
- **Idea:** Abuse an unsafe JavaScript merge to add inherited process options, then chain prototype pollution into a child-process web-shell/RCE primitive.
- **Difficulty:** high
- **Link:** https://newstar.wiki/wp/2024/week4/web/ezpollute

### 31. Blueprint — redpwnCTF 2019
- **Idea:** Identify a merge operation that accepts attacker-controlled `__proto__` keys, pollute a prototype property used by the application, and turn the polluted state into the challenge’s web exploit.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/16201#entry-31

### 32. Easy Mergers — UTCTF 2024
- **Idea:** Supply `__proto__` through the company-attribute merge to overwrite the child-process command used by `absorbCompany`, turning prototype pollution into command execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39045

### 33. Circuitous Vertex Enigma — ISC2 Singapore Chapter CTF
- **Idea:** Pollute a vulnerable Vue/Collection object through CVE-2023-26113, then use the inherited property as an XSS gadget against the administrator bot.
- **Difficulty:** high
- **Link:** https://ssmct.org/writeups/view/circuitous-vertex-enigma-24

### 34. ProtoGrader — Grey Cat The Flag 2024 Finals
- **Idea:** Pollute the server-side object’s `size` property through `util.copy`, bypass the intended hex-string length handling, and use the resulting memory/WASM primitive to recover the flag.
- **Difficulty:** extreme
- **Link:** https://ssmct.org/writeups/view/protograder-2

### 35. Prototype pollution chain in the HTB Business CTF 2025 web set
- **Idea:** Inject `__proto__.length` into a front-end error object, combine cache smuggling and client-side path traversal, then reach a stored XSS/SSTI chain in the admin context.
- **Difficulty:** extreme
- **Link:** https://jp.security.ntt/insights_resources/tech_blog/htb-business-ctf-2025-writeup-web/

### 36. Find my Location — FooBar CTF
- **Idea:** Abuse a client-side object merge to pollute a prototype property consumed by the location feature, then use the resulting DOM behavior to retrieve the flag.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=WbSA8b1JNZA

### 37. all the little things — Google CTF 2020
- **Idea:** Pollute a user object through `Object.assign`, combine the inherited property with DOM clobbering, and reach a callback/XSS chain in the private-note bot.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23117

### 38. Python Prototype Pollution — DownUnderCTF 2024
- **Idea:** Abuse a Python object merge to inject class/global properties, then leverage the polluted state to reach the flag-reading execution path.
- **Difficulty:** high
- **Link:** https://www.cyberdonald.com/post/downunderctf-web-co2#entry-38

### 39. Fruit Store — TJCTF 2022
- **Idea:** Identify unsafe JavaScript object merging in the fruit-store API, set an inherited property through prototype pollution, and use the application gadget to obtain the flag.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=MzlZIJjqsVE

### 40. Blueprint — redpwnCTF 2019
- **Idea:** Inject a `__proto__` property into the blueprint object, confirm that new arrays inherit the polluted value, and use the resulting logic change to pass the flag check.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/16201#entry-40

### 41. sanity — Amateurs CTF 2023
- **Idea:** Chain DOM clobbering into prototype pollution, then use the polluted callback and admin-bot browser to execute XSS and steal the protected cookie.
- **Difficulty:** high
- **Link:** https://www.youtube.com/live/AO7CDquZ690

### 42. Biohazard — Google CTF 2023
- **Idea:** Pollute the browser-side object used for editor configuration, redirect it to attacker-controlled JavaScript, and combine the result with the challenge’s sanitization boundary.
- **Difficulty:** high
- **Link:** https://flyme2bluemoon.github.io/blog/posts/gctf-2023-web-biohazard/#entry-42

### 43. CO2 — DownUnderCTF 2024 (video writeup)
- **Idea:** Abuse a recursive Python merge to inject class/global properties and alter the process state used by the flag check.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=zT69dR78Wug

### 44. CO2 — DownUnderCTF 2024 (alternate analysis)
- **Idea:** Trace the Python class-pollution primitive from feedback data through the merge routine to overwrite a flag-related global.
- **Difficulty:** high
- **Link:** https://notes.landon.pw/notes/ctf/ductf/2024/co2

### 45. Panda Memo — CakeCTF 2022
- **Idea:** Chain a Node.js console-table prototype pollution bug with a second unsafe property lookup, then poison the Mustache template cache to disclose the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/35154

### 46. vm-calc — DiceCTF 2022
- **Idea:** Pollute an object used by a VM calculator and pivot from inherited properties into a sandbox escape.
- **Difficulty:** high
- **Link:** https://sekai.team/blog/dice-ctf-2022/vm-calc/

### 47. Universal prototype-pollution gadgets in JavaScript runtimes
- **Idea:** Explore how polluted properties become dangerous only when a runtime gadget consumes them, with validated Node.js/Deno command-execution and privilege-impact cases.
- **Difficulty:** high
- **Link:** https://arxiv.org/abs/2407.10812

### 48. Polluting template-engine caches — Panda Memo author writeup
- **Idea:** Use inherited numeric properties to obtain unauthorized memo control, then mutate a Mustache parser cache through prototype pollution.
- **Difficulty:** high
- **Link:** https://ptr-yudai.hatenablog.com/entry/2022/09/04/230612

### 49. Node.js prototype pollution and VM escape — Anheng Cup
- **Idea:** Pollute prototype-controlled calculator parameters and combine the resulting object confusion with Node.js VM behavior to escape the intended sandbox.
- **Difficulty:** high
- **Link:** https://guokeya.github.io/post/TNTpg4W40/

### 50. Blueprint — redpwnCTF 2019 (original writeup)
- **Idea:** Poison Lodash’s deep-default merge through `constructor.prototype`, set an inherited property on every blueprint, and make the application reveal the private flag.
- **Difficulty:** high
- **Link:** https://posts.xh4h.com/js/2019/08/16/prototype_pollution.html
