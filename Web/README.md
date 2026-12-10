# CTF — web exploitation notes, one place, offline

Everything from `Web_Pentesting`, the CTF cheatsheets and writeups, the PortSwigger KB,
PayloadsAllTheThings, the CSS-injection course, the skill references and past CTF solves.
No AI needed: open the index or grep.

```bash
./s jinja2 __globals__      # full-text search, all words on the same line
./s -l "php://filter"       # just the files that mention it
./s -f smuggling            # find files by name
./s -c patt "polyglot"      # search one collection only
```

- **[01-cheatsheets/00-STUCK.md](01-cheatsheets/00-STUCK.md)** — stuck? 15-minute reset routine, Google/GitHub search strings, source-review greps.
- **[scripts/](scripts/README.md)** — ready-to-run exploit templates (blind extractor, race sender, exfil listener, JWT, Flask session, hash extension, padding oracle, Werkzeug PIN).
- **[INDEX.md](INDEX.md)** — every doc grouped by bug class (38 classes). Start here when you know the class.
- `python3 bin/mkindex.py` regenerates it after you add notes.

## First look, by class

| Class | Cheatsheet | Writeup | Payload list |
|---|---|---|---|
| XSS / CSP | [xss](01-cheatsheets/ctf-cheatsheets/web/xss.md) · [adv. XSS+CSP](01-cheatsheets/webctf/advanced_xss_csp_cheatsheet.md) | [xss](02-writeups/web/writeups/xss.md) | [PATT](05-PayloadsAllTheThings/XSS%20Injection/) |
| CSS injection | [payloads](01-cheatsheets/ctf-cheatsheets/web/css-injection.md) · [course.html](06-courses/css-injection/course.html) · [research](06-courses/css-injection/research/) | — | [PATT](05-PayloadsAllTheThings/CSS%20Injection/) |
| Prototype pollution | [pp](01-cheatsheets/ctf-cheatsheets/web/prototype-pollution.md) · [pp ctf](01-cheatsheets/webctf/prototype_pollution_cheatsheet.md) | [pp](02-writeups/web/writeups/prototype-pollution.md) | [PATT](05-PayloadsAllTheThings/Prototype%20Pollution/) |
| SQLi | [sqli](01-cheatsheets/ctf-cheatsheets/web/sql-injection.md) · [sqli ctf](01-cheatsheets/webctf/sqli_ctf_cheatsheet.md) | [sqli](02-writeups/web/writeups/sql-injection.md) | [PATT](05-PayloadsAllTheThings/SQL%20Injection/) |
| NoSQLi | [nosqli ctf](01-cheatsheets/webctf/nosqli_ctf_cheatsheet.md) | [nosql](02-writeups/web/writeups/nosql-injection.md) | [PATT](05-PayloadsAllTheThings/NoSQL%20Injection/) |
| SSTI | [ssti](01-cheatsheets/ctf-cheatsheets/web/ssti.md) · [ssti ctf](01-cheatsheets/webctf/ssti_cheatsheet.md) | [ssti](02-writeups/web/writeups/ssti.md) | [PATT](05-PayloadsAllTheThings/Server%20Side%20Template%20Injection/) |
| Command injection | [cmdi](01-cheatsheets/ctf-cheatsheets/web/command-injection.md) | [cmdi](02-writeups/web/writeups/command-injection.md) | [PATT](05-PayloadsAllTheThings/Command%20Injection/) |
| SSRF | [ssrf](01-cheatsheets/ctf-cheatsheets/web/ssrf.md) · [csrf+ssrf](01-cheatsheets/webctf/csrf_ssrf_cheatsheet.md) | [ssrf](02-writeups/web/writeups/ssrf.md) | [PATT](05-PayloadsAllTheThings/Server%20Side%20Request%20Forgery/) |
| XXE | [xxe](01-cheatsheets/ctf-cheatsheets/web/xxe.md) · [hands-on](06-courses/xxe/XXE_HANDS_ON.md) | [xxe](02-writeups/web/writeups/xxe.md) | [PATT](05-PayloadsAllTheThings/XXE%20Injection/) |
| LFI / traversal | [lfi/rfi](01-cheatsheets/webctf/lfi_rfi_path_traversal_cheatsheet.md) | [lfi](02-writeups/web/writeups/path-traversal-lfi.md) | [PATT](05-PayloadsAllTheThings/File%20Inclusion/) |
| File upload | [upload](01-cheatsheets/ctf-cheatsheets/web/file-upload.md) · [upload ctf](01-cheatsheets/webctf/fileupload_ctf_cheatsheet.md) | [upload](02-writeups/web/writeups/file-upload.md) | [PATT](05-PayloadsAllTheThings/Upload%20Insecure%20Files/) |
| Deserialization | [deser](01-cheatsheets/ctf-cheatsheets/web/deserialization.md) · [deser ctf](01-cheatsheets/webctf/deserialization_ctf_cheatsheet.md) | [deser](02-writeups/web/writeups/deserialization.md) | [PATT](05-PayloadsAllTheThings/Insecure%20Deserialization/) |
| Web crypto (length extension, padding oracle, ECB/CBC, weak PRNG) | [web-crypto](01-cheatsheets/ctf-cheatsheets/web/web-crypto.md) · [scripts](scripts/README.md) | [crypto writeups](02-writeups/other/crypto/writeups/) | — |
| Auth / JWT / OAuth | [auth-jwt-oauth](01-cheatsheets/ctf-cheatsheets/web/auth-jwt-oauth.md) · [jwt_forge.py](scripts/jwt_forge.py) | [auth](02-writeups/web/writeups/authentication.md) | [PATT JWT](05-PayloadsAllTheThings/JSON%20Web%20Token/) |
| IDOR / access control | [notes](03-Web_Pentesting/server-side/Access-Control/) | [idor](02-writeups/web/writeups/access-control-idor.md) | [PATT](05-PayloadsAllTheThings/Insecure%20Direct%20Object%20References/) |
| Race | [race](01-cheatsheets/ctf-cheatsheets/web/race-condition.md) · [race.py](scripts/race.py) | [logic+race](02-writeups/web/writeups/business-logic-race.md) | [PATT](05-PayloadsAllTheThings/Race%20Condition/) |
| Smuggling | [smuggling](01-cheatsheets/ctf-cheatsheets/web/request-smuggling.md) · [PortSwigger](04-portswigger-kb/HTTP-request-smuggling/) | [smuggling](02-writeups/web/writeups/request-smuggling.md) | [PATT](05-PayloadsAllTheThings/Request%20Smuggling/) |
| Cache | [cache](01-cheatsheets/ctf-cheatsheets/web/cache-attacks.md) · [cache ctf](01-cheatsheets/webctf/web_cache_cheatsheet.md) | [cache](02-writeups/web/writeups/cache-poisoning.md) | [PATT](05-PayloadsAllTheThings/Web%20Cache%20Deception/) |
| CSRF / CORS | [csrf](01-cheatsheets/ctf-cheatsheets/web/csrf.md) | [csrf](02-writeups/web/writeups/csrf.md) · [cors](02-writeups/web/writeups/cors.md) | [PATT](05-PayloadsAllTheThings/Cross-Site%20Request%20Forgery/) |
| GraphQL | [graphql](01-cheatsheets/ctf-cheatsheets/web/graphql.md) · [manual checklist](07-reference/checklists/graphql-manual-hunting.md) | [graphql](02-writeups/web/writeups/graphql.md) | [PATT](05-PayloadsAllTheThings/GraphQL%20Injection/) |
| WebSockets | [notes](03-Web_Pentesting/WebSockets/) | [ws](02-writeups/web/writeups/websockets.md) | [PATT](05-PayloadsAllTheThings/Web%20Sockets/) |
| PHP tricks / type juggling | [php-tricks](01-cheatsheets/ctf-cheatsheets/web/php-tricks.md) | — | [PATT](05-PayloadsAllTheThings/Type%20Juggling/) |
| Python / Flask / Django | [python-flask-tricks](01-cheatsheets/ctf-cheatsheets/web/python-flask-tricks.md) · [flask_session.py](scripts/flask_session.py) · [werkzeug_pin.py](scripts/werkzeug_pin.py) | — | — |
| Node.js / Express | [nodejs-tricks](01-cheatsheets/ctf-cheatsheets/web/nodejs-tricks.md) | — | — |
| Bot challenges, DOM clobbering, postMessage, XS-leaks, dangling markup | [client-side-beyond-xss](01-cheatsheets/ctf-cheatsheets/web/client-side-beyond-xss.md) · [bot.html](scripts/www/bot.html) | — | [PATT XS-Leak](05-PayloadsAllTheThings/XS-Leak/) |
| Jail escape (py/js) | [jail](01-cheatsheets/webctf/ctf-jail-escape-cheatsheet.md) | — | — |
| LLM / prompt injection | [jailbreak](01-cheatsheets/ctf-cheatsheets/misc/jailbreak.md) | [jailbreak writeups](02-writeups/other/jailbreak/) | [PATT](05-PayloadsAllTheThings/Prompt%20Injection/) |
| WAF bypass | [arsenal](07-reference/bugbountyrules/waf-bypass-arsenal.md) | — | — |

## Layout

| Dir | What | From |
|---|---|---|
| `01-cheatsheets/` | One-page-per-class CTF cheatsheets (web, pwn, misc) | `~/ctf-cheatsheets`, `~/webctf` |
| `02-writeups/` | Writeups by class; `other/` = crypto, pwn, misc, jailbreak | `~/ctf-*-writeups` |
| `03-Web_Pentesting/` | Deep notes: client-side, server-side, WebSockets, recon | `~/Web_Pentesting` (no `ssrf-agent`) |
| `04-portswigger-kb/` | Full PortSwigger Academy KB, 31 topics. Entry: `00-ROUTER.md` | bugbountyrules skill |
| `05-PayloadsAllTheThings/` | Payload lists + Intruder wordlists, 60+ classes | upstream snapshot |
| `06-courses/` | CSS-injection zero-to-hero course (`course.html`, `play.html`) + XXE hands-on | `~/learning` |
| `07-reference/` | Skill references (XSS, ATO, business logic, client-side…), 102 web/LLM codex skills, password-reset research, AI_Pentesting, GraphQL checklist | `~/.claude/skills`, `~/.codex/skills`, `~/Exploit`, `~/AI_Pentesting`, `~/client-side-bounty-skills` |
| `08-past-ctf/` | Notes + solve scripts from past web CTFs (huddle, docflow, vault-web, IngeHack 2k25 web with sources) | `~/ctf`, `~/WorkSpace/ctf1`, `~/Downloads/webctf` |
| `scripts/` | Ready-to-run exploit templates and bot payload pages, each tested locally | written for this repo |
| `books/` | **gitignored.** Web books + HTB cheatsheet PDFs, with `txt/` twins so `./s` finds them | `~/Downloads` |
| `private/` | **gitignored.** 82 proven techniques from real hunts (`TECHNIQUES_INDEX.md`) + Cloudflare PHP-CTF WAF notes. Names private programs — never push | memory, `~/recon` |

## Not copied (too big) — already on this box

| What | Where |
|---|---|
| Wordlists | `~/SecLists/` — `Discovery/Web-Content/`, `Fuzzing/`, `Passwords/`, `Web-Shells/` |
| sqlmap | `~/sqlmap/` (also on PATH) |
| XSStrike | `~/XSStrike/` |
| nuclei templates | `~/nuclei-templates/` |
| On PATH | ffuf, gobuster, nuclei, httpx, dalfox, nikto, nmap, hashcat, cloudflared, socat, ncat, jq, docker |
| Not installed | php, jwt_tool, phpggc, ysoserial, flask-unsign, john, ngrok |
