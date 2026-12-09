# STUCK? — how to search, what to re-check

No AI. This page is the replacement: a fixed routine + the exact search strings.
Target-recon dorks (files, panels, params): [search-engines.md](../03-Web_Pentesting/Methodology/Recon/Passive/search-engines.md) ·
[github-dorking.md](../03-Web_Pentesting/Methodology/Recon/Passive/github-dorking.md).
Local search first: `./s <words>` from the repo root.

## 1. The 15-minute reset (do it in order)

1. **Re-read the challenge text and title.** The name is usually the hint (`Budapest` → Hungarian chars / unicode, `cache me` → cache, `smug` → smuggling, `juggle` → PHP `==`).
2. **List every file you were given.** `Dockerfile`, `docker-compose.yml`, `nginx.conf`/`haproxy.cfg`/`Caddyfile`, `package.json`/`requirements.txt`/`composer.json`/`go.mod`, `bot.js`, `init.sql`, entrypoint. Open each one once.
3. **Where is the flag?** file / env var / DB row / admin's cookie / bot's localStorage / internal host. That fixes the bug class:

   | Flag lives in | You need |
   |---|---|
   | `/flag.txt`, random filename, needs `/readflag` | file read → RCE |
   | env var | `/proc/self/environ`, SSTI config dump, debug page, error page |
   | DB | SQLi / NoSQLi / ORM leak / IDOR |
   | admin/bot cookie or page | XSS, CSS injection, XS-leak, cache deception, CSRF |
   | internal service | SSRF, smuggling, proxy ACL bypass |
4. **Pinned versions = half the challenges.** Every version in the Dockerfile and lockfile → §3 searches.
5. **What is unusual?** Custom parser, hand-written sanitizer/regex, a second proxy, a weird header, a route that does more than it needs. Authors do not write extra code for fun.
6. **Diff the trust boundary.** Two components parsing the same input (proxy vs app, sanitizer vs browser, JSON lib A vs B, URL parser vs fetcher) → look for the disagreement.
7. **Run it locally** with the Docker files, add `print`/`console.log` at the sink, get a shell in the container (`docker exec -it … sh`).
8. Still nothing → §2 searches, then the "small things" list in §7.

## 2. Google operators that matter

| Operator | Use |
|---|---|
| `"exact phrase"` | error strings, function names, odd header names |
| `site:` / `-site:` | restrict / exclude a domain |
| `intitle:` `inurl:` `intext:` | where the word must be |
| `filetype:` / `ext:` | `ext:pdf`, `ext:md` |
| `A OR B`, `(A \| B)` | alternatives |
| `-word` | drop noise (`-stackoverflow -pinterest`) |
| `*` | wildcard word inside a quoted phrase |
| `AROUND(5)` | two words near each other |
| `after:2024-01-01` `before:2026-01-01` | recent tricks / drop old noise |

Quote less when you get zero results, quote more when you get noise. Search the **error message minus the unique parts** (paths, IDs, hostnames).

## 3. Version / library → known bug

```text
"<name>" "<version>" (CVE | exploit | poc | "proof of concept")
"<name>" "<version>" (bypass | "prototype pollution" | RCE | SSRF | "path traversal")
"<name>" changelog security fix after:<year of that version>
site:github.com/advisories "<package>"
site:security.snyk.io "<package>"
site:nvd.nist.gov "<product>" "<version>"
site:github.com "<package>" "CVE-20" poc
site:huntr.com "<package>"
"<package>" site:github.com inurl:issues (security | bypass | sanitize)
```

- Then read the **fix commit**: search `github.com/<org>/<repo>/compare/v1.2.3...v1.2.4`, look at the test added → the test is the payload.
- `searchsploit <name> <version>` if exploit-db is installed; `nuclei -t ~/nuclei-templates -tags <tech>` lists what is known for a tech (read the templates as a payload source: `rg -l "<tech>" ~/nuclei-templates`).
- npm: `npm audit` in the challenge folder. Python: `pip-audit`. PHP: `composer audit`.

## 4. Find the writeup of a similar challenge

```text
"<weird function or header>" ctf writeup
"<error message>" ctf
<framework> <feature> ctf writeup (bypass | trick)
site:ctftime.org/writeup "<keyword>"
site:github.com (writeup | writeups) "<keyword>" ctf
site:hackmd.io ctf "<keyword>"
site:gist.github.com ctf "<keyword>" solve
"<sanitizer or filter line copied from the source>"
intitle:writeup "<challenge type>" "<technology>"
```

**Blogs worth a `site:` when the class is known**

| Class | `site:` |
|---|---|
| XSS / CSP / client-side | `blog.huli.tw` · `blog.arkark.dev` · `jorianwoltjer.com` · `book.jorianwoltjer.com` · `mizu.re` · `brycec.me` · `terjanq.me` · `blog.ankursundara.com` |
| XS-leaks | `xsleaks.dev` |
| Research-grade tricks (smuggling, cache, SSTI, parsers) | `portswigger.net/research` · `blog.orange.tw` · `devco.re` · `sonarsource.com/blog` · `blog.assetnote.io` · `slcyber.io` · `blog.doyensec.com` |
| Everything, as a checklist | `book.hacktricks.wiki` (older links: `book.hacktricks.xyz`) · `swisskyrepo.github.io/PayloadsAllTheThings` |
| PHP internals / filters chains | `www.synacktiv.com` · `www.ambionics.io/blog` |
| Node / JS engine quirks | `blog.maple3142.net` · `ctf.zeyu2001.com` |
| GraphQL | `escape.tech/blog` · `graphql.security` |

Example: `site:blog.huli.tw "DOMPurify" bypass` · `site:portswigger.net/research "cache key"` · `site:blog.orange.tw nginx`.

## 5. GitHub code search (github.com/search, type: code)

```text
"<exact vulnerable line from the challenge>"            → the original challenge or its solution
"<flag format prefix>{" path:solve                       → solve scripts
path:**/solve.py "<framework/library>"                   → how others exploited it
"<function>" language:python "ctf"
repo:<org>/<lib> "<option name>"                         → what an obscure option really does
org:<ctf-team> "<keyword>"                               → team writeup repos
```

Also: `grep.app` (regex across public repos), `sourcegraph.com/search`.
Read the **library source** for the exact function the app calls — in `node_modules/`, `site-packages/`, `vendor/` inside the container. The bug is often one `if` away.

## 6. Source review greps (run in the challenge folder)

```bash
# input → dangerous sink
rg -n "eval\(|exec\(|system\(|popen|subprocess|child_process|spawn\(|Function\(|vm\.run|pickle|yaml\.load|unserialize|render_template_string|\.render\(|Template\("
rg -n "innerHTML|outerHTML|document\.write|insertAdjacentHTML|dangerouslySetInnerHTML|v-html|\.html\(|srcdoc|location\.(href|hash|search)|postMessage|addEventListener\(.message"
rg -n "open\(|readFile|sendFile|send_file|include|require\(|fopen|file_get_contents|path\.join|os\.path\.join|\.\./"
rg -n "requests\.(get|post)|urllib|fetch\(|axios|http\.get|curl_exec|urlopen|got\(|new URL\("
rg -n "SELECT .*(\+|%s|\$\{|\.format|f\")|query\(|execute\(|raw\(|\$where|\$regex|findOne\("
rg -n "merge\(|extend\(|assign\(|defaultsDeep|set\(.*\[|__proto__|constructor"
rg -n "jwt|secret|SECRET|algorithm|verify\(|decode\(|md5|sha1|random\(|Math\.random|uniqid|mt_rand|time\(\)"
rg -n "==[^=]|strcmp|in_array|preg_match|preg_replace|extract\(|parse_str|\$\$" --type php
# config that decides everything
rg -n "proxy_pass|location |alias |root |add_header|proxy_cache|merge_slashes|internal;|deny |allow " -g '*.conf'
rg -n "Content-Security-Policy|X-Frame|SameSite|httpOnly|trust proxy|X-Forwarded" 
```

## 7. Small things that solve challenges

- **Hidden files:** `/robots.txt`, `/.git/HEAD`, `/.env`, `/.DS_Store`, `*.js.map`, `/backup.zip`, `/.well-known/`, `/server-status`, `/debug`, `/console`, `/actuator`, `/graphql`, `/swagger.json`, `/api-docs`, `index.php~`, `.index.php.swp`.
- **Method / protocol:** `HEAD`, `OPTIONS`, `PUT`, `PATCH`, `TRACE`, `X-HTTP-Method-Override`, HTTP/1.0 without `Host`, absolute-URI request line, `Transfer-Encoding`.
- **Headers:** `X-Forwarded-For: 127.0.0.1`, `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Real-IP`, `Host: localhost`, `Referer`, `Origin: null`, `Content-Type` swap (json ↔ form ↔ xml ↔ multipart).
- **Path:** `/admin/`, `/admin/.`, `//admin`, `/./admin`, `/admin;x`, `/admin%2f`, `/ADMIN`, `/admin..;/`, `/%2e%2e/`, `/static/../admin`, trailing `%00`, `%0a`, `?`, `#`.
- **Parameters:** `a[]=1`, `a[b]=1`, `a=1&a=2`, JSON types (`true`, `null`, `[]`, `{}`, `{"$ne":null}`), number as string, `__proto__[x]=1`, very long value, unicode (`ı`, `ſ`, `K`, fullwidth) + case mapping (`toUpperCase`/`toLowerCase`), `%EF%BC%8F`.
- **Auth:** default creds, register as `admin ` / `Admin` / `admin%00`, mass-assign `role`/`isAdmin`, JWT `alg:none` / weak secret / `kid` / `jku`, reset-token predictability, Flask session with a guessable `SECRET_KEY`.
- **Encoding layers:** double URL-encode, `%u`-encoding, HTML entities inside JS, base64 in a cookie → decode every opaque value once.
- **Race:** anything "one per user", coupons, balance, file upload then check.
- **Bot challenges:** read `bot.js` — which URL may you submit (`http://` only? same origin? regex?), how long it waits, cookie flags (`httpOnly`, `SameSite`, domain), which browser/version (`puppeteer` version → Chrome version → known tricks).
- **Errors are oracles:** force one (bad type, huge input, invalid UTF-8, unclosed bracket) and read the stack trace for paths, versions and the framework's debug mode.

## 8. Where each class lives in this repo

| Stuck on | Open |
|---|---|
| Cache poisoning / deception | [cache-attacks.md](ctf-cheatsheets/web/cache-attacks.md) · [web_cache_cheatsheet.md](webctf/web_cache_cheatsheet.md) · [PortSwigger poisoning](../04-portswigger-kb/Web-cache-poisoning/) · [deception](../04-portswigger-kb/Web-cache-deception/) |
| HTTP smuggling | [request-smuggling.md](ctf-cheatsheets/web/request-smuggling.md) · [PortSwigger](../04-portswigger-kb/HTTP-request-smuggling/) |
| CSS injection | [css-injection.md](ctf-cheatsheets/web/css-injection.md) · [research](../06-courses/css-injection/research/) |
| File upload | [file-upload.md](ctf-cheatsheets/web/file-upload.md) · [fileupload_ctf](webctf/fileupload_ctf_cheatsheet.md) |
| SSTI | [ssti.md](ctf-cheatsheets/web/ssti.md) · [ssti_cheatsheet.md](webctf/ssti_cheatsheet.md) · [PATT per engine](../05-PayloadsAllTheThings/Server%20Side%20Template%20Injection/) |
| XSS / CSP | [xss.md](ctf-cheatsheets/web/xss.md) · [advanced_xss_csp](webctf/advanced_xss_csp_cheatsheet.md) |
| WAF / filter in the way | [waf-bypass-arsenal.md](../07-reference/bugbountyrules/waf-bypass-arsenal.md) · [stuck-and-waf.md](../07-reference/bugbountyrules/reference/stuck-and-waf.md) |
| Everything else | [INDEX.md](../INDEX.md) |
