# Server-Side Template Injection (SSTI)

SSTI challenges place attacker-controlled text inside a server template. The
interesting difficulty is usually the engine fingerprint, a blacklist/WAF
bypass, and reaching a file-read or command-execution primitive.

## Quick reference

- **Typical sinks / entry points:** Jinja `render_template_string`, Twig, Smarty, Freemarker, expression fields.
- **Detection signal:** arithmetic or object expressions are evaluated server-side.
- **Escalation path to flag:** template globals, subclass traversal, file read, or process execution.
- **Tooling:** Burp Repeater, engine-specific payloads, source/error analysis.

---

## Writeups

### 1. Believer Case — HackIT CTF 2018
- **Idea:** Identify Jinja2 from evaluated expressions, bypass the attribute blacklist through `url_for.__globals__`, then use Python builtins to read the flag file instead of relying on blocked OS-command functions.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11014

### 2. Build-a-website — ImaginaryCTF 2021
- **Idea:** Reach Python object subclasses through a Jinja request object while spelling blacklisted attributes by concatenation, then call an `os._wrap_close` global’s `popen` to read `flag.txt`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/29431

### 3. theRFC — CyCTF 2023 Finals
- **Idea:** Inject SSTI through the Host header, using CherryPy’s RFC 2047 decoding to smuggle braces and hex-encoding to bypass filters on `_`, `import`, and `os` before reading `/flag.txt`.
- **Difficulty:** high
- **Link:** https://justahmed.github.io/ctf/theRFC/

### 4. Ecommerce — Amazon x WiCyS CTF 2023
- **Idea:** Bypass a Jinja2 filter that blocks `{{` by using statement syntax `{% if ... %}`, then perform blind SSTI extraction by testing one flag prefix at a time.
- **Difficulty:** medium
- **Link:** https://wassila-chtioui.com/post/amazon_ctf/

### 5. Phishtale — Business CTF 2022
- **Idea:** After bypassing the proxy ACL with H2.CL request smuggling, exploit Twig’s sandboxed `sort` filter and the `arrow` parameter (CVE-2022-23614) to invoke PHP functions and reach RCE.
- **Difficulty:** high
- **Link:** https://www.hackthebox.com/blog/business-ctf-2022-phishtale-writeup

### 6. Heritage — LINE CTF 2024
- **Idea:** Reach a Spring internal endpoint through URL normalization/request-splitting bypasses, then use Spring expression-language injection with Unicode escapes to evade filters and invoke Java runtime execution.
- **Difficulty:** high
- **Link:** https://gist.github.com/tyage/e0afc9ff5051c2cc487a8cd9b6a1d7ea

### 7. Labyrinth Linguist — Cyber Apocalypse 2024
- **Idea:** Inject a Velocity template expression into the translator service, execute commands through the Java/Spring template engine, enumerate the randomized flag filename, and read it.
- **Difficulty:** high
- **Link:** https://hackmd.io/%40CHW/BJM6RkjTa

### 8. My Sky Blog — 4T$ CTF 2024
- **Idea:** Inject Go template actions into a user-controlled blog field, escape the intended rendering context, and use the template engine’s available functions to reach the administrator-only flag path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39655

### 9. untitled Smarty challenge — idekCTF 2024
- **Idea:** Supply a path traversal value that makes the application render an attacker-selected file as a Smarty template, then exploit the resulting server-side template injection to execute PHP and read the flag.
- **Difficulty:** high
- **Link:** https://ireland.re/posts/idekctf_2024/

### 10. Cat Club — 1337UP LIVE CTF 2024
- **Idea:** Recover the RSA public key from JWKS, use JWT algorithm confusion to sign a token with that public key as an HS256 secret, inject a Pug expression through the username, and execute a blind `child_process` payload.
- **Difficulty:** high
- **Link:** https://crypto-cat.gitbook.io/ctf-writeups/2024/intigriti/web/cat_club

### 11. My First Blog — TUCTF 2023
- **Idea:** Abuse a comment-editing path that renders stored input as a template, bypass the application’s SSTI sandbox restrictions, and pivot from expression evaluation to server-side command execution.
- **Difficulty:** high
- **Link:** https://me-ankeet.medium.com/ctf-write-up-my-first-blog-tuctf-2023-ssti-sandbox-bypass-ee64b84c7104

### 12. bossti — CGGC CTF 2023
- **Idea:** Forge a JWT with an empty signing secret to enter the boss route, then place a Jinja expression in the `hack` field and use Flask globals to read `Flag.txt`.
- **Difficulty:** medium
- **Link:** https://kinjih.github.io/en/posts/cggc%2Bctf%2B2023%2Bwriteup/

### 13. eeeeejs — SECCON CTF 2023
- **Idea:** Abuse EJS’s configurable `delimiter`, `openDelimiter`, and `closeDelimiter` options to reinterpret ordinary source text as template code, then exploit the `filename` object/debug behavior to get attacker-controlled JavaScript into the rendered output.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#eeeeejs-12-solves

### 14. Twig Playground — CyberSpace CTF 2024
- **Idea:** Bypass a Twig blacklist by reconstructing forbidden strings from dumped context values, use the unblocked `find` arrow function as a callable sink, and reach RCE to read the randomized flag filename.
- **Difficulty:** high
- **Link:** https://0xm4hm0ud.me/posts/challenges-cyberspacectf-2024

### 15. File Sharing Portal — N00bz CTF 2024
- **Idea:** Put a Jinja expression in a tar member name that survives the filename allowlist, then let the application render the extracted name with `render_template_string` to obtain SSTI/RCE; the alternate path uses tar traversal to overwrite a cron executable.
- **Difficulty:** high
- **Link:** https://evangelospro.com/posts/n00bz-ctf-2024-writeups/

### 16. Twig custom exploit — PortSwigger lab writeup
- **Idea:** Trigger Twig SSTI through the profile display name, identify the engine from its error, then develop a custom object/method payload to delete Carlos’s SSH key file.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-7/

### 17. SSTI in a sandboxed environment — PortSwigger lab writeup
- **Idea:** Identify the sandboxed template context, use permitted object traversal and method calls to escape the intended template capabilities, and delete the target file through the resulting server-side execution path.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-6/

### 18. Tornado SSTI in code context — PortSwigger lab writeup
- **Idea:** Inject into a user-controlled display-name template, identify Tornado from error behavior, then import Python `os` and execute a command through template syntax.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-2/

### 19. Try GoTH — LINE CTF 2025
- **Idea:** Inject a Go-template expression through an htmx-rendered profile field, bypass the template blacklist, and turn the server-side template injection into browser-side XSS.
- **Difficulty:** high
- **Link:** https://blog.hamayanhamayan.com/entry/2025/10/22/222504

### 20. Find The Compass — GCC CTF 2024
- **Idea:** Forge the Flask session after brute-forcing a weak time-based secret key, then exploit Python string-format evaluation in the reminder renderer to read the flag through an SSTI object chain.
- **Difficulty:** high
- **Link:** https://berliangabriel.github.io/post/gcc-ctf-2024/

### 21. Custom exploit — PortSwigger Web Security Academy
- **Idea:** Reach a preferred-name template sink, enumerate the exposed user and avatar objects, and build a custom object/method chain that deletes a file from the target account.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-with-a-custom-exploit

### 22. Censored Board — CODEGATE CTF Finals 2025
- **Idea:** Bypass a Jinja2 blacklist using `attr()` and constructed names, walk Python’s object graph to reach command execution, read `/flag`, and use the local-only article workflow to surface the result.
- **Difficulty:** high
- **Link:** https://research.rewritelab.org/2025/08/25/%5BENG%5D%202025%20CODEGATE%20CTF%20Web%20Challenges%20Final%20Writeup/#web-censored-board

### 23. BugReportGen — SparkCTF 2025
- **Idea:** Inject template syntax into an ASP.NET Razor vulnerability-report generator, identify the Razor execution context, and turn report-field evaluation into server-side command execution.
- **Difficulty:** high
- **Link:** https://karrab7.com/writeups/SparkCTF-2025-Web-Writeups#bugreportgen

### 24. Beyond The Challenge — HuntressCTF 2025
- **Idea:** Identify an EJS template sink in the challenge’s report/rendering flow, select a Node-compatible EJS payload, and use server-side template evaluation to obtain the flag.
- **Difficulty:** high
- **Link:** https://mresecurity.com/blog/huntress-ctf-2025-web-challenges-full-writeups#beyond-the-challenge

### 25. Basic SSTI in ERB code context — PortSwigger Web Security Academy
- **Idea:** Confirm expression evaluation with arithmetic, then use the Ruby `system()` method inside an ERB expression to execute a command.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-basic

### 26. Basic SSTI in Tornado code context — PortSwigger Web Security Academy
- **Idea:** Identify Tornado delimiters and inject a Python block that imports `os` and calls `system()` through the preferred-name rendering path.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-basic-code-context

### 27. SSTI in an unknown language with a documented exploit — PortSwigger Web Security Academy
- **Idea:** Fingerprint Handlebars from syntax errors, then adapt its documented constructor-chain exploit to reach Node `child_process` execution.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-in-an-unknown-language-with-a-documented-exploit

### 28. SSTI with a custom exploit — PortSwigger Web Security Academy
- **Idea:** Use a template-accessible user object to call an avatar setter, read server-side source, and chain exposed methods into arbitrary file deletion.
- **Difficulty:** extreme
- **Link:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-with-a-custom-exploit#entry-28

### 29. Basic server-side template injection — PortSwigger lab writeup
- **Idea:** Detect ERB evaluation in the product message parameter with an arithmetic expression, then invoke Ruby’s `system()` to delete the target file.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-1/

### 30. Basic SSTI in Tornado code context — PortSwigger lab writeup
- **Idea:** Identify Tornado from an error generated through the preferred-name field, import Python’s `os` module in the template, and execute a command through the rendered comment author.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-2/#entry-30

### 31. SSTI using FreeMarker documentation — PortSwigger lab writeup
- **Idea:** Use a content-manager’s editable product template to fingerprint FreeMarker, enable its command-execution facility, and delete the target file.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-3/

### 32. SSTI in Handlebars with a documented exploit — PortSwigger lab writeup
- **Idea:** Confirm Handlebars evaluation in a message parameter and adapt a documented JavaScript constructor chain to obtain command execution.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-4/

### 33. SSTI information disclosure through user objects — PortSwigger lab writeup
- **Idea:** Abuse a Django template’s exposed user-supplied object and introspection behavior to read the framework secret key without needing direct command execution.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-5/

### 34. SSTI sandbox escape in FreeMarker — PortSwigger lab writeup
- **Idea:** Replace the unavailable example object in a FreeMarker sandbox escape with the exposed product object, load the classloader, and read a protected file.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-6/#entry-34

### 35. SSTI sandbox escape via Twig object chain — PortSwigger lab writeup
- **Idea:** Use Twig’s exposed `user` object and avatar setter as a file-read primitive, inspect application source, then build a custom chain to delete the target SSH key.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Template-Injection/ssti-7/#entry-35

### 36. Censored Board — CODEGATE CTF 2025
- **Idea:** Bypass a Jinja2 blacklist with attribute and character construction, read `/flag` through SSTI, and store the result in an application post when outbound networking is blocked.
- **Difficulty:** high
- **Link:** https://research.rewritelab.org/2025/08/25/%5BENG%5D%202025%20CODEGATE%20CTF%20Web%20Challenges%20Final%20Writeup/

### 37. Find The Compass — GCC CTF 2024
- **Idea:** Forge the weak Flask session key to reach the template renderer, then exploit a custom `.format()`-based template implementation for server-side file reading.
- **Difficulty:** high
- **Link:** https://berliangabriel.github.io/post/gcc-ctf-2024/#entry-37

### 38. airspeed — QnQSec CTF 2025
- **Idea:** Identify Airspeed template evaluation behind an nginx-protected debug route, bypass the front-end restriction, and turn the template expression into Flask-side RCE.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40451

### 39. GREETINGS — TFC CTF 2024
- **Idea:** Fingerprint the Pug template engine from error behavior, inject a server-side expression into the username field, and exfiltrate the flag through the request-catcher channel.
- **Difficulty:** high
- **Link:** https://blog.hamayanhamayan.com/entry/2024/08/05/082231

### 40. Another one — ISITDTU CTF 2024
- **Idea:** Escalate a registered role to `admin`, then exploit the Flask/Jinja rendering path to execute a command and read the challenge flag.
- **Difficulty:** high
- **Link:** https://zenn.dev/tchen/articles/e475ddef8c6608

### 41. Believer Case — HackIT CTF 2018
- **Idea:** Confirm Jinja2 evaluation through arithmetic, then traverse Python globals and subclasses to reach a command-execution primitive and read the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11014#entry-41

### 42. SSTI1 — picoCTF 2025
- **Idea:** Identify Jinja2 from `{{7*7}}`, reach Flask/Python globals through the template context, and execute `cat flag` through `os.popen`.
- **Difficulty:** medium
- **Link:** https://p4wnda.github.io/blog/posts/picoctf-SSTI1/

### 43. SSTI1 — picoCTF 2025
- **Idea:** Use `config.from_envvar.__globals__` as a shorter object path to import `os`, list `/challenge`, and read the flag through the vulnerable Jinja2 renderer.
- **Difficulty:** medium
- **Link:** https://www.ehchris.com/blog/picoctf-ssti1-writeup

### 44. SSTI1 — picoCTF 2025
- **Idea:** Bypass a restricted Python template context with `__globals__`, `__builtins__`, and `__import__`, then invoke `subprocess` to read the flag.
- **Difficulty:** high
- **Link:** https://nichi10p.github.io/2025/03/18/picoctf2025.html

### 45. SSTI in StarCTF 2022
- **Idea:** Abuse a template-rendering sink and exposed Python/Wget configuration to pivot from server-side template evaluation into file retrieval and command execution.
- **Difficulty:** high
- **Link:** https://hong5489.github.io/uploads/starctf2022/sixstarCTF_2022_writeup_by_r4kapig.pdf

### 46. hugeblog — ASIS CTF Quals 2022
- **Idea:** Exploit Flask `render_template_string`, then work through the challenge’s encrypted import/export path and object access to reach an SSTI-based file-read/RCE chain.
- **Difficulty:** high
- **Link:** https://nicolaisoeborg.github.io/ctf-writeups/2022/ASIS%20CTF%20Quals%202022/

### 47. renderer — CODEGATE CTF 2020
- **Idea:** Use SSRF plus Python URL/header injection to write a Jinja expression into a ticket file, then make the renderer evaluate it and disclose the Flask configuration flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/18264

### 48. Marketing Email Template — NorthSec CTF 2022
- **Idea:** Exploit Go template evaluation in a three-level challenge, progressing from expression injection to shell execution and finally bypassing the sanitization logic.
- **Difficulty:** high
- **Link:** https://aparipantigozo.com/nsec2022-marketing-email-template/

### 49. lost pyramid — CSAW CTF 2024 Quals
- **Idea:** Inject Jinja expressions to leak server-side secrets, then combine the leaked key material with JWT algorithm confusion to forge the privileged token.
- **Difficulty:** high
- **Link:** https://blog.hokyun.dev/posts/csaw-ctf-2024-quals-writeup/

### 50. bossti — CGGC CTF 2023
- **Idea:** Forge the weak JWT role, confirm Flask/Jinja evaluation with arithmetic, and use `get_flashed_messages.__globals__` to read `Flag.txt`.
- **Difficulty:** high
- **Link:** https://kinjih.github.io/posts/cggc%2Bctf%2B2023%2Bwriteup/
