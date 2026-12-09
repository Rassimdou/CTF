# CORS

CORS CTFs are usually about a cross-origin API whose allowed methods or headers
do not match the privileged action the attacker needs to trigger.

## Quick reference

- **Typical sinks / entry points:** `Access-Control-Allow-Origin`, allowed methods, method override headers, cross-origin APIs.
- **Detection signal:** browser JavaScript can read or influence an API across origins.
- **Escalation path to flag:** force an admin browser to update attacker-controlled state.
- **Tooling:** browser devtools, `fetch`, preflight inspection, Burp.

## Writeups

### 1. Plain Blog — zer0pts CTF 2023
- **Idea:** Use the cross-origin API’s allowed methods plus prototype-polluted `X-HTTP-Method-Override` to turn an allowed POST into the privileged PUT, causing the admin to set `permission[flag]` on the attacker’s post.
- **Difficulty:** high
- **Link:** https://nanimokangaeteinai.hateblo.jp/entry/2023/07/17/101119

### 2. CORS Playground — FCSC 2024
- **Idea:** Chain a CORS-oriented application’s exposed Nginx file-read behavior with session-cookie crafting, then use the cross-origin read capability to obtain the protected flag.
- **Difficulty:** high
- **Link:** https://mizu.re/post/cors-playground

### 3. Treasure — PwnMe CTF 2025 Finale
- **Idea:** Exploit reflected `Access-Control-Allow-Origin` plus a Referer regex bypass using URL-decoded newlines, then use credentialed cross-origin requests from the admin bot to perform the protected profile action.
- **Difficulty:** high
- **Link:** https://fayred.fr/writeups/pwnme-ctf-2025-finale-treasure/

### 4. Insecure CORS Misconfiguration — AppSec CTF 2021
- **Idea:** Identify the challenge’s incorrect CORS policy on `/flag` and reproduce the cross-origin request with an allowed `Origin` value to access the otherwise browser-restricted endpoint.
- **Difficulty:** medium
- **Link:** https://abifog.com/blog/appsec-ctf-writeups/

### 5. memos privilege escalation — GitHub Security Lab 2024
- **Idea:** Exploit arbitrary-origin reflection together with `Access-Control-Allow-Credentials: true` to read authenticated API responses cross-origin and perform privileged changes as the victim.
- **Difficulty:** high
- **Link:** https://securitylab.github.com/advisories/GHSL-2024-034_memos/

### 6. A Practical Exploitation of a CORS Misconfiguration — Security Research 2026
- **Idea:** Use a trusted-looking but attacker-controlled origin to make credentialed cross-origin requests to internal SSO/configuration APIs, read the responses, and chain exposed authentication material toward account takeover.
- **Difficulty:** high
- **Link:** https://medium.com/%40rajqureshi07/a-practical-exploitation-of-a-cors-misconfiguration-4169134ac907

### 7. CORS profile-update exploit — Security Research
- **Idea:** Host a malicious origin accepted by the target’s CORS policy, send credentialed cross-origin requests to the profile-update endpoint, and alter the victim’s account data.
- **Difficulty:** medium
- **Link:** https://medium.com/%40nuhmanjaseelap17/how-i-found-a-cors-misconfiguration-that-allowed-me-to-change-user-address-97006df4913c

### 8. Fun With CORS — Security Research 2024
- **Idea:** Exploit a subdomain-only CORS allowlist together with reflected authorization headers and `Access-Control-Expose-Headers` to read a bearer token cross-origin and take over the session.
- **Difficulty:** high
- **Link:** https://blog.cyberadvisors.com/technical-blog/blog/fun-with-cors

### 9. Whistle — Sonar Security Research 2024
- **Idea:** Abuse unconditional Origin reflection with credentials in the local proxy’s API to bypass the browser’s cross-origin read barrier and issue authenticated commands against the victim’s Whistle instance.
- **Difficulty:** high
- **Link:** https://www.sonarsource.com/blog/never-underestimate-csrf-why-origin-reflection-is-a-bad-idea/

### 10. Localhost CORS / DNS rebinding — GitHub Security Lab 2025
- **Idea:** Exploit faulty `startsWith`/`endsWith` origin validation to use a lookalike hostname such as `localhost.attacker.com`, reflect it with credentials, and invoke a privileged local user-add endpoint from an attacker page.
- **Difficulty:** high
- **Link:** https://github.blog/security/application-security/localhost-dangers-cors-and-dns-rebinding/

### 11. VU#652514 — CERT/CC 2025
- **Idea:** Combine DNS rebinding with an attacker-controlled host that first returns permissive CORS headers, then rebind the same hostname to a private service so the browser reuses the relaxed policy and exposes internal responses.
- **Difficulty:** high
- **Link:** https://www.kb.cert.org/vuls/id/652514

### 12. InsecureShip — TheCyberpunker
- **Idea:** Exploit an Express `cors()` default that emits wildcard access, then issue a cross-origin request with an authorization token to read the API’s user listing from an attacker-controlled page.
- **Difficulty:** medium
- **Link:** https://thecyberpunker.com/learn/insecureship-walkthrough-writeup/

### 13. Trusted insecure protocols — PortSwigger Web Security Academy
- **Idea:** Abuse a policy that trusts all subdomains regardless of scheme, inject JavaScript through an HTTP stock subdomain, and use credentialed CORS to retrieve the victim’s account API key.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/cors/lab-breaking-https-attack

### 14. Trusted null origin — PortSwigger Web Security Academy
- **Idea:** Exploit a CORS allowlist containing `null`, generate that origin with a sandboxed iframe, and read the authenticated account response cross-origin.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cors/lab-null-origin-whitelisted-attack#entry-22

### 15. Extreme Security — Texas Security Awareness Week 2024
- **Idea:** Read the server’s reflected `Access-Control-Allow-Origin` policy, supply the trusted site as the `Origin` header, and use the resulting cross-origin permission to retrieve the protected response.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38960

### 16. CORS vulnerability with internal network pivot attack — PortSwigger lab writeup
- **Idea:** Use credentialed CORS to scan the victim’s internal `192.168.0.0/24` network, find a second service, then pivot through its reflected-XSS login endpoint to perform an authenticated admin deletion.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Cross-Origin-Resource-Sharing/cors-4/

### 17. CORS vulnerability with trusted insecure protocols — PortSwigger lab writeup
- **Idea:** Abuse a CORS allowlist that trusts an insecure HTTP origin, host JavaScript on that origin, and use credentialed cross-origin requests to read the victim’s private account data.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Cross-Origin-Resource-Sharing/cors-3/

### 18. Arbitrary-origin reflection with credentialed API-key theft — PortSwigger lab writeup
- **Idea:** Confirm that the server reflects an attacker-controlled `Origin` alongside `Access-Control-Allow-Credentials: true`, then use XMLHttpRequest to read and exfiltrate `/accountDetails`.
- **Difficulty:** medium
- **Link:** https://portswigger.hanzalaghayasabbasi.com/Client-Side%20labs/CORS/APPRENTICE_Lab.html

### 19. Trusted `null` origin via sandboxed iframe — PortSwigger lab writeup
- **Idea:** Abuse a whitelist for `Origin: null` by placing the credentialed request in a sandboxed iframe, read the account response, and send the API key to an attacker server.
- **Difficulty:** high
- **Link:** https://portswigger.hanzalaghayasabbasi.com/Client-Side%20labs/CORS/APPRENTICE_Lab.html#lab-2

### 20. CORS trust chained with XSS — PortSwigger lab writeup
- **Idea:** Use an allowed insecure subdomain and a product stock-check XSS sink to execute JavaScript that performs a credentialed CORS request and exfiltrates the administrator API key.
- **Difficulty:** high
- **Link:** https://portswigger.hanzalaghayasabbasi.com/Client-Side%20labs/CORS/PRACTITIONER_Lab.html

### 21. Basic origin reflection — PortSwigger lab writeup
- **Idea:** Exploit reflection of an attacker-controlled `Origin` with credentials enabled, fetch the victim’s account details cross-origin, and exfiltrate the API key.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cors/lab-basic-origin-reflection

### 22. Trusted null origin — PortSwigger lab writeup
- **Idea:** Host the exploit inside a sandboxed iframe so the browser sends `Origin: null`, which the target incorrectly trusts while allowing credentials.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cors/lab-null-origin-whitelisted-attack

### 23. Trusted insecure protocol — PortSwigger lab writeup
- **Idea:** Serve attacker JavaScript from a trusted HTTP origin, then use the credentialed CORS policy to read the victim’s sensitive account response.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cors/lab-breaking-https-attack#entry-23

### 24. Basic origin reflection — PortSwigger Web Security Academy
- **Idea:** Confirm that an attacker-controlled `Origin` is reflected with credentials enabled, then deliver JavaScript that reads the administrator API key from `/accountDetails`.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/cors/lab-basic-origin-reflection-attack

### 25. Exploiting CORS misconfigurations for Bitcoins and bounties — PortSwigger Research
- **Idea:** Abuse arbitrary-origin reflection with credentialed requests to read a private exchange API key, then use the key for account actions and bitcoin transfer.
- **Difficulty:** high
- **Link:** https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties

### 26. Account takeover via unsafe CORS — Cyber Tamarin
- **Idea:** Chain credentialed Origin reflection with substring-based Referer validation, read authenticated account data, and reach password-reset functionality for full takeover.
- **Difficulty:** high
- **Link:** https://cybertamarin.medium.com/account-takeover-via-unsafe-cors-cyber-tamarin-177022130018

### 27. CORS misconfigurations and public report patterns — Bug Bounty Playbook
- **Idea:** Combine credentialed origin reflection, `null`-origin sandboxing, weak subdomain checks, or subdomain takeover with a sensitive API endpoint to demonstrate exploitable cross-origin reads.
- **Difficulty:** medium
- **Link:** https://bugbounty.info/Attack-Surface/Web/Client-Side/CORS

### 28. Authenticated API token leak via CORS — HackerOne report 426165
- **Idea:** Reflect an arbitrary attacker origin together with `Access-Control-Allow-Credentials`, allowing a malicious page to read authenticated token-bearing API responses.
- **Difficulty:** high
- **Link:** https://hackerone.com/reports/426165

### 29. `null` origin whitelist bypass — HackerOne report 470245
- **Idea:** Use a sandboxed iframe that emits `Origin: null` to satisfy the target’s allowlist and read protected API data cross-origin.
- **Difficulty:** high
- **Link:** https://hackerone.com/reports/470245

### 30. CORS regex validation bypass — HackerOne report 854689
- **Idea:** Supply a lookalike origin containing the trusted hostname in an attacker-controlled suffix, bypass a flawed URL/regex check and access credentialed responses.
- **Difficulty:** high
- **Link:** https://hackerone.com/reports/854689

### 31. Subdomain takeover chained with CORS trust — HackerOne report 1379054
- **Idea:** Take control of a trusted subdomain, host attacker JavaScript there, and use the site’s subdomain-wide credentialed CORS policy to read privileged API data.
- **Difficulty:** high
- **Link:** https://hackerone.com/reports/1379054

### 32. CORS misconfiguration exposing internal API data — HackerOne report 235200
- **Idea:** Exploit an overly broad origin policy on an authenticated internal API to read sensitive PII from an attacker-controlled origin.
- **Difficulty:** medium
- **Link:** https://hackerone.com/reports/235200

### 33. urlLongener — WeCTF 2020
- **Idea:** Combine CRLF injection in a redirect with the challenge’s CORS mistake so an attacker-controlled response is treated as script and can read data from the privileged origin.
- **Difficulty:** high
- **Link:** https://github.com/shouc/wectf-2020#writeup---urllongener-crlf-injection--cors-misconf

### 34. webapi — UECTF 2022
- **Idea:** Reproduce the challenge’s cross-origin API request and recognize that CORS only constrains browser reads; direct access to the endpoint still returns the flag, clarifying the boundary between CORS and server authorization.
- **Difficulty:** medium
- **Link:** https://qiita.com/Rinwasyu/items/ba872fed8961627de7a9

### 35. bbs — Google CTF Quals 2018
- **Idea:** Abuse a cross-origin AJAX loading path and client-side URL parsing to turn a same-origin response into executable script, then use the admin bot to expose its session.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10369

### 36. of-CORs and typo-squatting — Truffle Security
- **Idea:** Use a lookalike attacker-controlled origin to satisfy permissive internal CORS policies, read responses from private network services, and identify exposed application data.
- **Difficulty:** high
- **Link:** https://trufflesecurity.com/blog/of-cors

### 37. CORS and DNS rebinding — GitHub Security Lab
- **Idea:** Bypass weak `startsWith`/`endsWith` origin validation with a lookalike hostname, then combine credentialed CORS with DNS rebinding to reach localhost services.
- **Difficulty:** high
- **Link:** https://github.blog/security/application-security/localhost-dangers-cors-and-dns-rebinding/#entry-37

### 38. CORS via subdomain takeover — HackerOne research
- **Idea:** Take control of an allowed subdomain, host attacker JavaScript there, and use the parent application’s credentialed CORS trust to extract authenticated data.
- **Difficulty:** high
- **Link:** https://www.hackerone.com/blog/guide-subdomain-takeovers-20

### 39. Full exploitation of reflected CORS — Byte BloggerBase
- **Idea:** Reflect an arbitrary `Origin` while enabling credentials, then use a browser-hosted proof of concept to read the victim’s authenticated response.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=q-KwDQaAbGU

### 40. Basic origin reflection — PortSwigger lab writeup
- **Idea:** Send a credentialed cross-origin XMLHttpRequest to `/accountDetails` and exfiltrate the administrator API key because the server reflects the attacker’s origin.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Cross-Origin-Resource-Sharing/cors-1/

### 41. Trusted null origin — PortSwigger lab writeup
- **Idea:** Use a sandboxed iframe to generate `Origin: null`, satisfy the target allowlist, and read the authenticated account response cross-origin.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Cross-Origin-Resource-Sharing/cors-2/

### 42. Monkey — 0CTF 2016
- **Idea:** Use the browser’s cross-origin request behavior and a server-side CORS/SOP mistake to reach the loopback service that contains the flag.
- **Difficulty:** high
- **Link:** https://dollberg.xyz/ctf/2016/03/13/0CTF-Monkey-Writeup/

### 43. CORS misconfigurations on a large scale — Ruhr University security research
- **Idea:** Demonstrate exploitable origin reflection, null-origin trust, weak prefix/suffix matching, insecure HTTP subdomains, and credentialed data reads against real services.
- **Difficulty:** high
- **Link:** https://web-in-security.blogspot.com/2017/07/cors-misconfigurations-on-large-scale.html

### 44. A Practical Exploitation of a CORS Misconfiguration
- **Idea:** Abuse a trusted-but-attacker-controlled frontend origin to make credentialed requests to sensitive SSO/config endpoints and read the responses in the attacker page.
- **Difficulty:** high
- **Link:** https://medium.com/%40rajqureshi07/a-practical-exploitation-of-a-cors-misconfiguration-4169134ac907#entry-44

### 45. Exploiting CORS Misconfigurations — PortSwigger research paper
- **Idea:** Use dynamic origin reflection plus `Access-Control-Allow-Credentials` to read private responses and chain the leak into account or payment actions.
- **Difficulty:** high
- **Link:** https://portswigger.net/knowledgebase/papers/exploitingcorsmisconfigurations.pdf

### 46. CORS vulnerability with basic origin reflection — video writeup
- **Idea:** Build the credentialed XMLHttpRequest proof of concept, deliver it to the victim, and receive the administrator API key on the attacker server.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=ZK-h5xei07k

### 47. CORS vulnerability with basic origin reflection — short video writeup
- **Idea:** Reproduce the same-origin policy bypass using reflected `Access-Control-Allow-Origin` and credentials, then log the sensitive account response.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=XTFDst3TjMM

### 48. CORSICA — cross-origin service identification research
- **Idea:** Exploit browser cross-origin side channels to identify private-network services and infer versions or vulnerable components when direct response reads are blocked.
- **Difficulty:** high
- **Link:** https://arxiv.org/abs/2004.00939

### 49. CORS Security Auditing & Hardening — practical research guide
- **Idea:** Test credentialed endpoints for origin reflection, weak allowlist matching, insecure protocols, and missing `Vary: Origin`, then validate whether the browser can read sensitive data.
- **Difficulty:** high
- **Link:** https://www.cross-origin.com/server-side-cors-configuration-header-management/cors-security-auditing/

### 50. Wildcard vs dynamic origin reflection — security writeup
- **Idea:** Distinguish harmless public wildcard CORS from dangerous credentialed dynamic reflection, and reproduce the read primitive against authenticated API responses.
- **Difficulty:** medium
- **Link:** https://www.cross-origin.com/server-side-cors-configuration-header-management/cors-security-auditing/wildcard-vs-dynamic-origin-reflection-when-to-use-each/
