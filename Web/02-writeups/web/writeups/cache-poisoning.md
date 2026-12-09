# Web Cache Poisoning / Deception

Cache challenges reward finding a cache-key mismatch, an attacker-controlled
header or response variant, and a privileged visitor who will populate or
consume the poisoned object.

## Quick reference

- **Typical sinks / entry points:** cache keys, unkeyed headers, static-extension rules, bot link checkers.
- **Detection signal:** attacker-controlled content appears in a cached response or a privileged response is replayed.
- **Escalation path to flag:** cached admin page, self-XSS delivered to a bot, or poisoned JavaScript/template.
- **Tooling:** Burp Comparer/Repeater, cache headers, repeated requests, bot trigger.

## Writeups

### 1. AgentTester — NahamCon CTF 2021
- **Idea:** Poison an Nginx cache keyed by URL plus User-Agent with a self-XSS profile, then make the admin’s Puppeteer browser request that cached profile and execute code against `/debug`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26369

### 2. Cache — WeCTF 2021
- **Idea:** Abuse a Django regex route and a cache that stores any `.html` response without varying on cookies; have the admin visit a unique `/flag...html` path, then read the cached admin response.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29058

### 3. Hacker Movie Club — CSAW CTF Quals 2018
- **Idea:** Identify an unkeyed forwarded header reflected in a cacheable JavaScript/template response, poison the Varnish cache with attacker-controlled JavaScript, and let other users load it.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11277

### 4. Where is my cash — ALLES! CTF 2020
- **Idea:** Use the admin XSS to request a sensitive API with `cache: "force-cache"`, causing the browser to reuse/cache the privileged user response and leak the admin API key before continuing through SSRF and SQLi.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23282

### 5. missions — FAUST CTF 2024
- **Idea:** Exploit a Varnish cache key/path discrepancy on mission names beginning with `imgs` so a session-controlled mission response is cached and later served to the flag checker, hijacking its session context.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39632

### 6. Cache It to Win It! — LA CTF 2025
- **Idea:** Generate Unicode/accent variants of a UUID so Flask’s cache treats each request as a new key while MariaDB’s accent-insensitive collation maps them to the same row, bypassing the cached counter.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40022#entry-27

### 7. SleepSafeDoH — Insomni'hack 2023
- **Idea:** Poison a DNS-over-HTTPS cache with a crafted DNS response, then trigger the service’s flag-delivery request so it resolves the flag domain to an attacker-controlled address.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36743

### 8. Chunky — corCTF 2023
- **Idea:** Exploit a cache/backend request-boundary discrepancy using conflicting `Transfer-Encoding` and `Content-Length`, then cache-poison a JWKS endpoint with a response from another path.
- **Difficulty:** high
- **Link:** https://buaq.net/go-176053.html

### 9. Cached Web — Hack The Box
- **Idea:** Pass a hostname through a cache service’s non-locality check, then use DNS rebinding so the later browser fetch resolves to localhost and returns the internal `/flag` response.
- **Difficulty:** high
- **Link:** https://sec.stealthcopter.com/htb-ctf-writeup-cached-web/

### 10. Internal cache poisoning — PortSwigger Web Security Academy
- **Idea:** Discover an unkeyed `X-Forwarded-Host` input behind layered caches, use a cache-buster to reach the origin, and poison the internal cache so the home page loads attacker-controlled JavaScript.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-internal

### 11. Combining cache-poisoning vulnerabilities — PortSwigger Web Security Academy
- **Idea:** Coordinate two cacheable responses: use `X-Forwarded-Host` to substitute a translation JSON file and exploit a non-English DOM sink, then poison the cache consumed by the victim.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-combining-vulnerabilities

### 12. Cash Cache — UMASS CTF 2024
- **Idea:** Smuggle a second request through a Python `Cash-Encoding` parser using `nan` and tab-controlled lengths, reach an internal debug endpoint, poison a Redis cache entry with a malicious pickle, and trigger its deserialization.
- **Difficulty:** high
- **Link:** https://sectt.github.io/writeups/UMASS24/README

### 13. OmniWatch — HTB Business CTF 2024
- **Idea:** Abuse HTTP response splitting in a device-controlled header to inject Varnish’s `CacheKey`, cache an XSS response across backend routes, steal the bot’s cookie, and chain the resulting session into JWT forgery and SQLi.
- **Difficulty:** high
- **Link:** https://nhienit.wordpress.com/2024/05/24/htb-bussiness-ctf-2024-writeup/

### 14. Busy Traffic — justCTF 2025
- **Idea:** Combine cache poisoning with request splitting to replace a cached JavaScript asset with attacker-controlled content, then use the poisoned asset to execute the XSS payload in the victim context.
- **Difficulty:** high
- **Link:** https://gist.github.com/terjanq/4e7b495d960f78408b045f62ed8e1b1c

### 15. novacore — HackTheBox Business CTF 2025
- **Idea:** Chain the Traefik API authentication bypass into cache poisoning, then use the poisoned response as a stepping stone for DOM clobbering, client-side path traversal, prototype pollution, and eventual file-upload RCE.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025

### 16. DOM cache poisoning with strict cacheability — PortSwigger lab writeup
- **Idea:** Poison a cacheable home-page response via `X-Forwarded-Host`, redirect the page’s JSON fetch to attacker-controlled content, and use the downstream `innerHTML` sink to execute DOM XSS in the visitor’s browser.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-10/

### 17. Cache key injection — PortSwigger lab writeup
- **Idea:** Combine a reflected canonical-link XSS, parameter pollution, an unkeyed cache component, and a controllable `Origin` header to inject a poisoned JavaScript response into the shared cache.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-12/

### 18. Unkeyed query parameter poisoning — PortSwigger lab writeup
- **Idea:** Identify a query parameter omitted from the cache key, inject it into a reflected canonical URL, and cache a response that executes JavaScript for later visitors.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-6/

### 19. Unkeyed header poisoning — PortSwigger lab writeup
- **Idea:** Find a response header influenced by an unkeyed request header, use it to rewrite a script URL, and poison the shared cache with attacker-hosted JavaScript.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-1/

### 20. Multiple-header cache poisoning — PortSwigger lab writeup
- **Idea:** Combine several individually harmless header reflections so the final cached response contains a working XSS payload.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-3/

### 21. novacore cache poisoning chain — HTB Business CTF 2025
- **Idea:** Bypass Traefik authentication, exploit the custom keystore, then poison a cache response and chain DOM clobbering into the later client-side exploit path.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/novacore

### 22. Web cache poisoning with an unkeyed cookie — PortSwigger lab writeup
- **Idea:** Identify a response that reflects an attacker-controlled cookie but omits it from the cache key, poison the cached page with a stored XSS payload, and deliver it to another user.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-2/

### 23. Web cache poisoning with multiple unkeyed headers — PortSwigger lab writeup
- **Idea:** Combine two independently reflected unkeyed headers to construct a cacheable response containing an executable XSS payload.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-4/

### 24. Targeted cache poisoning with an unknown header — PortSwigger lab writeup
- **Idea:** Probe cache behavior to discover an unkeyed header that changes the victim response, then poison the cache while preserving the required cacheability conditions.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-5/

### 25. Web cache poisoning via an unkeyed query string — PortSwigger lab writeup
- **Idea:** Find a query string that affects generated HTML without affecting the cache key, inject an XSS payload into the response, and serve it to later visitors.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-7/

### 26. Web cache poisoning via an unkeyed query parameter — PortSwigger lab writeup
- **Idea:** Distinguish keyed from unkeyed parameters, place the payload in the ignored parameter, and poison the cache while keeping its key stable.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-8/

### 27. Cache It to Win It! — LA CTF 2025
- **Idea:** Exploit cache-key variation and Unicode-normalized UUIDs so requests map to the same database record while bypassing the cached response that prevents the counter from reaching zero.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40022

### 28. Vaccine Distribution Center — Insomni’hack 2022
- **Idea:** Use HAProxy request smuggling to inject headers and race the VIP bot’s cached script request, bypassing the date check and leaking the flag through a controlled endpoint.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32703

### 29. Viper — redpwnCTF 2020
- **Idea:** Poison a shared Varnish cache through a Host-header cache-key discrepancy, then make the same-origin analytics script navigate the admin bot to an attacker-selected page.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21819

### 30. Chunky — corCTF 2023
- **Idea:** Desynchronize cache and backend parsing with conflicting `Content-Length` and `Transfer-Encoding`, then store a response for a sensitive JWKS path and use the poisoned cache in the authentication chain.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/02/en/corctf-sekaictf-2023-writeup/

### 31. URL normalization — PortSwigger lab writeup
- **Idea:** Poison a cache with an unencoded reflected-XSS response while the victim’s browser sends an encoded URL, relying on cache normalization to make both requests collide.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-9/

### 32. Combining cache-poisoning vulnerabilities — PortSwigger lab writeup
- **Idea:** Chain an unkeyed host header, language cookie, path normalization, and cacheable redirect so a periodically visiting user receives an XSS payload.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-11/

### 33. Internal cache poisoning — PortSwigger lab writeup
- **Idea:** Exploit separate internal and external cache keys: poison an internally cached JavaScript fragment via `X-Forwarded-Host`, then serve it through the public page.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-13/

### 34. Hacker Movie Club — CSAW CTF 2018
- **Idea:** Poison a Varnish-cached JavaScript resource through an unkeyed `X-Forwarded-For` value, then let the passive admin visit execute the injected fetch and disclose the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11277#entry-34

### 35. Cache — WeCTF 2021
- **Idea:** Exploit a path-only cache key so a response generated for an authorized `/flag` request is served to an unauthorized visitor before the short cache entry expires.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/29058#entry-35

### 36. Felonious Forums — Hack The Box Business CTF 2022
- **Idea:** Chain self-XSS with Host/X-Forwarded-For cache-key manipulation to poison the administrator’s cached forum response and steal the admin session.
- **Difficulty:** high
- **Link:** https://www.hackthebox.com/blog/business-ctf-2022-felonious-forums-write-up

### 37. AgentTester — NahamCon CTF 2021
- **Idea:** Use the User-Agent-controlled response as a cache-poisoning primitive, combine it with the challenge’s template/XSS behavior, and make the bot execute the attacker’s cached response.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26378

### 38. Milk Revenge — SECCON 2020 Online CTF
- **Idea:** Poison an Nginx-cached CSRF-token response so the admin’s token is exposed, then prevent the admin browser from consuming it before replaying the token against the API.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24127

### 39. Cache key injection — PortSwigger lab writeup
- **Idea:** Inject cache-key material through a flawed parameter-cloaking rule, combine it with response-header injection and a reflected script gadget, and cache an executable payload for the victim.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Web-Cache-Poisoning/cache-12/#entry-39

### 40. Web cache poisoning via HTTP/2 request tunnelling — PortSwigger lab writeup
- **Idea:** Tunnel a second request through an HTTP/2 `:path` parsing discrepancy, cache the tunnelled response, and use a reflected path gadget to deliver XSS from the poisoned resource.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-19/

### 41. Cache poisoning via request smuggling — PortSwigger lab writeup
- **Idea:** Smuggle a redirect to the exploit server through the back end, then poison the cache for a JavaScript resource so subsequent visitors load the attacker’s script.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-16/

### 42. Web cache poisoning via ambiguous requests — PortSwigger lab writeup
- **Idea:** Exploit different interpretations of an ambiguous request by the cache and origin, then use the discrepancy to cache a response containing a reflected script payload.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Host-Header-Attacks/http-host-header-3/

### 43. DOM cache poisoning with strict cacheability criteria — PortSwigger lab writeup
- **Idea:** Satisfy strict cache rules while poisoning a DOM-controlled JavaScript response, then let the victim’s normal page load execute the injected client-side payload.
- **Difficulty:** high
- **Link:** https://nikolazivkovic.me/web-cache-poisoning-to-exploit-a-dom-vulnerability-via-a-cache-with-strict-cacheability-criteria-writeup/

### 44. Web Cache Poisoning Techniques — s4yhii’s security blog
- **Idea:** Identify unkeyed query input, preserve the cache key with a cache-buster during testing, and weaponize parameter cloaking, fat GET requests, and host-derived response URLs.
- **Difficulty:** high
- **Link:** https://s4yhii.github.io/posts/Web-Cache-Poisoning/

### 45. SilentClaim — TFC CTF 2025
- **Idea:** Chain AWS API Gateway authorizer/mapping-template confusion with cache poisoning so a cached authorization or application response crosses the intended user boundary.
- **Difficulty:** high
- **Link:** https://mateibuzdea.com/breaking-aws-api-gateways/

### 46. Caching — Practical CTF / Jorian Woltjer
- **Idea:** Exploit cache-key normalization differences so a request that the origin resolves to an attacker-controlled resource collides with a trusted cached asset and persists the malicious response.
- **Difficulty:** high
- **Link:** https://book.jorianwoltjer.com/web/client-side/caching

### 47. Advanced Web Cache Poisoning Techniques — LegionHunters
- **Idea:** Use parameter discovery and cache-buster control to identify unkeyed inputs, then chain reflected content and cache behavior to turn a harmless response variation into a victim-facing payload.
- **Difficulty:** high
- **Link:** https://medium.com/legionhunters/advanced-web-cache-poisoning-techniques-part-2-tools-methods-and-exploits-d35619d4bd75

### 48. CTF Docs — Web cache poisoning challenge notes
- **Idea:** Practice cache-key differentials including unkeyed headers, cookies, query parameters, parameter cloaking, and fat GET requests, each with a concrete exploit pattern.
- **Difficulty:** medium
- **Link:** https://xanhacks.gitlab.io/ctf-docs/web/cache-poisoning/

### 49. Web Cache Poisoning — PortSwigger lab collection writeup index
- **Idea:** Compare the complete cache-poisoning lab family—unkeyed inputs, URL normalization, DOM gadgets, and cache-key injection—to select the correct poisoning primitive for a target stack.
- **Difficulty:** high
- **Link:** https://portswigger.hanzalaghayasabbasi.com/

### 50. Internet’s Invisible Enemy — CCS 2024 research writeup
- **Idea:** Use large-scale measurements of cache behavior to identify previously unexplored cache-key inputs and demonstrate how response variation can become web cache poisoning across real deployments.
- **Difficulty:** high
- **Link:** https://www.jianjunchen.com/p/web-cache-posioning.CCS24.pdf
