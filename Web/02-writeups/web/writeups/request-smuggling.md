# HTTP Request Smuggling

Request-smuggling CTFs exploit disagreement between a proxy and backend about
request boundaries, or deliberately use connection reuse to inject headers or
requests into a privileged client’s connection.

## Quick reference

- **Typical sinks / entry points:** reverse proxies, HAProxy, frontend/backend connection reuse, conflicting length parsing.
- **Detection signal:** an injected request or header is consumed by the next backend request.
- **Escalation path to flag:** privileged bot header injection, internal routing, or hidden backend endpoints.
- **Tooling:** raw sockets, Burp Repeater, precise `Content-Length`/header construction.

## Writeups

### 1. Vaccine Distribution Center — Insomni'hack 2022
- **Idea:** Exploit HAProxy CVE-2021-40346 integer-overflow parsing to buffer an injected `X-Whoami` request, then race a VIP bot and inject a `Range` header to bypass the JavaScript check.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32703

### 2. Flag Portal — SEETF 2022
- **Idea:** Abuse the reverse-proxy/backend path handling to make the internal flag service send requests to an attacker-controlled endpoint, recovering the admin key and then the backend flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34157

### 3. Smuggler — BSidesTLV CTF 2022
- **Idea:** Combine Beego method spoofing with duplicate/underscore `Content-Length` handling in Flask to desynchronize Traefik/Beego from the Python service, smuggle a GET, and reach command execution.
- **Difficulty:** high
- **Link:** https://ctf.zeyu2001.com/2022/bsidestlv-2022-ctf/smuggler

### 4. Phishtale — Business CTF 2022
- **Idea:** Exploit Varnish’s HTTP/2 H2.CL desynchronization (CVE-2021-36740) to bypass the proxy ACL protecting `/admin/export`, then continue through the challenge’s template-injection chain.
- **Difficulty:** high
- **Link:** https://www.hackthebox.com/blog/business-ctf-2022-phishtale-writeup#entry-10

### 5. Flag proxy — TeamItaly CTF 2022
- **Idea:** Inject a lone LF into a token copied into a backend request header, smuggling a second `/add-token` request through the proxy and causing the backend to send its flag to an attacker-controlled endpoint.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/35398

### 6. Cash Cache — UMASS CTF 2024
- **Idea:** Exploit different request-body parsing between nginx and a Python reverse proxy to hide a second request, reach a JavaScript debug endpoint, and poison the cache’s Redis-backed state.
- **Difficulty:** high
- **Link:** https://sectt.github.io/writeups/UMASS24/README#entry-11

### 7. HTB Proxy — Hack The Box Business CTF 2024
- **Idea:** Attach a second HTTP request after the body so the proxy and backend disagree about request boundaries, smuggle a request to `/flushInterface`, and continue into the challenge’s command-injection sink.
- **Difficulty:** high
- **Link:** https://ctf.smithsecurity.biz/htb-business-ctf-2024/web-htb-proxy#entry-14

### 8. SMG — Ignite Islamabad Regional CTF 2024
- **Idea:** Exploit a HAProxy-to-gunicorn desynchronization in an old gunicorn configuration to smuggle a request to the proxy-blocked `/admin` route and reach the backend SSTI.
- **Difficulty:** high
- **Link:** https://blog.shameerkashif.me/blog/2024/ctf-ignite-islamabad-regional-24-web-writeups

### 9. SleepSafeDoH — Insomni'hack 2023
- **Idea:** Abuse inconsistent parsing between the public DoH endpoint and its internal HTTP client to smuggle a second request, then combine the resulting internal access with DNS response manipulation to obtain the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36743

### 10. Phishtale — Business CTF 2022
- **Idea:** Use HTTP/2-to-HTTP/1 request desynchronization through Varnish to bypass a proxy ACL protecting `/admin/export`, then exploit the privileged endpoint’s Twig sandbox weakness.
- **Difficulty:** high
- **Link:** https://www.hackthebox.com/blog/business-ctf-2022-phishtale-writeup

### 11. Cash Cache — UMASS CTF 2024
- **Idea:** Exploit the nginx/Python reverse-proxy disagreement over request boundaries to reach the hidden JavaScript backend and overwrite a serialized Redis object that the Python service later loads.
- **Difficulty:** high
- **Link:** https://sectt.github.io/writeups/UMASS24/README#entry-21

### 12. H2.CL request smuggling — PortSwigger Web Security Academy
- **Idea:** Send an HTTP/2 request with `Content-Length: 0` and a smuggled HTTP/1 prefix; exploit the front-end downgrade to redirect the victim’s `/resources/` request to an attacker-controlled JavaScript host.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-cl-request-smuggling#entry-27

### 13. CL.TE cache poisoning — PortSwigger lab writeup by siunam
- **Idea:** Desynchronize a front end that ignores chunked encoding from a back end that honors it, smuggle a redirecting request, and poison the cache so the victim’s JavaScript resource points to the exploit server.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-16/

### 14. HTB Proxy — HTB Business CTF 2024
- **Idea:** Hide a second HTTP request inside the proxy’s body parsing, bypass the route filter, reach the internal `flushInterface` endpoint, and chain the smuggled request into command injection.
- **Difficulty:** high
- **Link:** https://ctf.smithsecurity.biz/htb-business-ctf-2024/web-htb-proxy

### 15. El Bandito — TryHackMe
- **Idea:** Chain WebSocket smuggling to bypass an NGINX 403, then exploit an HTTP/2 downgrade/desynchronization to leak another user’s request and recover the flag.
- **Difficulty:** high
- **Link:** https://voltatech.in/blog/2024/tryhackme-elbandito/

### 16. CL.TE admin bypass — PortSwigger lab writeup
- **Idea:** Smuggle a `GET /admin` request through a front end that trusts `Content-Length` while the back end trusts `Transfer-Encoding`, add a localhost host header, and invoke the admin delete action.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-6/

### 17. Response queue poisoning via H2.TE — PortSwigger lab writeup
- **Idea:** Desynchronize an HTTP/2 front end and HTTP/1 back end with an H2.TE request, poison the response queue, and make a subsequent victim request receive attacker-controlled content.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-11/

### 18. CL.TE differential confirmation — PortSwigger lab writeup
- **Idea:** Send conflicting `Content-Length` and `Transfer-Encoding` headers, smuggle a crafted 404 request, and confirm desynchronization through the next response.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-4/

### 19. TE.CL differential confirmation — PortSwigger lab writeup
- **Idea:** Reverse the parser disagreement so the front end honors chunked encoding while the back end honors `Content-Length`, then queue a hidden request.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-5/

### 20. TE.CL front-end security bypass — PortSwigger lab writeup
- **Idea:** Smuggle an internal `GET /admin` request past front-end blocking and target the back end with the required localhost host header.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-7/

### 21. Cash Cache — UMassCTF 2024
- **Idea:** Desynchronize a Python reverse proxy and its JavaScript backend, reach the internal service through request smuggling, and overwrite a Redis-stored pickle for RCE.
- **Difficulty:** high
- **Link:** https://sectt.github.io/writeups/UMASS24/README

### 22. El Bandito — TryHackMe CTF
- **Idea:** Exploit front-end/back-end request-boundary disagreement to smuggle an internal request, bypass the proxy’s route filter, and chain the result into SSRF and command injection.
- **Difficulty:** high
- **Link:** https://medium.com/%40karma55/el-bandito-smuggling-fe829ad182a0

### 23. HTTP request smuggling CTF — internal web challenge
- **Idea:** Use a CL/TE parsing discrepancy to reach a localhost-only `getflag` route, then combine the smuggled request with an IP-check bypass to retrieve the flag.
- **Difficulty:** high
- **Link:** https://furina.org.cn/2024/02/02/http-request-smuggling-ctf/#entry-34

### 24. Reveal front-end request rewriting — PortSwigger Web Security Academy
- **Idea:** Smuggle a request through a front end that rejects chunked encoding, observe the rewritten client-IP header, then smuggle that header to access the internal admin panel.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/exploiting/lab-reveal-front-end-request-rewriting

### 25. Request smuggling to web cache poisoning — PortSwigger Web Security Academy
- **Idea:** Desynchronize the front end and back end, poison the cache entry for a JavaScript resource with a redirect to the exploit server, and execute the payload in the victim browser.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-poisoning

### 26. Web cache poisoning via HTTP/2 request tunnelling — PortSwigger Web Security Academy
- **Idea:** Inject a complete HTTP/1 request through the downgraded HTTP/2 `:path`, tunnel a reflected XSS request, and poison the cache with the resulting response.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-web-cache-poisoning-via-request-tunnelling

### 27. H2.CL request smuggling — PortSwigger Web Security Academy
- **Idea:** Abuse an HTTP/2 `Content-Length: 0` prefix that is retained during downgrade, redirect the victim’s resource request to an exploit host, and execute attacker JavaScript.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-cl-request-smuggling

### 28. Web cache poisoning via HTTP/2 request tunnelling — PortSwigger lab writeup
- **Idea:** Tunnel requests inside the HTTP/2 pseudo-path, poison the cache with a reflected payload, and use the victim’s periodic home-page visit to trigger the JavaScript.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-19/

### 29. Server-side pause-based request smuggling — PortSwigger lab writeup
- **Idea:** Identify a pause-based CL.0 desynchronization, use Turbo Intruder to smuggle `/admin` to the back end, and invoke the privileged delete action.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-22/

### 30. 0.CL request smuggling — PortSwigger Web Security Academy
- **Idea:** Exploit a front end that ignores `Content-Length` while the back end honors it, then use the early-response gadget to desynchronize the connection and execute JavaScript in the victim browser.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-0cl-request-smuggling

### 31. Response queue poisoning via H2.TE — PortSwigger Web Security Academy
- **Idea:** Inject a chunked HTTP/2 prefix that is interpreted differently after downgrade, poison the response queue, and capture an administrator’s request to delete the target user.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/response-queue-poisoning/lab-request-smuggling-h2-response-queue-poisoning-via-te-request-smuggling

### 32. HTTP/2 request smuggling via CRLF injection — PortSwigger Web Security Academy
- **Idea:** Place CRLF bytes inside an HTTP/2 header so the downgrade creates a second HTTP/1 request, then capture another user’s session-bearing request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-smuggling-via-crlf-injection

### 33. Access-control bypass via HTTP/2 request tunnelling — PortSwigger Web Security Academy
- **Idea:** Use HTTP/2-exclusive header handling to tunnel an internal request through a front end that blocks direct access to the admin endpoint.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-bypass-access-controls-via-request-tunnelling

### 34. Internal CTF request-smuggling challenge — Furina blog
- **Idea:** Exploit a front-end/back-end disagreement over `Content-Length` and `Transfer-Encoding` to smuggle a request to the protected `getflag` route through a reusable connection.
- **Difficulty:** high
- **Link:** https://furina.org.cn/2024/02/02/http-request-smuggling-ctf/

### 35. Smuggling — H4CKING GAME
- **Idea:** Bypass HAProxy path rules that deny `/flag` by desynchronizing the proxy and Flask back end, then make the back end process the hidden request on the reused connection.
- **Difficulty:** high
- **Link:** https://kortsec1n4mationm.tistory.com/81

### 36. El Bandito — TryHackMe
- **Idea:** Chain WebSocket smuggling and HTTP/2 downgrade desynchronization to bypass proxy restrictions, leak user requests, and recover the flag from the back-end service.
- **Difficulty:** high
- **Link:** https://voltatech.in/blog/2024/tryhackme-elbandito/#entry-36

### 37. Login System — HITCON CTF 2023
- **Idea:** Exploit a Node/Nim parsing disagreement over chunked requests to smuggle a second request, then chain JSON injection and js-yaml behavior into RCE.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/en/hitcon-seccon-ctf-2023-writeup/

### 38. PhishTale — Business CTF 2022, request-smuggling walkthrough
- **Idea:** Reproduce the HTTP/2-to-HTTP/1 H2.CL desynchronization, bypass the Varnish ACL for `/admin/export`, and continue through the challenge’s Twig sandbox escape.
- **Difficulty:** high
- **Link:** https://sensepost.com/blog/2022/me-vs-request-smugglingpost/

### 39. Proxy — Hack The Box Business CTF
- **Idea:** Chain an SSRF-style proxy bypass with HTTP request smuggling and command injection to reach the internal flag-producing service.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=eNOW71D2GQw

### 40. Basic CL.TE desynchronization — PortSwigger lab writeup
- **Idea:** Exploit conflicting `Content-Length` and `Transfer-Encoding` interpretations to smuggle a method past the front end and into the back end.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-1/

### 41. HTTP/2 request splitting via CRLF — PortSwigger lab writeup
- **Idea:** Inject a CRLF sequence into a downgraded HTTP/2 header, poison the response queue, capture an administrator’s session, and access the admin panel.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-14/

### 42. Smuggling to web cache deception — PortSwigger lab writeup
- **Idea:** Smuggle a victim’s authenticated profile request into a cacheable static path, then retrieve the cached API key from that path.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-17/

### 43. Request smuggling to bypass access controls — PortSwigger lab writeup
- **Idea:** Use HTTP/2 request tunnelling to make the back end process an internal admin request that the front-end ACL blocks.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-18/

### 44. CL.0 request smuggling — PortSwigger lab writeup
- **Idea:** Desynchronize a front end that ignores the body length for a supposedly bodyless request, then inject a second request into the reused connection.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-20/

### 45. HTTP/2 request tunnelling — PortSwigger lab writeup
- **Idea:** Tunnel a crafted HTTP/1 request through an HTTP/2 front end to bypass a routing or security decision enforced only at the edge.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-15/

### 46. H2.CL request smuggling — PortSwigger lab writeup
- **Idea:** Supply a misleading `Content-Length` during HTTP/2-to-HTTP/1 downgrading so the back end interprets attacker-controlled bytes as a second request.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-12/

### 47. H2.TE request smuggling — PortSwigger lab writeup
- **Idea:** Abuse an HTTP/2 downgrade that forwards a forbidden transfer-encoding signal, creating a framing disagreement and a queued request.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-13/

### 48. Request smuggling with browser-powered desync — PortSwigger lab writeup
- **Idea:** Split a browser-compatible request at the proxy boundary and use the victim’s subsequent request to deliver attacker-controlled headers or routing data.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-8/

### 49. Request smuggling and internal forwarding — PortSwigger lab writeup
- **Idea:** Poison a persistent back-end connection so a later request is parsed with attacker-supplied method, path, and headers.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-9/

### 50. Request smuggling and response queue poisoning — PortSwigger lab writeup
- **Idea:** Leave a complete hidden request in the back-end input stream and align the next response with a privileged user’s request to steal session data.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/HTTP-Request-Smuggling/smuggling-10/
