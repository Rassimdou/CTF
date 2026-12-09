# Server-Side Request Forgery (SSRF)

SSRF challenges expose a server-side fetcher and hide useful functionality on
loopback, private networks, or service-discovery endpoints. The hard part is
usually parser/filter bypass followed by internal enumeration and a second
vulnerability.

## Quick reference

- **Typical sinks / entry points:** URL previewers, proxy endpoints, webhook testers, image fetchers.
- **Detection signal:** the server returns content or timing from an attacker-chosen URL.
- **Escalation path to flag:** loopback admin route, cloud metadata, internal registry, or chained RCE.
- **Tooling:** Burp, URL parser differential testing, endpoint fuzzing.

---

## Writeups

### 1. 0xSSRF — HeroCTF v3
- **Idea:** Use the challenge’s own proxy service to request the flag endpoint from loopback after the direct request is rejected by an IP check.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/27854#entry-9

### 2. Is It Okay — bi0sCTF 2024
- **Idea:** Enumerate internal services through the fetcher, bypass a blocked-host check with Python URL-parser whitespace handling, pull Docker image layers from an internal registry, and chain the exposed service into RCE.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38711#entry-12

### 3. cursedjava — Black Hat MEA CTF 2023
- **Idea:** Use the SSTI method gadget `DoesPartyExist` to make the application issue a request to a localhost-only user endpoint after its URL validation and `path.Clean` processing.
- **Difficulty:** high
- **Link:** https://exp10it.io/posts/blackhat-mea-ctf-2023-web-writeup/

### 4. TrapTrack — Cyber Apocalypse CTF 2023
- **Idea:** Exploit the URL health-checker as SSRF, switch to `gopher://` to issue Redis commands, overwrite a queued job with a malicious pickle, and trigger the internal unpickle for RCE.
- **Difficulty:** high
- **Link:** https://owalid.com/writeups/traptrack

### 5. Log Action — UIUCTF 2024
- **Idea:** Exploit Next.js 14.1.0 Server Actions’ host/redirect handling to make the server follow an attacker-controlled redirect into an internal backend, turning a logout action into a readable SSRF to `/flag.txt`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39283

### 6. loopy — TJCTF 2025
- **Idea:** Bypass the SSRF filter with a domain whose DNS resolves to loopback, then make the server fetch the localhost-only admin endpoint and return the flag.
- **Difficulty:** medium
- **Link:** https://ctf.gg/blog/tjctf-2025/beginner-web

### 7. Compfest 17 SSRF — Compfest 2025
- **Idea:** Place a public redirect in a profile-controlled URL so the backend follows it to `127.0.0.1`, then use the internal search endpoint and encoded newline/`BETWEEN` SQLi to retrieve restricted secrets.
- **Difficulty:** high
- **Link:** https://www.cnblogs.com/kaqi/articles/19128108

### 8. Phoenix Sentinel — Global Cyber Skills Benchmark CTF 2025
- **Idea:** Bypass an SSRF request filter with an allowed public redirect, then make the server follow it to the localhost-only `/challenge/incident-reports` endpoint.
- **Difficulty:** medium
- **Link:** https://htthanh02.github.io/posts/HTBCTF/

### 9. 0xSSRF — HeroCTF v3
- **Idea:** Use the application’s own proxy endpoint to request the localhost-only flag route, bypassing the direct client-IP check and retrieving the internal response.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/27854

### 10. Perimeter Leak — Wiz CTF 2025
- **Idea:** Exploit a Spring proxy that forwards methods and headers to reach AWS IMDSv2, obtain IAM credentials, and chain the metadata access into an S3 data-perimeter bypass.
- **Difficulty:** high
- **Link:** https://www.thinkingcow.dev/moo/2025-07-10-wiz-ctf-writeup/#entry-20

### 11. Web Forge — NI-CTF 2025
- **Idea:** Reach a protected SSRF fetcher with the required access header, pivot to the internal admin endpoint, and chain the internal response into SSTI/RCE to recover the flag.
- **Difficulty:** high
- **Link:** https://hackmd.io/%40YOMN43f9Qf-Y8yQlrZPjUA/r1FMiGt2xg

### 12. Is It Okay — bi0sCTF 2024
- **Idea:** Bypass a blocked-host SSRF filter using a whitespace parsing differential in Python’s URL handling, access the internal Docker registry, download service images, and chain an exposed service vulnerability into RCE.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38711

### 13. Pong — FCSC 2024
- **Idea:** Chain an open redirect with parser/filter bypasses to control the request protocol, use SSRF to reach internal DNS services, and finish by transferring the internal zone with AXFR.
- **Difficulty:** high
- **Link:** https://mizu.re/post/pong

### 14. waifu — DownUnderCTF 2024
- **Idea:** Abuse an open redirect with a `javascript:` URL parsing differential to turn a bot-mediated request into same-origin JavaScript, fetch the protected flag endpoint, and exfiltrate it.
- **Difficulty:** high
- **Link:** https://zenn.dev/tchen/articles/8ae038a4f9ed58

### 15. SSRF with blacklist-based input filter — PortSwigger lab writeup
- **Idea:** Bypass hostname and keyword blacklists with an alternate loopback representation and obfuscated `admin` path, then use the stock-check fetcher to reach and operate the internal admin panel.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Request-Forgery/ssrf-3/

### 16. SSRF with whitelist-based input filter — PortSwigger lab writeup
- **Idea:** Abuse URL parser confusion to satisfy a whitelist for the trusted stock host while resolving the request toward loopback, then reach `/admin` through the server-side stock checker.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Request-Forgery/ssrf-6/

### 17. Blind SSRF with out-of-band detection — PortSwigger lab writeup
- **Idea:** Inject a callback URL into the server-side analytics/fetch mechanism, monitor an attacker-controlled DNS endpoint, and confirm SSRF when the application provides no reflected response.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Request-Forgery/ssrf-5/

### 18. SURFING — TFC CTF 2024
- **Idea:** Chain a trusted Google AMP open redirect through a server-side URL fetcher, bypass the `google.com` allowlist, and pivot the SSRF into an internal admin service.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/TFC-CTF-2024/Web/SURFING/

### 19. ebg13 — BuckeyeCTF 2025
- **Idea:** Feed the application’s ROT13 URL fetcher an internal `127.0.0.1:3000/admin` URL, bypassing an IP-based admin restriction through self-SSRF.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/40481

### 20. Perimeter Leak — Wiz CTF 2025
- **Idea:** Abuse an unfiltered Spring proxy to obtain IMDSv2 credentials, generate an S3 presigned URL, and route the request back through the trusted backend to defeat the data perimeter.
- **Difficulty:** high
- **Link:** https://www.thinkingcow.dev/moo/2025-07-10-wiz-ctf-writeup/

### 21. janus — K17 CTF 2025
- **Idea:** Race DNS resolutions with a rebinding hostname: pass a NASA-IP allowlist check first, then resolve to `127.0.0.1:5001` when the server performs the actual fetch.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2025-09-19-k17-ctf-2025/janus.html

### 22. Phoenix Sentinel — Global Cyber Skills Benchmark CTF 2025
- **Idea:** Submit an attacker-controlled URL that passes `ssrf-req-filter`, follow a redirect to the localhost-only incident-report endpoint, and retrieve the protected report through server-side fetching.
- **Difficulty:** medium
- **Link:** https://htthanh02.github.io/posts/HTBCTF/#entry-22

### 23. Basic SSRF against the local server — PortSwigger Web Security Academy
- **Idea:** Replace a stock-check URL with `http://localhost/admin`, read the internal admin response through the server-side fetcher, and request the delete endpoint through the same SSRF primitive.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-localhost

### 24. SSRF with blacklist-based filter bypass — PortSwigger Web Security Academy
- **Idea:** Bypass loopback and path blacklists with the alternate `127.1` representation and double URL encoding, then reach the internal admin endpoint.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/ssrf/lab-ssrf-with-blacklist-filter

### 25. SSRF through an open redirect — PortSwigger Web Security Academy
- **Idea:** Find an application open redirect, feed that redirect URL to a local-only stock checker, and make the server follow it to an internal admin host.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/ssrf/lab-ssrf-filter-bypass-via-open-redirection

### 26. Blind SSRF through the Referer header — PortSwigger Web Security Academy
- **Idea:** Control the `Referer` value consumed by analytics software and use an out-of-band Collaborator interaction to confirm server-side fetching.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/ssrf/blind/lab-out-of-band-detection

### 27. Blind SSRF with Shellshock — PortSwigger Web Security Academy
- **Idea:** Scan the internal `192.168.0.X:8080` range through the Referer fetcher and place a Shellshock payload in the User-Agent to exfiltrate the internal OS user.
- **Difficulty:** extreme
- **Link:** https://portswigger.net/web-security/ssrf/blind/lab-shellshock-exploitation

### 28. Routing-based SSRF through Host — PortSwigger Web Security Academy
- **Idea:** Abuse a reverse proxy that routes from an unvalidated Host header, brute-force the internal IP range, and reach the hidden administrative panel.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/host-header/exploiting/lab-host-header-routing-based-ssrf

### 29. Routing SSRF through connection state — PortSwigger Web Security Academy
- **Idea:** Send a benign request followed by an internal-host request on the same keep-alive connection to bypass validation performed only on the first request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/host-header/exploiting/lab-host-header-host-validation-bypass-via-connection-state-attack

### 30. SSRF via flawed absolute-URL parsing — PortSwigger Web Security Academy
- **Idea:** Put an absolute URL in the request line and a different internal target in the Host header, exploiting disagreement over which field controls proxy routing.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/host-header/exploiting/lab-host-header-ssrf-via-flawed-request-parsing

### 31. Pasteboard — UofTCTF 2026
- **Idea:** Abuse an AWS/headless-browser paste previewer as an SSRF primitive, reach internal cloud services through the renderer, and use the resulting backend access to recover the flag.
- **Difficulty:** medium
- **Link:** https://estse.github.io/posts/uoftctf-2026-pasteboard/

### 32. Log Action — UIUCTF 2024
- **Idea:** Exploit Next.js Server Actions’ redirect handling and a controlled Host header to make the server fetch an internal backend resource and return its flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39283#entry-32

### 33. ssrforlfi — SECCON Beginners CTF 2024
- **Idea:** Abuse a URL-fetching wrapper around `curl`, then use the accepted URL syntax and `file://` handling to read the process environment containing the flag.
- **Difficulty:** high
- **Link:** https://blog.736b.moe/posts/ctf4b2024.html

### 34. SSRF in a web proxy — TAMUCTF 2023
- **Idea:** Analyze the source of a service that fetches arbitrary URLs, target an internal endpoint through the server-side requester, and extract the challenge response.
- **Difficulty:** high
- **Link:** https://vicevirus.github.io/posts/tamuctf-2023-writeup/

### 35. SSRF CTF walkthrough — App Security Master
- **Idea:** Follow a complete CTF URL-fetcher exploitation chain: prove server-side fetching, pivot to localhost/cloud metadata, and use the returned internal credentials or API response to obtain the flag.
- **Difficulty:** high
- **Link:** https://www.appsecmaster.net/blog/ctf-writeup/

### 36. loopy — TJCTF 2025
- **Idea:** Bypass a localhost blacklist by submitting an attacker-controlled URL that redirects server-side to `http://localhost:5000/admin`, causing the backend fetcher to retrieve the internal flag page.
- **Difficulty:** medium
- **Link:** https://jonathann403.github.io/posts/tjctf2025/

### 37. self-ssrf — SECCON CTF 13 Quals 2024
- **Idea:** Exploit URL parsing and same-host validation in the server-side fetcher to make a request to the local `/flag` route with attacker-controlled query data.
- **Difficulty:** high
- **Link:** https://predic.tistory.com/m/217

### 38. Phoenix Sentinel — HTB Business CTF 2025
- **Idea:** Use a trusted external redirect to evade `ssrf-req-filter`, make the challenge server fetch its localhost-only incident report endpoint, and disclose the flag.
- **Difficulty:** high
- **Link:** https://htthanh02.github.io/posts/HTBCTF/#entry-38

### 39. Compfest 17 web challenge
- **Idea:** Chain SSRF into an internal admin search endpoint, then bypass the internal SQL filter with encoded control characters to retrieve protected data.
- **Difficulty:** high
- **Link:** https://www.cnblogs.com/kaqi/articles/19128108#entry-39

### 40. CVE-Powered SSRF — AppSecMaster Challenge
- **Idea:** Exploit a URL-parser differential in vulnerable `parse-url` 8.0.0 so validation sees an external hostname while the HTTP client connects to localhost and returns the internal flag.
- **Difficulty:** high
- **Link:** https://medium.com/@0xmyth/bypassing-heavy-ssrf-protection-appsecmaster-challenge-writeup-8624e0ceed61

### 41. GraphQL Heist — Cyber Sentinel CTF 2025
- **Idea:** Use the `/proxy` endpoint to query Google Cloud metadata, recover a secret header, then use GraphQL introspection to discover a randomized mutation and retrieve the flag.
- **Difficulty:** high
- **Link:** https://brandonwolfe.net/Writeups/GraphQL_Heist_CTF_writeup.pdf

### 42. extract0r — hxp 34C3 CTF
- **Idea:** Combine a file-extraction primitive with SSRF allowlist bypass and the `gopher://` protocol to reach an internal MySQL service and complete the flag chain.
- **Difficulty:** high
- **Link:** https://paper.vulsee.com/ctf-pdf/34C3%20CTF%20Web%E9%A2%98%20extract0r%20Writeup%20%28%E8%BD%AF%E9%93%BE%E6%8E%A5%E5%AE%9E%E7%8E%B0%E4%BB%BB%E6%84%8F%E8%AF%BB%E6%96%87%E4%BB%B6-%E7%9B%AE%E5%BD%95%2BSSRF%E7%BB%95%E8%BF%87%E5%86%85%E7%BD%91ip%E9%BB%91%E5%90%8D%E5%8D%95%2BGopher%E6%94%BB%E5%87%BBMySQL%2Bzip%E6%96%87%E4%BB%B6%E6%9E%84%E9%80%A0%29_KevinLuo2000%E7%9A%84%E5%8D%9A%E5%AE%A2.pdf

### 43. CTF Challenge 0824 — Intigriti August 2024
- **Idea:** Turn the challenge’s server-side URL fetch into an SSRF and use the resulting internal request path as the route to the protected challenge data.
- **Difficulty:** high
- **Link:** https://jorenverheyen.github.io/Intigriti-August-2024/intigriti_august_2024.pdf

### 44. Permission to Proxy — Huntress CTF 2024
- **Idea:** Use a Squid proxy as an SSRF pivot to enumerate internal services, tunnel SSH, and reach privileged files after recovering the required credentials.
- **Difficulty:** high
- **Link:** https://mwalkowski.com/post/huntress-ctf-2024/

### 45. Colorful Board — DeadSec CTF 2024
- **Idea:** Abuse a report endpoint as SSRF to reach a localhost-only admin route, then predict MongoDB ObjectIds to retrieve a filtered flag notice.
- **Difficulty:** high
- **Link:** https://blog.exon.kr/posts/ctf/2024/deadsec/

### 46. Super Secure Requests Forwarder — SEETF 2022
- **Idea:** Exploit a URL-forwarding service, bypass its validation with a redirect-based target, and exfiltrate the internal response through an attacker-controlled endpoint.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=P65MDY1GZ_k

### 47. unfinished — DiceCTF 2022
- **Idea:** Reach an internal MongoDB service through a curl-backed ping endpoint, then use curl option/configuration injection and a raw database request to recover the flag.
- **Difficulty:** high
- **Link:** https://kangmyoungseok.github.io/ctf/dicectf-writeup/

### 48. CTFHUB SSRF — Web challenge writeup
- **Idea:** Use file and loopback URL schemes against a server-side fetcher, then pivot from local source disclosure to the internal flag endpoint.
- **Difficulty:** medium
- **Link:** https://handsomedong.github.io/

### 49. HTTP Havoc — INE CTF 2024
- **Idea:** Chain a request-forwarding primitive with parser and protocol tricks to reach an internal web service that is inaccessible directly.
- **Difficulty:** high
- **Link:** https://0zzy.gitbook.io/0zzy-cyber/ctfs/breach-web-http-havoc-2024

### 50. Basic SSRF against another back-end system — PortSwigger lab writeup
- **Idea:** Use the stock-check fetcher to scan a private address range, locate an internal admin interface, and invoke its privileged action through SSRF.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Server-Side-Request-Forgery/ssrf-2/
