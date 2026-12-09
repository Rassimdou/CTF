# Access Control / IDOR

These challenges expose an object identifier or privilege decision that the
server trusts too much. The strongest entries show the exact request field or
session state that lets a low-privileged user cross the authorization boundary.

## Quick reference

- **Typical sinks / entry points:** numeric IDs, hidden form fields, object URLs, admin checks, session claims.
- **Detection signal:** changing an identifier changes the object without a permission check.
- **Escalation path to flag:** user-to-admin account takeover or direct flag-object access.
- **Tooling:** Burp Repeater, request diffing, source review.

## Writeups

### 1. idoriot — ImaginaryCTF 2023
- **Idea:** Registration accepts a client-supplied `user_id`; setting it to the administrator’s ID makes the session pass the strict admin comparison and reveals the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37661

### 2. PwnSec Shop — PwnSecCTF 2024
- **Idea:** Exploit a password-change endpoint that mass-assigns arbitrary user fields, submit `role=admin` to cross the RBAC boundary, and then use the newly exposed administrative file viewer to reach the flag.
- **Difficulty:** medium
- **Link:** https://alawneh.app/posts/pwnsecctf24/

### 3. Med Graph — TUCTF 2024
- **Idea:** Bypass resolver-level role restrictions by traversing an allowed patient relation into doctor objects, over-fetching password fields, and using a recovered doctor account to cross the patient/doctor authorization boundary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39831

### 4. Broken Access Control via X-Forwarded-For — AppSec CTF 2021
- **Idea:** Abuse an authorization check trusting a spoofable `X-Forwarded-For` value to satisfy the internal-client condition and access the protected administrative route.
- **Difficulty:** medium
- **Link:** https://abifog.com/blog/appsec-ctf-writeups/#broken-access-control

### 5. Cyris — HITCON 2021 DEVCORE Wargame
- **Idea:** Bypass the order-print authorization boundary by changing the referenced order ID while retaining a valid-looking signature parameter, exposing another user’s order and the flag record.
- **Difficulty:** high
- **Link:** https://blog.cyris.tw/en/posts/2021/hitcon2021-devcore-web-challenge/

### 6. Defensy SCC CTF — Scooby Cyber Chase 2025
- **Idea:** Exploit an order/object endpoint that accepts another user’s identifier without an ownership check, reading a different account’s data through a direct object reference.
- **Difficulty:** medium
- **Link:** https://karrab7.com/writeups/Defensy-SCC-CTF-Web-Writeups

### 7. Dark Runes — HackTheBox 2026
- **Idea:** Exploit a document route that swaps the user-ID and document-ID arguments, allowing a requester to retrieve documents outside their own account through an IDOR.
- **Difficulty:** high
- **Link:** https://ctfbase.com/writeup/20260209_hackthebox_dark_runes

### 8. Role parameter tampering — AppSec CTF 2021
- **Idea:** Modify the client-supplied URL-encoded `role` parameter from `user` to `admin` and rely on the missing server-side authorization check to enter the privileged route.
- **Difficulty:** medium
- **Link:** https://abifog.com/blog/appsec-ctf-writeups/#role-parameter-tampering

### 9. under-construction — Google CTF 2023
- **Idea:** Exploit a validation mismatch between Flask and PHP: submit duplicate `tier` parameters so Flask validates the first harmless value while the PHP account migrator consumes the final `gold` value, creating a restricted CEO-tier account.
- **Difficulty:** high
- **Link:** https://aliu.dev/2023/06/26/google-ctf-2023-writeup/

### 10. YANT — VolgaCTF 2022 Qualifier
- **Idea:** Bypass the filter’s user-ID/session consistency check by leaving the parsed request ID null while prefixing the `User-Agent` with the target ID, then use the resulting device-fingerprint collision to read another user’s notes.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34009

### 11. queue up1 — LA CTF 2023
- **Idea:** Abuse a function-level authorization boundary: the flag server validates a UUID locally, then calls the queue service’s `/status` endpoint with an admin bearer token, while the queue’s exposed `/bypass` action lets the attacker mark their own UUID as served.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36194

### 12. SPAM — snakeCTF 2025 Quals
- **Idea:** Exploit an action API that trusts attacker-supplied `userId` and `groupId`, assign the privileged group to account `0`, then chain the resulting authorization to an internal sync endpoint and an admin-bot XSS.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40395

### 13. Cookie Clicker — DownUnderCTF 2020
- **Idea:** Discover that the Firebase/Firestore data collections lack effective access-control rules, then use the exposed data API to query records belonging to other users and retrieve privileged information.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23625

### 14. User role controlled by request parameter — PortSwigger Web Security Academy
- **Idea:** Tamper with the forgeable `Admin=false` response cookie, replace it with `Admin=true`, and use the resulting vertical privilege escalation to access `/admin` and delete a user.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/idor

### 15. Facts — HackTheBox 2026
- **Idea:** Exploit mass assignment in the CMS user-update endpoint by adding `user[role]=admin`, escalating a normal account to administrator and unlocking the privileged panel.
- **Difficulty:** medium
- **Link:** https://ctfbase.com/writeup/20260201_hackthebox_facts

### 16. User ID controlled by request parameter — PortSwigger lab writeup
- **Idea:** Change the `id` parameter on the authenticated `/my-account` page from the attacker’s username to `carlos`, turning a horizontal authorization failure into direct API-key disclosure.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-5/

### 17. Multi-step role change with an unprotected confirmation step — PortSwigger lab writeup
- **Idea:** Replay the privileged role-change confirmation request as a normal user, supplying `confirmed=true` without authorization on the second step, and promote the attacker to administrator.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-12/

### 18. Unpredictable admin URL disclosed in client-side code — PortSwigger lab writeup
- **Idea:** Inspect the page source for a hidden admin route generated behind a false client-side `isAdmin` flag, then access the unprotected route directly.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-2/

### 19. authorization 5 — SegFault Web Hacking CTF
- **Idea:** Exploit an IDOR in the unrestricted edit route by changing the post ID to a protected notice, then read the response before client-side denial logic redirects the browser.
- **Difficulty:** medium
- **Link:** https://panda-university.tistory.com/50

### 20. manifesto — 0xL4ugh CTF 2024
- **Idea:** Abuse a query-parameter merge into the session to set `username=admin`, bypass the permission check, and reach the privileged gist workflow.
- **Difficulty:** medium
- **Link:** https://1kuzus.github.io/24d/wp-0xl4ugh-2024/

### 21. Guardian — Hack The Box
- **Idea:** Exploit missing ownership checks in a chat endpoint by changing the two participant IDs, read conversations belonging to other users, and recover credentials for the next stage.
- **Difficulty:** high
- **Link:** https://zenn.dev/hanacus87/articles/htb_guardian_writeup

### 22. Unprotected admin functionality — PortSwigger Web Security Academy
- **Idea:** Discover an admin panel path disclosed by `robots.txt`, access it without authentication, and use the exposed administrative action to delete another user.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality

### 23. Unpredictable admin URL disclosure — PortSwigger Web Security Academy
- **Idea:** Inspect public page source for a JavaScript reference to an otherwise unpredictable admin URL, then access the panel and perform the privileged deletion action.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality-with-unpredictable-url

### 24. Forgeable role cookie — PortSwigger Web Security Academy
- **Idea:** Modify the `Admin=false` cookie set during login to `Admin=true`, bypass the application’s parameter-based authorization check, and reach the admin panel.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/lab-user-role-controlled-by-request-parameter

### 25. IDOR with unpredictable user IDs — PortSwigger Web Security Academy
- **Idea:** Discover the victim’s GUID through a public blog post, replace the account-page `id` parameter, and retrieve the other user’s API key despite the identifier being non-guessable.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-unpredictable-user-ids

### 26. IDOR to administrator password disclosure — PortSwigger Web Security Academy
- **Idea:** Change the account-page identifier to `administrator`, read the privileged password from a masked field in the response, then use the recovered credentials for vertical escalation.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-password-disclosure

### 27. Referer-based access control — PortSwigger Web Security Academy
- **Idea:** Replay the admin role-change endpoint with a normal user’s session while supplying the trusted admin Referer context, exploiting authorization based solely on a forgeable header.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-referer-based-access-control

### 28. Multi-step process with an unprotected confirmation step — PortSwigger Web Security Academy
- **Idea:** Capture the administrator’s role-change confirmation request, replace its session with a normal user’s session, and invoke the second workflow step directly to promote the attacker.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-multi-step-process-with-no-access-control-on-one-step

### 29. Method-based access control bypass — PortSwigger Web Security Academy
- **Idea:** Replay an admin-only promotion request with a normal user’s session, then change the HTTP method to one that the authorization check fails to protect.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented

### 30. URL-based access control bypass — PortSwigger Web Security Academy
- **Idea:** Bypass a front-end block on `/admin` by supplying `X-Original-URL`, causing the back end to route the request to the protected admin path.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-url-based-access-control-can-be-circumvented

### 31. iDoor — NahamCon CTF 2024
- **Idea:** Recognize a SHA-256 customer identifier in the URL, hash alternate customer IDs, and access another customer’s camera because the backend does not enforce ownership.
- **Difficulty:** medium
- **Link:** https://sidharthh.in/posts/nahamcon-ctf-2024-writeup/

### 32. DigiDoc — CTF challenge writeup
- **Idea:** Exploit the web application’s direct object reference in the document workflow to access another user’s data, then chain the access-control flaw with the remaining host compromise path.
- **Difficulty:** high
- **Link:** https://qiaonpc.github.io/post/digidoc/

### 33. iDoor — NahamCon CTF 2024 (Japanese writeup)
- **Idea:** Enumerate the hash-backed customer identifier, substitute another SHA-256 value, and read a different customer’s camera because authorization is absent at the object endpoint.
- **Difficulty:** medium
- **Link:** https://blog.hamayanhamayan.com/entry/2024/05/26/084627

### 34. API - Broken Access — Root-Me CTF
- **Idea:** Change the direct object identifier in the API request to access another user’s resource without an ownership check, demonstrating BOLA/IDOR in an API route.
- **Difficulty:** medium
- **Link:** https://internet-lab.ru/ctf_api_broken_access

### 35. Middle Management — HACKNYX CTF 2026
- **Idea:** Forge the internal Next.js middleware-subrequest header to skip a middleware-only authorization check and reach the unprotected `/admin` route.
- **Difficulty:** high
- **Link:** https://ctf.danplace.tech/posts/hacknyx-ctf-2026-middle-management/

### 36. Bypass The AI Web Authorization — Singapore AI CTF 2025
- **Idea:** Chain token-list disclosure, prompt injection, admin impersonation, and a weak authorization workflow to cross the application’s intended privilege boundary.
- **Difficulty:** high
- **Link:** https://www.pixelstech.net/article/1769406077-hacking-the-ai-application%3A-a-write-up-to-solve-the-sg-ai-ctf-2025-%26quot-bypass-the-ai-web-authoriza

### 37. HackerOne-2006 CTF — BountyPay privilege escalation
- **Idea:** Abuse a client-exposed admin-upgrade action to change a staff account’s role, then use the newly authorized staff interface to access privileged customer data.
- **Difficulty:** high
- **Link:** https://blog.shoebpatel.com/2020/06/19/HackerOne-2006-CTF-Writeup/

### 38. Unprotected admin functionality — PortSwigger lab writeup
- **Idea:** Enumerate `robots.txt`, discover the hidden administrator panel, and invoke the destructive admin action without any authentication or role check.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-1/

### 39. Forgeable role cookie — PortSwigger lab writeup
- **Idea:** Change the client-controlled `Admin=false` cookie to `Admin=true`, then use the forged role to reach the administrator panel.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-3/

### 40. User role modified in profile — PortSwigger lab writeup
- **Idea:** Add an administrator `roleid` to an otherwise legitimate profile-update JSON request, turning mass assignment into vertical privilege escalation.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-4/

### 41. Predictable user ID — Web Security Academy official lab
- **Idea:** Replace the account-page `id` parameter with another username and read the victim’s API key from the response.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter

### 42. GUID disclosure through public content — PortSwigger lab writeup
- **Idea:** Find the victim’s otherwise unpredictable GUID in a public blog author link, then use it in the account endpoint to retrieve the victim’s API key.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-6/

### 43. Sensitive data in redirect body — PortSwigger lab writeup
- **Idea:** Request another user’s account resource and inspect the redirect response body instead of following the redirect, recovering sensitive data despite the apparent login block.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-7/

### 44. Password disclosure through account ID — PortSwigger lab writeup
- **Idea:** Change the account identifier to `administrator` and inspect the masked password field in the raw response, then use the disclosed password for vertical escalation.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-8/

### 45. Static transcript IDOR — PortSwigger lab writeup
- **Idea:** Change the transcript filename in a static download URL and read another user’s chat log, which contains credentials.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Access-Control/ac-9/

### 46. User-role modification in profile — Web Security Academy official lab
- **Idea:** Abuse a profile endpoint that accepts a privileged `roleid` field, then browse to `/admin` after the server persists the unauthorized role.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-user-role-can-be-modified-in-user-profile

### 47. IDOR with data leakage in redirect — Web Security Academy official lab
- **Idea:** Substitute another account identifier and read the sensitive API key from the redirect response body before the browser follows it to the login page.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-data-leakage-in-redirect

### 48. Insecure direct object references — Web Security Academy official lab
- **Idea:** Replace a transcript path such as `4.txt` with another static transcript identifier and recover a different user’s password.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references

### 49. Broken access control case study — Spyboy security blog
- **Idea:** Ignore frontend-only role hiding, enumerate the exposed admin API, and call privileged read/write endpoints directly with a normal user token.
- **Difficulty:** high
- **Link:** https://spyboy.blog/2025/12/23/this-is-how-i-hacked-a-website-using-broken-access-control/

### 50. Broken access control privilege escalation — Web Asha case study
- **Idea:** Replay crafted requests against privileged endpoints, bypass the role restriction, and access resources that the normal account should not be authorized to use.
- **Difficulty:** high
- **Link:** https://www.webasha.com/blog/what-is-a-real-hackerone-broken-access-control-exploit-worth-5000-full-writeup-inside
