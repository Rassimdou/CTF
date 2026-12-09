# Business Logic / Race Conditions

These challenges depend on a security decision being made over multiple
requests or on shared state changing between a check and its use.

## Quick reference

- **Typical sinks / entry points:** MFA/session state, counters, CAPTCHA windows, file checks, concurrent redemption.
- **Detection signal:** two requests observe or mutate the same state in an unsafe order.
- **Escalation path to flag:** bypass MFA, win a timing window, redeem a resource twice, or replace a checked file.
- **Tooling:** Burp Turbo Intruder, concurrent clients, timing instrumentation.

## Writeups

### 1. webby — Nullcon Berlin HackIM 2025
- **Idea:** Race `/flag` against the login flow during the short interval where `session.loggedIn` is set before MFA generation resets it, bypassing the admin MFA check.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40412

### 2. /b/locked — snakeCTF 2025 Quals
- **Idea:** Burst concurrent CAPTCHA solves so non-atomic validation/cleanup accumulates ten valid timestamps inside the ten-second gate, unlocking the protected page.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40423

### 3. Phantom Feed — HTB University CTF 2023
- **Idea:** Race registration against the verification update while a deliberately expensive email regex holds the request open, logging in during the interval where the new account is still marked verified.
- **Difficulty:** high
- **Link:** https://owalid.com/writeups/phantom-feed

### 4. POSTVIEWER V3 — Google CTF 2024
- **Idea:** Race asynchronous hash processing by changing `location.hash` between the ID replacement and hash calculation, producing a privileged sandbox origin whose hash matches an attacker-controlled shim.
- **Difficulty:** high
- **Link:** https://adragos.ro/google-ctf-2024/

### 5. Postviewer v5 — Google CTF 2025
- **Idea:** Win the browser-process race between iframe reload events and the application’s `postMessage` handling by deliberately blocking the main thread, leak the random salt, predict the origin, and deliver an XSS payload into the flag iframe.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40351

### 6. This message will self-destruct in... — LINE CTF 2024
- **Idea:** Exploit a timing window in the one-time-message deletion flow so concurrent requests observe the same message before the backend removes it, defeating the intended single-use restriction.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39015

### 7. zipviewer-version-citizen — LINE CTF 2024
- **Idea:** Abuse a TOCTOU gap in archive extraction and cleanup: a ZIP symlink entry whose path contains `../` survives the deletion check and is later followed to read the flag.
- **Difficulty:** high
- **Link:** https://gist.github.com/tyage/e0afc9ff5051c2cc487a8cd9b6a1d7ea

### 8. wtwaf — Ignite Islamabad Regional CTF 2024
- **Idea:** Race repeated `/admin/debug` requests against a file-read operation after bypassing the route/WAF checks, catching the short descriptor-open window before the response rejects the word `flag`.
- **Difficulty:** high
- **Link:** https://blog.shameerkashif.me/blog/2024/ctf-ignite-islamabad-regional-24-web-writeups

### 9. Life Quiz — openECSC 2024
- **Idea:** Exploit a race between quiz state updates and prize validation, combining the transient state with command injection to satisfy the award condition and retrieve the flag.
- **Difficulty:** high
- **Link:** https://heschl.dev/blog/2024-03-24-openecsc-2024-life-quiz-ctf-writeup/

### 10. Linguistic Memory System — NorthSec CTF 2024
- **Idea:** Upload a ZIP whose PHP payload is extracted late, use `Accept-Language` path traversal to `require` it, and race the cleanup routine before the uploaded file is deleted; the payload executes while the archive is still being processed.
- **Difficulty:** high
- **Link:** https://medium.com/etticblog/nsec24-write-up-linguistic-memory-system-race-condition-ba88865305eb

### 11. Confession Booth — Wiz Cloud Security Championship
- **Idea:** Send concurrent requests through a Go approval workflow so one request observes the confession before the normal approval/privilege transition is committed, turning a timing window into unauthorized access to the protected result.
- **Difficulty:** high
- **Link:** https://nerdymark.com/confession-booth-ctf-writeup

### 12. goldinospizza2 — m0leCon CTF 2023
- **Idea:** Race parallel pizza/order updates against the balance and reward checks, repeatedly winning a non-atomic state transition to accumulate effectively unlimited in-game wealth and unlock the flag condition.
- **Difficulty:** high
- **Link:** https://hackmd.io/gZFHwwuQQo6ya_Q6ULYrdA

### 13. infantwaf — Firebird CTF 2024
- **Idea:** Exploit duplicate-parameter disagreement: the Python proxy validates the first `giveme=proxy`, while PHP consumes the later percent-encoded `giveme=%66lag`, bypassing the filter and reaching the protected flag branch.
- **Difficulty:** high
- **Link:** https://blog.kynsonszetau.com/firebird-ctf-2024-write-up-infantwaf

### 14. Candy Crush — Cyhub CTF 2025
- **Idea:** Exploit a race in the WebSocket candy-collection state: concurrent or carefully interleaved collection messages are accepted against the same game state, reaching the purchase threshold and unlocking the flag.
- **Difficulty:** medium
- **Link:** https://varik.dev/blog/cyhubctf2025/candy-crush

### 15. Tar Analyzer — Defenit CTF 2020
- **Idea:** Upload a symlink-containing archive and exploit the extraction/read ordering and race behavior to escape the intended directory and retrieve protected files.
- **Difficulty:** high
- **Link:** https://rls1004.github.io/2020-06-10-defenit-ctf-writeup/

### 16. Inconsistent handling of exceptional input — PortSwigger lab writeup
- **Idea:** Submit exceptional numeric input through a multi-step purchase workflow so one component accepts a negative quantity while another credits the account, bypassing the intended business rule and completing the lab.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Business-Logic-Vulnerabilities/blv-6/

### 17. Infinite money logic flaw — PortSwigger lab writeup
- **Idea:** Apply a discount coupon to a gift card, redeem the card for more credit than its purchase cost, repeat the cycle, and use the inflated balance to buy the restricted item.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Business-Logic-Vulnerabilities/blv-10/

### 18. Negative-quantity purchase bypass — PortSwigger lab writeup
- **Idea:** Submit negative product quantities to create a negative cart total, offset validation with a second product, and purchase an expensive item below its intended price.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Business-Logic-Vulnerabilities/blv-2/

### 19. webby — Nullcon Berlin HackIM CTF 2025 (author writeup)
- **Idea:** Race the login request against the MFA-token generation request while the session is temporarily marked authenticated, reaching `/flag` before MFA resets the session.
- **Difficulty:** high
- **Link:** https://blog.hitc.at/posts/ctf/nullcon-berlin-hackim-2025-ctf/webby/

### 20. Postviewer v5² — Google CTF 2025 (original author writeup)
- **Idea:** Exploit a subtle browser-side race in SafeContentFrame’s postMessage/file-sharing flow to win a time-of-check/time-of-use condition and escape the intended active-content isolation.
- **Difficulty:** high
- **Link:** https://gist.github.com/terjanq/e66c2843b5b73aa48405b72f4751d5f8#postviewer-v5-writeup-by-terjanq

### 21. zipviewer-version-citizen — LINE CTF 2024 (alternate team writeup)
- **Idea:** Upload a ZIP containing a symlink whose traversal-shaped entry name evades cleanup, then exploit the extraction race/ordering to preserve a link to the flag.
- **Difficulty:** high
- **Link:** https://tan.hatenadiary.jp/entry/2024/03/25/221137

### 22. /b/locked — snakeCTF 2025 Quals (official solution)
- **Idea:** Burst concurrent CAPTCHA-solving requests so validation and cleanup are non-atomic, accumulate ten valid tokens inside the time window, and pass the protected gate.
- **Difficulty:** high
- **Link:** https://snakectf.org/writeups/2025-quals/web/blocked

### 23. High-level purchasing logic flaw — PortSwigger Web Security Academy
- **Idea:** Submit a negative product quantity, drive the cart total below zero, and combine the negative balance with a normal purchase to obtain an expensive item without sufficient credit.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-high-level

### 24. Excessive trust in client-side controls — PortSwigger Web Security Academy
- **Idea:** Modify hidden price or quantity parameters in the request instead of relying on the browser’s price restrictions, then complete checkout with the manipulated value.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-excessive-trust-in-client-side-controls

### 25. Low-level logic flaw — PortSwigger Web Security Academy
- **Idea:** Exploit a numeric edge case in the purchase workflow by submitting a quantity/value that passes individual checks but produces an unintended total during server-side calculation.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-low-level

### 26. Inconsistent security controls — PortSwigger Web Security Academy
- **Idea:** Register with a normal email, then change the verified email domain after registration to satisfy an employee-only administrative authorization check.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-inconsistent-security-controls

### 27. Inconsistent handling of exceptional input — PortSwigger Web Security Academy
- **Idea:** Exploit divergent email-length handling between confirmation and account storage to make a truncated address appear to belong to the employee domain and reach `/admin`.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-inconsistent-handling-of-exceptional-input

### 28. Flawed enforcement of business rules — PortSwigger Web Security Academy
- **Idea:** Alternate two coupon codes so the duplicate-use check is bypassed, repeatedly reducing a cart total until a restricted jacket can be purchased with limited store credit.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-flawed-enforcement-of-business-rules

### 29. Infinite money logic flaw — PortSwigger Web Security Academy
- **Idea:** Automate discounted gift-card purchases and redemptions to create store credit repeatedly, then spend the accumulated balance on the target item.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-infinite-money

### 30. Weak isolation on dual-use endpoint — PortSwigger Web Security Academy
- **Idea:** Abuse a password-change endpoint that trusts a user-controlled `username` field, pivoting from the attacker’s account to the administrator account.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-weak-isolation-on-dual-use-endpoint

### 31. goldinospizza2 — m0leCon CTF 2023 (alternate writeup)
- **Idea:** Send concurrent purchase requests against a shared balance so each request validates the same stale value, multiplying the reward and bypassing the intended wealth limit.
- **Difficulty:** high
- **Link:** https://www.cjxol.com/posts/m0lecon-teaser-2023-writeup/

### 32. Smashing the state machine — web race-condition research writeup
- **Idea:** Race concurrent state updates in the memory application, exploiting a non-atomic check-then-write sequence to obtain an unauthorized result.
- **Difficulty:** high
- **Link:** https://www.ctfiot.com/162599.html

### 33. This message will self-destruct in... — LINE CTF 2024 (author writeup)
- **Idea:** Abuse a race in the self-destructing-message workflow so the protected message state is read or acted on between validation and deletion.
- **Difficulty:** high
- **Link:** https://adragos.ro/line-ctf-2024/#this-message-will-self-destruct-in---

### 34. Chain Race — darkCTF 2020
- **Idea:** Use SSRF to reach an internal service whose temporary state is vulnerable to a race condition, then win the timing window to obtain the protected result.
- **Difficulty:** high
- **Link:** https://beerpwn.it/ctf/2020/darkCTF/web/Chain%20Race/

### 35. Plain Blog — SECCON CTF 2023 Finals
- **Idea:** Exploit a time-of-check/time-of-use gap between path validation and file reading, using worker/process behavior to make the safe check and the actual read resolve different files.
- **Difficulty:** high
- **Link:** https://blog.jinseo.kim/seccon-ctf-2023-finals-writeup/

### 36. Plain Blog — SECCON CTF 2023 Finals
- **Idea:** Abuse the challenge’s two-stage path handling and filesystem length edge case so `exists` and `open` disagree, bypassing the password/flag filter.
- **Difficulty:** high
- **Link:** https://blog.tyage.net/post/2023/2023-12-28-seccon/

### 37. Race Condition Writeup — public security case study
- **Idea:** Race a signature/approval workflow so concurrent requests reuse a state transition that should be single-use, producing unauthorized access to the protected result.
- **Difficulty:** high
- **Link:** https://www.reddit.com/r/bugbounty/comments/1ihlald

### 38. Wowza! — PlaidCTF 2021
- **Idea:** Race concurrent site-validation transactions so one request observes a stale pending record while another commits the state change, then chain the resulting polluted search state into the web exploit.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/27733

### 39. Off To The Races — ImaginaryCTF 2021
- **Idea:** Keep the privileged menu alive while a deliberately slow invalid regex check resets the shared admin flag, then call the flag purchase during the inconsistent state window.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29451

### 40. Postviewer v3 — Google CTF 2024 (CTFtime writeup)
- **Idea:** Exploit the browser-side race in the SafeContentFrame/hash-generation flow to create a privileged sandbox origin and bypass the intended isolation boundary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39220

### 41. Game Arcade — Google CTF 2024
- **Idea:** Abuse a race in the browser isolation/preview workflow so a resource is checked under one state and rendered under another, defeating the intended SafeContentFrame boundary.
- **Difficulty:** high
- **Link:** https://gist.github.com/terjanq/27230afcee73ee75484ac14ac53e78bc

### 42. aart.php — Ghost in the Shellcode 2015
- **Idea:** Trigger overlapping PHP requests against a shared temporary file so the check and use operate on different contents, turning the TOCTOU window into flag disclosure.
- **Difficulty:** high
- **Link:** https://www.skullsecurity.org/2015/gits-2015-aart-php-race-condition

### 43. aart — Ghost in the Shellcode 2015 (alternate writeup)
- **Idea:** Reproduce the web challenge’s race by sending concurrent requests while a temporary file is created and consumed, exploiting the short-lived inconsistent filesystem state.
- **Difficulty:** high
- **Link:** https://sekurak.pl/race-conditions-w-atakach-na-aplikacje-webowe-na-przykladzie-zadania-aart-ghost-in-the-shellcode-2015-ctf/

### 44. AIS3 Final CTF — race condition web challenge
- **Idea:** Race session/state updates in the PHP challenge so the application reaches a privileged code path with a stale authentication or balance value.
- **Difficulty:** high
- **Link:** https://blog.orange.tw/posts/2015-09-ais3-final-ctf-web-writeup-race/

### 45. Panic in the Northern Quadrant — THCon CTF 2026
- **Idea:** Request a temporary database backup and immediately fetch it before the cleanup routine deletes it, winning the backup-file TOCTOU window and extracting credentials/flag data.
- **Difficulty:** high
- **Link:** https://blog.ar-lacroix.fr/posts/2026/06/thcon-ctf-2026-web-crypto-write-up/

### 46. Speed — Srdnlen CTF 2025
- **Idea:** Use a forced coupon state and concurrent redemption requests to spend the same coupon multiple times before the server marks it consumed; an alternative race reaches the same business-rule bypass.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=psw_8oEDpVI

### 47. Race conditions on the web — security case-study writeup
- **Idea:** Compare real web races such as repeated withdrawals, invite redemption, and coupon reuse, where parallel requests pass a one-time check before the state is committed.
- **Difficulty:** high
- **Link:** https://www.josipfranjkovic.com/blog/race-conditions-on-web

### 48. Breaking the Competition — CTF race-condition writeup
- **Idea:** Submit overlapping scoring requests before the challenge records the first result, multiplying the awarded points and bypassing the intended single-award rule.
- **Difficulty:** high
- **Link:** https://medium.com/ctf-writeups/breaking-the-competition-bug-bounty-write-up-ca7cb7bc53f5

### 49. Single-endpoint race condition — PortSwigger lab writeup
- **Idea:** Send concurrent profile updates so a uniqueness check and the final email write observe different state, allowing an unauthorized account change.
- **Difficulty:** high
- **Link:** https://cybersecasad.com

### 50. Insufficient workflow validation — PortSwigger lab writeup
- **Idea:** Skip the intended checkout sequence and call the order-confirmation state directly, buying the restricted product without satisfying the balance check.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Business-Logic-Vulnerabilities/blv-8/
