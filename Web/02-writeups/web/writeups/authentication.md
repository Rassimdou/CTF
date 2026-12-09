# Authentication / Session / JWT / OAuth

_Research queue: 50 verified medium/high-difficulty CTF writeups._

## Writeups

### 1. Flag Jokes — NahamCon CTF 2020
- **Idea:** Forge an RSA-signed JWT by changing the username and pointing the verifier’s `jku` header to an attacker-controlled JWKS, bypassing the intended admin identity check.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21612

### 2. Silent Cartographer — Snyk Fetch the Flag 2023
- **Idea:** Identify Covenant C2, recover its default JWT secret, forge an admin token, and adapt the public exploit so the spawned listener binds to an externally reachable port.
- **Difficulty:** high
- **Link:** https://snyk.io/blog/snyk-fetch-the-flag-ctf-2023-writeup-silent-cartographer/

### 3. Cookie Mayhem! — OHxY CTF 2024
- **Idea:** Decode a nested JWT found in the session cookie, recognize the signing setup, then forge a replacement token with a chosen secret and submit it to the JWT-checking endpoint to obtain the flag.
- **Difficulty:** medium
- **Link:** https://blog.ar-lacroix.fr/posts/2024-6-ohxy-ctf-2024-writeup-stega-web/

### 4. ZeroTrust — LA CTF 2023
- **Idea:** Exploit an AES-GCM authentication-cookie implementation that never calls `decipher.final()`, recover the reusable CTR keystream from known plaintext, and splice a forged JSON path pointing at `/flag.txt` into the cookie.
- **Difficulty:** high
- **Link:** https://omeramiad.com/posts/zerotrust-writeup-la-ctf-2023/

### 5. Phantom Feed — HTB University CTF 2023
- **Idea:** Win the registration/verification race while a pathological email regex delays the request, obtain a token for an account that should be unverified, and then pivot through the OAuth flow to reach the protected service.
- **Difficulty:** high
- **Link:** https://owalid.com/writeups/phantom-feed

### 6. Didactic Octo Paddles — Cyber Apocalypse CTF 2023
- **Idea:** Exploit a JWT algorithm-confusion branch in the middleware: tokens using an unexpected algorithm are verified without the random secret, allowing a forged token to claim the administrator identity.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36581

### 7. jalyboy-baby — LINE CTF 2024
- **Idea:** Forge a JWT with the `none` algorithm and change the `sub` claim from the guest identity to `admin`, bypassing signature verification in the challenge’s parser.
- **Difficulty:** medium
- **Link:** https://j0ngbae.github.io/posts/LINE-CTF-2024-Write-up/

### 8. log me in — CSAW CTF 2024
- **Idea:** Register a normal user, then exploit the custom authentication-token encoding to alter the decoded UID to `0` and obtain the administrator-only flag.
- **Difficulty:** high
- **Link:** https://cryptocat.me/blog/ctf/2024/csaw/#log-me-in

### 9. Public Enemy — AppSec-IL CTF 2025
- **Idea:** Combine a JWT algorithm-list mismatch with `__proto__` header pollution to select HS256, recover the public key, sign a forged token with it as the HMAC secret, and set `isAdmin=true`.
- **Difficulty:** high
- **Link:** https://jctf.team/writeups/AppSec-IL-2025/Public_Enemy/

### 10. imagehost — b01lers CTF 2024
- **Idea:** Abuse a JWT `kid` path traversal to make the verifier load an attacker-controlled public key from the server filesystem, then sign an RS256 token claiming administrator privileges.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39145

### 11. Bad JWT — SECCON CTF 2023
- **Idea:** Set the JWT algorithm name to `constructor`; JavaScript property lookup resolves it through `Object`, producing a signature object that ignores the secret and permits an `isAdmin=true` token.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/23/hitcon-seccon-ctf-2023-writeup/#bad-jwt-107-solves

### 12. Fare Evasion — UIUCTF 2024
- **Idea:** Recover the signing secret from an error disclosure, alter the JWT role from `passenger` to `conductor`, and re-sign the token to cross the protected fare-control authorization boundary.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/39284

### 13. Locktalk — Cyber Apocalypse CTF 2024
- **Idea:** Exploit CVE-2022-39227 in an outdated `python-jwt` verifier to reuse a valid token signature with modified claims, changing the role to `administrator` without knowing the generated RSA key.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38742

### 14. Vault — pwnEd4 Quals 2023
- **Idea:** Exploit OAuth2 implicit-flow token handling and redirect behavior to make the admin bot receive an attacker-controlled authorization result, then obtain a privileged Vault session.
- **Difficulty:** high
- **Link:** https://www.cjxol.com/posts/pwned4-quals-ctf-web-vault-author-writeup/

### 15. jalyboy-jalygirl — LINE CTF 2024 (alternate writeup)
- **Idea:** Forge an ES256 JWT with `r=0` and `s=0`; the vulnerable Java ECDSA verifier accepts the invalid signature for the public key, allowing the `sub` claim to be changed to `admin`.
- **Difficulty:** high
- **Link:** https://www.h4ckan3derl1.tech/uploads/files/Jalyboy-Jalygirl.pdf

### 16. Password reset poisoning via middleware — PortSwigger lab writeup
- **Idea:** Inject `X-Forwarded-Host` into password-reset generation, make the victim’s reset link point to the attacker’s host, capture the token, and use it to set the victim’s password.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Authentication/auth-11/

### 17. JWT `jku` header injection — PortSwigger lab writeup
- **Idea:** Host an attacker-controlled JWK set, point the JWT’s `jku` header at it, sign a token with the matching private key, change `sub` to `administrator`, and access the admin panel.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/JWT/jwt-5/

### 18. i am confusion — DownUnderCTF 2024
- **Idea:** Exploit JWT algorithm confusion by supplying an RSA public key as an HMAC secret, forge the role-bearing token, and authenticate as the privileged user.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/DownUnderCTF-2024/web/i-am-confusion/

### 19. log me in — CSAW CTF 2024
- **Idea:** Recover the XOR key from a serialized authentication cookie, change the encoded `uid` from user to admin, and forge the privileged session token.
- **Difficulty:** high
- **Link:** https://medium.com/@napelyon55/log-me-in-web-from-csawctf-2024-1b19e0bba6ad

### 20. webby — Nullcon Berlin HackIM CTF 2025
- **Idea:** Analyze the admin-only MFA flow, identify the authentication/token-generation ordering flaw, and race requests to reach the privileged flag endpoint before the second-factor gate applies.
- **Difficulty:** high
- **Link:** https://github.com/S450R1/nullcon-ctf-writeups/tree/main/web/webby

### 21. Insomnia — Hack The Box
- **Idea:** Exploit a flawed JSON field-count validation condition by omitting the password field while naming the administrator, bypassing the login flow and receiving the flag.
- **Difficulty:** medium
- **Link:** https://www.linkedin.com/pulse/hackthebox-insomnia-writeup-web-hacking-ctf-challenges-motasem-hamdan-qnmnf

### 22. Question MFA — BSidesCT CTF 2025
- **Idea:** Analyze the MFA verification workflow and its client/server trust boundary, then bypass the intended second-factor check to obtain privileged access.
- **Difficulty:** high
- **Link:** https://mresecurity.com/blog/bsidesct-ctf-2025-writeup#question-mfa

### 23. LockTalk — Cyber Apocalypse 2024 (author writeup)
- **Idea:** Bypass a proxy path rule, obtain a valid JWT, then exploit CVE-2022-39227 in an old `python-jwt` verifier to modify the role claim without the signing key.
- **Difficulty:** high
- **Link:** https://cryptocat.me/blog/ctf/2024/htb-cyber-apocalypse/web/locktalk/

### 24. Java Box — Cyber Jawara International 2024
- **Idea:** Analyze a signed admin JWT and use asset-path error disclosure/path normalization behavior to expose the server’s implementation details and bypass the intended authorization boundary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39608

### 25. Username enumeration via different responses — PortSwigger Web Security Academy
- **Idea:** Distinguish invalid usernames from valid ones by response text, then brute-force the identified account’s password.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses

### 26. Broken brute-force protection with IP reset — PortSwigger Web Security Academy
- **Idea:** Interleave valid logins to the attacker’s own account with victim password guesses so the per-IP failure counter never reaches its blocking threshold.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/password-based/lab-broken-bruteforce-protection-ip-block

### 27. Multiple credentials per request — PortSwigger Web Security Academy
- **Idea:** Replace a JSON password string with an array of candidate passwords and exploit server-side iteration to bypass the intended one-password-per-request limit.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-multiple-credentials-per-request

### 28. Simple 2FA bypass — PortSwigger Web Security Academy
- **Idea:** Authenticate with the victim’s first factor and navigate directly to the account page instead of completing the second-factor route.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-simple-bypass

### 29. 2FA broken logic — PortSwigger Web Security Academy
- **Idea:** Change the verification identity parameter to the victim before brute-forcing the MFA code, exploiting a mismatch between the login session and verification target.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-broken-logic

### 30. 2FA brute-force with a session macro — PortSwigger Web Security Academy
- **Idea:** Use a Burp session-handling macro to re-authenticate before each request and brute-force the four-digit verification code without being logged out permanently.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack

### 31. Password reset broken logic — PortSwigger Web Security Academy
- **Idea:** Remove the reset token at submission time, change the hidden username to `carlos`, and set a new password because the server validates the token only when displaying the form.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-reset-broken-logic

### 32. Password brute-force via password change — PortSwigger Web Security Academy
- **Idea:** Abuse different error messages from the password-change endpoint to enumerate the victim’s current password without triggering the account-lock branch.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-brute-force-via-password-change

### 33. Brute-forcing a stay-logged-in cookie — PortSwigger Web Security Academy
- **Idea:** Reverse the predictable Base64-plus-MD5 cookie format from the attacker’s account, then generate candidates for the victim’s password and use the matching persistent cookie.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/other-mechanisms/lab-brute-forcing-a-stay-logged-in-cookie

### 34. Offline password cracking — PortSwigger Web Security Academy
- **Idea:** Obtain a leaked password hash through the account workflow, crack it offline with the supplied candidate list, and reuse the recovered credential to authenticate.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/other-mechanisms/lab-offline-password-cracking

### 35. Password reset poisoning via middleware — PortSwigger Web Security Academy
- **Idea:** Poison the password-reset host generated by middleware so the victim’s reset token is sent to the attacker-controlled server, then use it to set a new password.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-reset-poisoning-via-middleware

### 36. Reset Me — CTF web writeup
- **Idea:** Abuse the password-reset workflow’s user-enumeration and token-handling behavior, replay the reset request with a manipulated identity, and authenticate as the target account.
- **Difficulty:** high
- **Link:** https://alran.github.io/ctf-writeups/pages/reset-me

### 37. Question MFA — BSidesCT CTF 2025
- **Idea:** Analyze the MFA implementation and its client/server state transitions to bypass the second factor and reach the authenticated web application.
- **Difficulty:** high
- **Link:** https://mresecurity.com/blog/bsidesct-ctf-2025-writeup

### 38. log me in — CSAW CTF 2024 Quals
- **Idea:** Register a normal account, reverse the custom authentication-token encoding, and forge the token’s privileged UID field to authenticate as the administrator.
- **Difficulty:** high
- **Link:** https://blog.hokyun.dev/posts/csaw-ctf-2024-quals-writeup/

### 39. HelpfulDesk — NahamCon CTF 2024
- **Idea:** Reproduce the ScreenConnect setup-wizard authentication bypass by exploiting path normalization and the missing authorization boundary around the setup route.
- **Difficulty:** high
- **Link:** https://huskyhacks.io/blog/helpfuldesk-walkthrough-nahamcon-2024-ctf/

### 40. SqlSRF — SECCON 2017 Online CTF
- **Idea:** Use SQL injection to control the password value returned by the login query, derive the application’s reversible password transformation, and authenticate as a privileged user.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/8331

### 41. #DANCE — TSG CTF 2023
- **Idea:** Exploit weak AES-GCM tag-length validation and a malleable encrypted cookie to rewrite the guest identity to `admin` and pass the authentication check.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38151

### 42. Old Pal — LINE CTF 2023
- **Idea:** Bypass the challenge’s input filter and evaluation restrictions to reach the privileged branch of the authentication logic and obtain the flag.
- **Difficulty:** high
- **Link:** https://blog.8ay.ac/articles/2023-03-31/linectf-2023-web-oldpal-author-writeup-english-ver

### 43. Apocalypse Security — PatriotCTF 2022
- **Idea:** Work through the filter bypass and use the login response as an oracle to recover the administrator password character by character.
- **Difficulty:** high
- **Link:** https://x-c-3.github.io/posts/patriotctf-2022/

### 44. Juggalo Central — Fetch the Flag CTF 2022
- **Idea:** Analyze the login error differences and PHP type/validation behavior to bypass the intended credential check and enter the protected application.
- **Difficulty:** medium
- **Link:** https://snyk.io/blog/fetch-the-flag-ctf-2022-writeup-juggalo-central/

### 45. an-inaccessible-admin-panel — HSCTF 10
- **Idea:** Reverse the client-side login logic and recover the hard-coded or weakly derived credential needed to enter the hidden admin panel.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37128

### 46. JustCTF 2023 — authentication and session chain
- **Idea:** Analyze the login-created workspace/session state, abuse the challenge’s trust boundary, and use the resulting authenticated context to reach the protected flag directory.
- **Difficulty:** high
- **Link:** https://nese.team/writeup/jctf2023.pdf

### 47. Google CTF authentication bypass walkthrough
- **Idea:** Inspect the token and login validation path, then exploit the application’s incorrect trust in client-controlled authentication state to reach the privileged route.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=HOQzu0SQFWA

### 48. JWT vulnerabilities — TryHackMe walkthrough
- **Idea:** Practice authentication bypasses based on unsigned tokens, weak HMAC secrets, claim tampering, and algorithm confusion in a challenge setting.
- **Difficulty:** medium
- **Link:** https://motasem-notes.net/understanding-json-web-token-vulnerabilities-tryhackme/

### 49. JWT authentication challenge reference
- **Idea:** Compare practical token-forgery paths—`alg:none`, weak-key cracking, claim modification, and HS/RS confusion—against concrete CTF-style authentication flows.
- **Difficulty:** high
- **Link:** https://ctf.support/web/jwt/

### 50. jalyboy-baby — LINE CTF 2024
- **Idea:** Replace the accepted JWT algorithm with `none`, modify the subject claim from guest to admin, and access the privileged response without a valid signature.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/39013
