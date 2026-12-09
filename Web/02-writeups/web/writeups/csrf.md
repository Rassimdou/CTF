# CSRF

CSRF challenges become non-trivial when the target action is hidden behind a
bot, a stateful client, a weak token, or a cross-origin protocol interaction.

## Quick reference

- **Typical sinks / entry points:** state-changing GET/POST routes, missing SameSite defenses, admin bots, Socket.IO actions.
- **Detection signal:** a cross-origin page can cause a privileged browser to send a valid state-changing request.
- **Escalation path to flag:** admin action, cookie theft through a chained XSS, or account takeover.
- **Tooling:** Burp, browser devtools, HTML/JS proof-of-concept pages.

## Writeups

### 1. ChatUWU — Real World CTF 5th
- **Idea:** Combine a cross-origin browser interaction with a client-side XSS: redirect the admin’s Socket.IO client to an attacker server, inject HTML through the chat renderer, and expose the admin cookie.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36057

### 2. Sharer’s World — HITCON CTF 2023
- **Idea:** Abuse an SXG `cert-uri` to make the admin browser issue a cross-origin GET to the bot’s visit endpoint, forcing it to load the attacker’s signed XSS document under the privileged origin.
- **Difficulty:** high
- **Link:** https://blog.splitline.tw/hitcon-ctf-2023/

### 3. StylePen — Hack.lu CTF 2023
- **Idea:** Bypass the custom HTML sanitizer, then use dangling markup or a nested-form parser quirk to capture the rater’s CSRF token and submit an attacker-chosen URL to the admin-bot endpoint.
- **Difficulty:** high
- **Link:** https://realansgar.dev/writeups/stylepen-hacklu-ctf-2023/

### 4. metaverse — LA CTF 2023
- **Idea:** Use stored HTML/JavaScript in a metapost to make the admin bot issue a cross-site POST to `/friend`; because the state-changing endpoint has no CSRF protection, the bot adds the attacker as a friend and reveals its protected display name.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/36172

### 5. TBDXSS — Perfect Blue CTF 2021
- **Idea:** Submit a cross-origin form to install an XSS payload in the admin’s note, then use the bot’s same-origin window navigation and a named window to read the protected note despite iframe restrictions.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30882

### 6. Cat Chat — Google CTF 2020
- **Idea:** Abuse the chat application’s state-changing GET commands, which lack CSRF protection, to make a privileged browser perform authenticated actions and expose the administrator’s secret through the chat flow.
- **Difficulty:** high
- **Link:** https://terjanq.github.io/google-ctf-writeups/

### 7. Secret Notes — IRON CTF 2024
- **Idea:** CSRF the admin into an attacker account, use profile XSS to overflow the cookie jar, then exploit cookie path precedence so the attacker’s session is sent to `/profile` while the admin session remains available for reading notes.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39556

### 8. Building Blocks Market — UMassCTF 2026
- **Idea:** Combine cache key/path desynchronization with unsafe cache-control parsing to leak the admin CSRF token and submission ID, then submit a cross-site form that approves the attacker’s product.
- **Difficulty:** high
- **Link:** https://ctfbase.com/writeup/20260411_umasscybersec_building_blocks_market

### 9. Whistle origin-reflection CSRF — Sonar Security Research 2024
- **Idea:** Send a malicious page from an arbitrary Origin to a Whistle instance whose CORS middleware reflects it, then use credentialed cross-site requests to invoke privileged proxy commands.
- **Difficulty:** high
- **Link:** https://www.sonarsource.com/blog/never-underestimate-csrf-why-origin-reflection-is-a-bad-idea/

### 10. CSRF Challenge — SecurityBoat 2023
- **Idea:** Observe that the application only checks whether a CSRF token parameter exists, not whether it is valid, and submit a cross-origin form with the token omitted to perform the protected state change.
- **Difficulty:** medium
- **Link:** https://securityboat.net/csrf-ctf-challenge-nov-23-solution/

### 11. elforms — Advent of CTF 2024
- **Idea:** Abuse a referer-only CSRF defense that permits requests without `Referer`; set a form’s meta referrer policy to `none`, then use the admin tester’s cookie-bearing browser to submit attacker-chosen `id` and `tester_id` values and expose the secret form.
- **Difficulty:** high
- **Link:** https://cyberstudents.net/advent/2024/challenges?challenge=cm52w2jhb025469h2br2x1011

### 12. SameSite Lax bypass via cookie refresh — PortSwigger Web Security Academy
- **Idea:** Refresh the victim’s session cookie through an OAuth login flow opened after a user click, then submit a cross-site state-changing POST during Chrome’s newly-issued-cookie grace window.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-cookie-refresh

### 13. CSRF token tied to a non-session cookie — PortSwigger Web Security Academy
- **Idea:** Swap a CSRF token and non-session `csrfKey` cookie from another account, then inject that cookie through a response-splitting search parameter before delivering the cross-site email-change request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-non-session-cookie#entry-21

### 14. CSRF where token is not tied to user session — PortSwigger Web Security Academy
- **Idea:** Obtain a valid single-use CSRF token in the attacker’s session, reuse it in a victim-targeted email-change request, and deliver the cross-site form because the server validates the token without binding it to the victim’s session.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-not-tied-to-user-session

### 15. Memo-ry — PUCTF 2025
- **Idea:** Notice that CSRF tokens are globally generated for the same action and are not bound to the current session, obtain a token from an attacker-accessible page, and use it with same-site request conditions to change the visibility of the flag memo.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/PUCTF-2025/web/Memo-ry/

### 16. CSRF with broken Referer validation — PortSwigger lab writeup
- **Idea:** Exploit a Referer validation routine that only checks whether the header begins with the trusted origin, then use a crafted same-origin-looking URL to submit the victim’s email-change request.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-12/

### 17. SameSite Lax bypass via cookie refresh — PortSwigger lab writeup
- **Idea:** Open the OAuth login flow from a user click to refresh the session cookie, then submit the cross-site email-change POST during Chrome’s short newly-issued-cookie grace period.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-10/

### 18. SameSite Lax bypass via method override — PortSwigger lab writeup
- **Idea:** Turn a top-level cross-site GET into a state-changing POST using a framework’s `_method` override, bypassing Chrome’s default Lax cookie restriction.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-7/

### 19. SameSite Strict bypass via sibling domain — PortSwigger lab writeup
- **Idea:** Exploit a sibling-domain XSS to perform a same-site WebSocket connection with the victim’s cookies, then use cross-site WebSocket hijacking to read private chat history.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-9/

### 20. CSRF where Referer validation depends on header presence — PortSwigger lab writeup
- **Idea:** Submit the victim’s email-change form from an attacker page and suppress the `Referer` header with a `no-referrer` meta policy, bypassing a validation routine that rejects only an explicitly wrong header.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-11/

### 21. Token tied to a non-session cookie — PortSwigger lab writeup
- **Idea:** Obtain a CSRF token belonging to the attacker, exploit a cookie-setting primitive on a sibling host to plant its matching cookie, and submit a forged state-changing request as the victim.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-non-session-cookie

### 22. Token not tied to the user session — PortSwigger lab writeup
- **Idea:** Reuse a valid token from the attacker’s account because the application checks only token existence, not ownership by the victim’s session.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-not-tied-to-user-session#entry-22

### 23. CSRF token duplicated in a cookie — PortSwigger lab writeup
- **Idea:** Forge both the request token and matching cookie value after finding a cookie-setting behavior, defeating a weak double-submit-token implementation.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-duplicated-in-cookie

### 24. Token validation depends on request method — PortSwigger Web Security Academy
- **Idea:** Convert the protected email-change POST to GET so the application skips CSRF-token validation, then deliver the state-changing request from the exploit server.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-request-method

### 25. Token validation depends on token presence — PortSwigger Web Security Academy
- **Idea:** Remove the CSRF parameter entirely because validation runs only when the parameter exists, then submit the forged email-change form to the victim.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-token-being-present

### 26. SameSite Strict bypass via client-side redirect — PortSwigger Web Security Academy
- **Idea:** Use a same-site client-side redirect gadget to initiate the sensitive request after navigation, bypassing the browser’s Strict cookie restriction.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-client-side-redirect

### 27. CSRF vulnerability with no defenses — PortSwigger Web Security Academy
- **Idea:** Build an auto-submitting cross-site form that changes the victim’s email address because the state-changing endpoint has no token, origin, or SameSite defense.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/csrf/lab-no-defenses

### 28. SameSite Lax bypass via method override — PortSwigger Web Security Academy
- **Idea:** Turn a top-level cross-site GET into the application’s state-changing POST with the `_method=POST` override, causing the browser to send the Lax session cookie.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override

### 29. CSRF with broken Referer validation — PortSwigger Web Security Academy
- **Idea:** Put the trusted lab origin inside a query string in an attacker-controlled Referer value, exploiting substring validation to pass the cross-domain check.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-broken

### 30. Referer validation depends on header presence — PortSwigger Web Security Academy
- **Idea:** Suppress the Referer header with a `no-referrer` policy because the server rejects an explicitly foreign header but accepts a missing one.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-depends-on-header-being-present

### 31. SameSite Strict bypass via sibling domain — PortSwigger Web Security Academy
- **Idea:** Use reflected XSS on a vulnerable sibling subdomain, which is same-site despite being cross-origin, to launch a WebSocket state-changing request with the victim’s Strict cookie.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain

### 32. SameSite restrictions via newly issued cookies — PortSwigger Web Security Academy
- **Idea:** Trigger a cookie refresh and immediately exploit the browser’s short Lax grace period to deliver a cross-site state-changing request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-cookie-refresh

### 33. SameSite Lax bypass through a vulnerable sibling domain — PortSwigger Web Security Academy
- **Idea:** Chain a same-site sibling-domain injection into a cross-origin request so the browser includes the Lax session cookie on the sensitive action.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-sibling-domain

### 34. Token not tied to user session — PortSwigger Web Security Academy
- **Idea:** Obtain a valid CSRF token in the attacker’s session, use a cookie-setting gadget to place the matching session cookie in the victim’s browser, and deliver the attacker-controlled token with the forged request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-not-tied-to-user-session#entry-34

### 35. Token tied to a non-session cookie — PortSwigger Web Security Academy
- **Idea:** Set the non-session CSRF cookie to a known attacker value through a sibling-domain cookie injection, then submit the same value in the cross-site request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-non-session-cookie#entry-35

### 36. Token tied to user session — PortSwigger Web Security Academy
- **Idea:** Analyze token/session binding and exploit the application’s weak association between the submitted token and the authenticated session to perform the protected email change.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-user-session

### 37. SameSite Lax bypass via client-side redirect — PortSwigger Web Security Academy
- **Idea:** Abuse an on-site client-side redirect gadget so the final state-changing request is treated as same-site and carries the Strict session cookie.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-client-side-redirect#entry-37

### 38. CSRF with broken Referer validation — PortSwigger Web Security Academy
- **Idea:** Put the trusted hostname in an attacker-controlled Referer query string and use `Referrer-Policy: unsafe-url` so naive substring validation accepts the forged request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-broken#entry-38

### 39. CSRF vulnerability with no defenses — PortSwigger lab writeup
- **Idea:** Auto-submit a cross-site HTML form to the email-change endpoint because the state-changing request has no token or origin validation.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-1/

### 40. Token validation depends on request method — PortSwigger lab writeup
- **Idea:** Switch the forged request from POST to GET so the application’s token check is skipped while the state-changing handler still executes.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-2/

### 41. Token validation depends on token presence — PortSwigger lab writeup
- **Idea:** Omit the CSRF parameter entirely because the validation branch only runs when a token is present, then submit the cross-site form.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-3/

### 42. Double-submit cookie bypass — PortSwigger lab writeup
- **Idea:** Use CRLF injection to set the CSRF cookie to an attacker-chosen value, then submit the same value in the form and satisfy the broken double-submit check.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/CSRF/csrf-6/

### 43. Viper — redpwnCTF 2020
- **Idea:** Chain an admin-bot XSS with CSRF-token leakage and cache manipulation to make the privileged bot create a flag-bearing object on the attacker’s behalf.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21819

### 44. Dotlocker 2 — Hack the Vote 2020
- **Idea:** Exploit a subtle CSRF-decorator/NoSQL validation flaw to disclose the token, then use an SSRF-as-a-service endpoint to submit the privileged action to the admin.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24589

### 45. The Block City Times — UMass Cybersecurity CTF
- **Idea:** Use stored XSS in the editorial bot to obtain an authenticated admin context, extract the CSRF token, and call the development-only reporting workflow.
- **Difficulty:** high
- **Link:** https://ctfbase.com/writeup/20260411_umasscybersec_the_block_city_times

### 46. Building Blocks Market — UMassCTF 2026
- **Idea:** Cache-deceive the authenticated admin submissions page to recover its deterministic CSRF token and pending ID, then approve the item with a normal cross-site form POST.
- **Difficulty:** high
- **Link:** https://ctfbase.com/writeup/20260411_umasscybersec_building_blocks_market#entry-46

### 47. 2Cool4School — Kalmar CTF 2023
- **Idea:** Follow the multi-service login flow, locate the CSRF weakness in the grade-changing workflow, and use the resulting authorized request to change the student’s grade.
- **Difficulty:** high
- **Link:** https://omeramiad.com/posts/2cool4school-writeup-kalmar-ctf-2023/

### 48. Form-action hijacking — PortSwigger security issue writeup
- **Idea:** Inject an attacker-controlled form action so a victim submits credentials or CSRF tokens to the attacker, enabling a follow-on forged request.
- **Difficulty:** high
- **Link:** https://portswigger.net/kb/issues/00501500_form-action-hijacking-reflected

### 49. Robust Defenses for Cross-Site Request Forgery — Stanford security paper
- **Idea:** Analyze origin-header validation and browser state transitions as practical CSRF exploit and defense cases, including attacks that bypass token-only assumptions.
- **Difficulty:** high
- **Link:** https://seclab.stanford.edu/websec/csrf/csrf.pdf

### 50. Chaining file upload XSS with CSRF — security case study
- **Idea:** Use a same-origin uploaded script to execute in an authenticated browser, then forge state-changing requests despite the application’s CSRF controls.
- **Difficulty:** high
- **Link:** https://kurtisebear.com/2026/03/28/chaining-file-upload-xss-admin-compromise/
