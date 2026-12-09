# GraphQL

GraphQL challenges often turn batching, aliases, introspection, or resolver
composition into an attack primitive that ordinary per-request rate limits miss.

## Quick reference

- **Typical sinks / entry points:** batched operations, aliases, introspection, resolver arguments.
- **Detection signal:** multiple logical queries are accepted inside one HTTP request.
- **Escalation path to flag:** rate-limit bypass, secret enumeration, resolver authorization flaws.
- **Tooling:** GraphQL IDEs, raw POST requests, query generators.

## Writeups

### 1. Force — corCTF 2023
- **Idea:** Use GraphQL aliases to place thousands of `flag(pin: ...)` resolver calls inside each rate-limited POST, brute-forcing a random secret in minutes instead of days.
- **Difficulty:** high
- **Link:** https://fireshellsecurity.team/corctf2023-web/

### 2. Looking Inwards — MetaCTF CyberGames 2021
- **Idea:** Run GraphQL introspection against the public endpoint, discover a hidden `super_super_secret_flag_dispenser` field and its Boolean argument, then invoke the undocumented resolver directly.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/31669

### 3. Maze Graph — Reply Cyber Security Challenge 2020
- **Idea:** Enumerate public GraphQL posts, notice gaps in the IDs, query the hidden non-public posts directly, and use a discovered `getAsset` resolver with `../` to retrieve the flag asset.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/24270

### 4. Best Schools — HeroCTF v5
- **Idea:** Abuse a GraphQL mutation exposed without adequate authorization/rate limiting to send repeated `increaseClickSchool` operations and push the flag-designated school over the required ranking threshold.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37020

### 5. Med Graph — TUCTF 2024
- **Idea:** Use GraphQL type introspection and nested `patient → doctor` relations to over-fetch fields that the patient role cannot query directly, recover doctor password hashes, crack one, and log in as a doctor.
- **Difficulty:** high
- **Link:** https://github.com/rux-one/tuctf-2025-writeups/tree/main/med-graph

### 6. The Mission — NahamCon CTF 2025
- **Idea:** Introspect the GraphQL API to discover report/user query shapes and enumerate user IDs, then retrieve another researcher’s report data through the exposed `user_id` relationship.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40301

### 7. E-Corp — 1337UP LIVE CTF 2023
- **Idea:** Abuse GraphQL validation suggestions to recover a hidden login mutation, then combine a user-agent-derived identifier with the exposed mutation to obtain a privileged authentication token.
- **Difficulty:** high
- **Link:** https://github.com/DominickVale/ecorp-ctf-challenge/blob/master/writeup.md

### 8. Real Christmas — GPN CTF 2025
- **Idea:** Use the exposed GraphQL mutations to manipulate the user’s activation/admin state and satisfy the flag resolver’s compound authorization checks.
- **Difficulty:** high
- **Link:** https://platypwnies.de/ctfs/gpn-ctf-2025/

### 9. Blueprint Heist — HTB Business CTF 2024
- **Idea:** Use GraphQL queries over GET to reach the `getDataByName` resolver through an SSRF/PDF-rendering path, then exploit its unsafely interpolated SQL argument to write a server-rendered payload and read the flag.
- **Difficulty:** high
- **Link:** https://ctf.smithsecurity.biz/htb-business-ctf-2024/web-blueprint-heist

### 10. Momomomomemomemo — LINE CTF 2023
- **Idea:** Inject GraphQL syntax into a memo identifier so one generated query returns both the requested memo and an aliased `memos` query, exposing all admin notes; chain it with redirect/prototype-pollution behavior to retrieve the result.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/03/27/en/linectf-2023-writeup/

### 11. Pokemon — CUHK CTF 2024
- **Idea:** Break out of a server-built GraphQL alias query with `\")`, inject `__schema`/`__type` introspection fields, enumerate hidden Digimon queries and token fields, and retrieve the flag from the final token field.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/CUHK-CTF-2024/Web-Exploitation/Pokemon/

### 12. Confessions — Hack.lu CTF 2020
- **Idea:** Enumerate GraphQL confession records, identify multiple flag-titled records, and use the changing SHA-256 hash field as a character oracle to reconstruct the flag incrementally.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24340

### 13. graphql-101 — LINE CTF 2024
- **Idea:** Abuse a GraphQL OTP checker that keeps forty three-digit challenges per source IP; enumerate the bounded OTP space through the query interface and submit all forty correct values to unlock the flag.
- **Difficulty:** medium
- **Link:** https://adragos.ro/line-ctf-2024/#graphql-101

### 14. Real Christmas — GPN CTF 2025
- **Idea:** Use GraphQL mutations and model-state assumptions to create or modify a user, then satisfy the `active`, `admin`, and account-age checks needed to access the flag resolver.
- **Difficulty:** high
- **Link:** https://github.com/Platypwnies/ctf-writeups

### 15. Hack The System — SpeedNet 2025
- **Idea:** Enumerate the GraphQL authentication schema and exploit the custom login/reset flow rather than the UI, using the API’s weaker authorization behavior to obtain the protected account and flag.
- **Difficulty:** medium
- **Link:** https://mohammadibnibrahim.medium.com/hack-the-system-speednet-6ff20a6c06a2

### 16. Bypassing GraphQL brute-force protections — PortSwigger lab writeup
- **Idea:** Introspect the GraphQL schema, then put many aliased login mutations into one request so the per-request rate limiter is bypassed while brute-forcing the target password.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Testing-GraphQL-APIs/graphql-4/

### 17. Performing CSRF exploits over GraphQL — PortSwigger lab writeup
- **Idea:** Enumerate the schema, confirm the endpoint accepts `application/x-www-form-urlencoded`, and submit a browser form containing a GraphQL `changeEmail` mutation to perform CSRF without a token.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Testing-GraphQL-APIs/graphql-5/

### 18. Accessing private GraphQL posts — PortSwigger lab writeup
- **Idea:** Query the broad `getAllBlogPosts` resolver and request hidden fields such as `isPrivate` and `postPassword` that the UI does not expose.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Testing-GraphQL-APIs/graphql-1/

### 19. Hidden GraphQL endpoint and introspection-filter bypass — PortSwigger lab writeup
- **Idea:** Probe common API paths with `__typename`, discover a GET-only GraphQL endpoint, insert a newline into `__schema` to evade a regex filter, and enumerate/delete a user.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Testing-GraphQL-APIs/graphql-3/

### 20. E-Corp — 1337UP LIVE CTF 2023
- **Idea:** Enumerate a GraphQL staff-data resolver, abuse identifier handling to retrieve security-question information, and use the leaked data to pivot into the protected C2 panel.
- **Difficulty:** high
- **Link:** https://github.com/DominickVale/ecorp-ctf-challenge

### 21. Med Graph — TUCTF 2024
- **Idea:** Use GraphQL introspection to enumerate hidden doctor fields, traverse patient-to-doctor relations despite role restrictions, extract password hashes, and authenticate as a doctor.
- **Difficulty:** high
- **Link:** https://github.com/rux-one/tuctf-2025-writeups

### 22. GraphQL Heist — Cyber Sentinel CTF 2025
- **Idea:** Use GraphQL introspection to map hidden resolvers, combine a forgery/SSRF primitive with the discovered API surface, and pivot to the flag-bearing internal service.
- **Difficulty:** high
- **Link:** https://brandonwolfe.net/Writeups/GraphQL_Heist_CTF_writeup.pdf

### 23. Finding a hidden GraphQL endpoint — PortSwigger Web Security Academy
- **Idea:** Probe common endpoint suffixes, recognize GraphQL from the `/api` error, use a universal query despite introspection defenses, and invoke the hidden user-management mutation.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/graphql/lab-graphql-find-the-endpoint

### 24. Access private GraphQL posts — PortSwigger Web Security Academy
- **Idea:** Query sequential post IDs and use the exposed `postPassword` field to read a private post omitted from the normal listing.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/graphql/lab-graphql-reading-private-posts

### 25. Accidental private GraphQL fields — PortSwigger Web Security Academy
- **Idea:** Introspection reveals a `getUser` resolver exposing credentials; enumerate the user ID and use the leaked administrator password to authenticate.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/graphql/lab-graphql-accidental-field-exposure

### 26. inspect — FooBar CTF 2023
- **Idea:** Discover the hidden `/graphql` endpoint, run introspection, enumerate a secret resolver, and query the undocumented field that contains the flag.
- **Difficulty:** medium
- **Link:** https://aftab700.gitbook.io/writeups/ctf/ctfs/foobar_ctf_2023

### 27. GraphQL introspection — Root-Me Web Server challenge
- **Idea:** Intercept the country-search request, use GraphQL introspection to enumerate the schema, reconstruct the hidden resolver, and query the flag-bearing record by ID.
- **Difficulty:** medium
- **Link:** https://nerdkakashi.github.io/Rootme-GraphQL-Introspection/

### 28. The Mission — NahamCon CTF 2025
- **Idea:** Introspect the account GraphQL API, enumerate researcher IDs and report relationships, then query the hidden report data associated with a privileged user.
- **Difficulty:** high
- **Link:** https://cryptocat.me/blog/ctf/2025/nahamcon/web/the_mission/

### 29. JUJUTSU KAISEN 2 — MapleCTF 2023
- **Idea:** Combine CSRF with a GraphQL-backed image validation oracle and cache/service-worker behavior to recover the flag one character at a time from valid-versus-invalid rendering.
- **Difficulty:** high
- **Link:** https://blog.bawolff.net/2023/10/ctf-writeup-jujutsu-kaisen-1-2-maplectf.html

### 30. Accidental exposure of private GraphQL fields — PortSwigger lab writeup
- **Idea:** Run introspection against `/graphql/v1`, find the undocumented `getUser` query, retrieve administrator credentials from exposed fields, and authenticate with them.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Testing-GraphQL-APIs/graphql-2/

### 31. GraphQL alias rate-limit bypass — corCTF 2023
- **Idea:** Place many candidate `flag(pin: ...)` calls behind GraphQL aliases so one request bypasses the per-request rate limit and enumerates the correct pin.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/corCTF-2023/web/force/

### 32. GraphQL injection and enumeration — CUHK CTF 2024
- **Idea:** Abuse the Pokémon challenge’s GraphQL resolver and enumerate accepted query inputs to extract data that the intended client flow does not expose.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/CUHK-CTF-2024/

### 33. GraphQL batching attack — HeroCTF v5
- **Idea:** Use GraphQL batching to submit many resolver operations in one HTTP request, bypassing request-level controls and extracting the protected challenge value.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/HeroCTF-v5/

### 34. Bypassing GraphQL brute-force protections — PortSwigger Web Security Academy
- **Idea:** Turn hundreds of password guesses into aliased login mutations inside a single GraphQL request, bypassing the API’s per-origin rate limiter.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/graphql/lab-graphql-brute-force-protection-bypass

### 35. Performing CSRF exploits over GraphQL — PortSwigger Web Security Academy
- **Idea:** Exploit a GraphQL endpoint that accepts `application/x-www-form-urlencoded` requests to forge a cross-site email-change mutation using the victim’s session cookie.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/graphql/lab-graphql-csrf-via-graphql-api

### 36. graphql-101 — LINE CTF 2024
- **Idea:** Use GraphQL’s flexible query structure and resolver behavior to test a large OTP space through aliases/batched fields, bypassing the intended one-check-at-a-time workflow.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39013

### 37. FlagCoin — Glacier CTF 2022
- **Idea:** Introspect the GraphQL schema, identify hidden fields and mutations, and use the exposed resolver contract to recover the protected flag value.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=5vZeHtP6VC0

### 38. GraphQL API abuse — CTF writeup collection
- **Idea:** Enumerate an exposed GraphQL schema, test object-level authorization and over-fetching, then use resolver inputs to access data outside the intended client workflow.
- **Difficulty:** high
- **Link:** https://www.appsecmaster.net/blog/ctf-writeup/

### 39. graphql-101 — LINE CTF 2024 (original author writeup)
- **Idea:** Abuse GraphQL aliases and the separation of query parameters from the JSON body to batch OTP guesses around a request-size and rate-limit control.
- **Difficulty:** high
- **Link:** https://adragos.ro/line-ctf-2024/#graphql-101&entry-39

### 40. File Share — Hexacon Challenge 2022
- **Idea:** Reach a hidden GraphQL endpoint through path traversal, use method override to invoke a mutation from a GET request, and exploit error-field disclosure to recover an MFA secret and access a protected share.
- **Difficulty:** high
- **Link:** https://challenge.hexacon.fr/writeups/ioonag-writeup.pdf

### 41. Friends — ShaktiCTF25
- **Idea:** Inspect the GraphQL implementation and abuse its exposed object graph and query behavior to reach data outside the intended friend-list workflow despite rate/depth controls.
- **Difficulty:** high
- **Link:** https://aiton.tistory.com/278

### 42. SpeedNet — Hack The Box Bug Bounty CTF 2025
- **Idea:** Enumerate GraphQL mutations, reset an administrator password through a developer-only mutation, then use alias-based batching to brute-force the rate-limited OTP verification.
- **Difficulty:** high
- **Link:** https://blog.whale-tw.com/2025/06/30/2025-bugbountyctf/

### 43. Operation Overflow — BSides Mumbai CTF 2025
- **Idea:** Batch thousands of number-guessing resolver calls under GraphQL aliases so a per-request limit can be bypassed and the secret range can be searched efficiently.
- **Difficulty:** high
- **Link:** https://tlualgosec.com/posts/writeup-Bsides-Mumbai-CTF/

### 44. Unified Authentication — GeekGame 2025
- **Idea:** Inject GraphQL syntax into string-interpolated variables, alias a boolean field onto an admin check, and satisfy authorization logic with a forged resolver response.
- **Difficulty:** high
- **Link:** https://ouuan.moe/post/2025/10/geekgame-2025-graphauth-ransomware

### 45. Davy Jones’ Putlocker — PlaidCTF 2023
- **Idea:** Chain playlist XSS with an admin bot and use the bot’s authenticated GraphQL mutation request to obtain the flag-bearing operation.
- **Difficulty:** high
- **Link:** https://blog.maple3142.net/2023/04/17/plaidctf-2023-writeups/

### 46. NoteQL — HackTheBox Business CTF 2021
- **Idea:** Dump the GraphQL schema, identify note and user operations, then combine resolver behavior with authorization weaknesses to access the protected challenge data.
- **Difficulty:** high
- **Link:** https://isopach.dev/HTB-Business-CTF-2021/

### 47. NoteQL — Hack The Box Business CTF 2021 (video walkthrough)
- **Idea:** Intercept the GraphQL-backed search request, run introspection, enumerate the hidden fields, and query the record containing the flag.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=0wPKzinwM7A

### 48. GraphQL batch query + alias — corCTF/SekaiCTF 2023
- **Idea:** Use GraphQL aliases to place many PIN candidates inside one request, bypassing the challenge’s ten-request limit and recovering the correct value.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2023/09/02/en/corctf-sekaictf-2023-writeup/

### 49. Momomomomemomemo — LINE CTF 2023
- **Idea:** Inject GraphQL syntax through the memo identifier, add an aliased `memos` field to the persisted query, and combine the resulting response with a redirect/prototype-pollution side channel to read the administrator’s memo.
- **Difficulty:** high
- **Link:** https://github.com/huli-hk/ctf-writeups/tree/master/LINE-CTF-2023

### 50. GraphQL account takeover — Hacker101 CTF BugDB
- **Idea:** Enumerate the GraphQL API, use the exposed password-reset mutation against an administrator email, and chain the resulting token flow into account takeover.
- **Difficulty:** high
- **Link:** https://blog.whale-tw.com/2024/08/11/hacker101ctf-bugdb/
