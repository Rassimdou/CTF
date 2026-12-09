# NoSQL Injection

NoSQL CTF challenges commonly expose MongoDB query objects or interpolate user
input into JavaScript predicates. The most useful ideas are operator injection,
regex-based blind extraction, and JavaScript-expression breaks.

## Quick reference

- **Typical sinks / entry points:** JSON search filters, login fields, `$where`, `$regex`, collection selectors.
- **Detection signal:** query operators or regex objects alter result counts/authentication.
- **Escalation path to flag:** blind character extraction, login bypass, or query-scope escape.
- **Tooling:** Burp, JSON/form encoding, small response-difference scripts.

## Writeups

### 1. NoSequel — NahamCon CTF 2025
- **Idea:** Query the `flags` collection with a regex predicate and extract the flag one hexadecimal character at a time from a match/no-match response.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/40296

### 2. flag-shop — HSCTF 10
- **Idea:** Break out of a MongoDB `$where` JavaScript expression and test `this.flag.includes(...)` to blind-bruteforce the flag through the search API.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37166

### 3. Wild Goose Hunt — Cyber Apocalypse 2021
- **Idea:** Inject MongoDB’s `$regex` operator into the login form and use success/failure as an oracle to recover the admin password, which is itself the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/27869

### 4. Tammy’s Tantrums — NiteCTF 2024
- **Idea:** Break out of a MongoDB `$where` JavaScript predicate, target the document whose title is `flag`, and use conditional `sleep()` delays to extract the flag character-by-character as blind NoSQL injection.
- **Difficulty:** high
- **Link:** https://blog.leonardotamiano.xyz/writeups/nitectf-2024-web-tammys-tantrums/

### 5. NoSequel — NahamCon CTF 2025
- **Idea:** Use a MongoDB `$regex` predicate against the flags collection as a blind oracle, iterating candidate characters until the complete flag is extracted.
- **Difficulty:** medium
- **Link:** https://cryptocat.me/blog/ctf/2025/nahamcon/web/no_sequel/

### 6. mogodb — HSCTF 10 (2023)
- **Idea:** Break out of the user-controlled JavaScript expression inside MongoDB’s `$where` clause and inject an always-true condition to bypass the login predicate.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37131

### 7. No SQL Injection — picoCTF 2024
- **Idea:** Submit MongoDB query operators such as `$ne` or `$gt` in the login fields so the credential predicate matches a user without knowing a valid password.
- **Difficulty:** medium
- **Link:** https://hawksec.gitbook.io/pt/writeups/picoctf/web-exploitation/no-sql-injection

### 8. Dotlocker 2 — Hack The Vote 2020
- **Idea:** Inject MongoDB operators into the JSON CSRF-token fields, use a `$regex` predicate to bypass the CSRF lookup, and chain the NoSQLi into an admin action.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24589

### 9. Pas seulement BSON — European Cyber Week CTF 2016
- **Idea:** Use PHP array syntax with MongoDB’s `$ne` operator to bypass authentication, then switch to `$regex` queries to recover the password one character at a time.
- **Difficulty:** high
- **Link:** https://blog.raw.pm/en/ECW-2016-pas-seulement-BSON/

### 10. Companies API — Wizer CTF #16
- **Idea:** Bypass a blacklist that blocks most MongoDB operators by using the overlooked `$regex` operator to broaden a company lookup and retrieve records outside the intended query.
- **Difficulty:** medium
- **Link:** https://wizer-ctf.com/writeups/ctf16.html

### 11. flag-shop — HSCTF 10
- **Idea:** Turn a MongoDB-backed search into server-side JavaScript injection, then use a blind Boolean oracle (`this.flag.includes(...)`) to recover the flag character by character despite the lack of direct output.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37188

### 12. Extracting data with NoSQL operator injection — PortSwigger lab walkthrough
- **Idea:** Inject MongoDB operators into a JSON-backed query, use a regular-expression predicate to identify matching records, and turn response differences into a blind data-extraction oracle.
- **Difficulty:** medium
- **Link:** https://yusheng.dev/port-swigger/nosql-injection/

### 13. Extract administrator password with JavaScript NoSQL injection — PortSwigger Web Security Academy
- **Idea:** Inject JavaScript conditions into a MongoDB user lookup, determine the administrator password length, and enumerate each lowercase character with a Burp Intruder oracle.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data

### 14. Extract unknown fields with NoSQL operator injection — PortSwigger Web Security Academy
- **Idea:** Use `$ne` and `$where` injection to confirm JavaScript evaluation, enumerate `Object.keys(this)` to discover an unknown reset-token field, then extract its value character by character and use it to reset Carlos’s password.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-unknown-fields

### 15. No Sql Injection — picoCTF 2024
- **Idea:** Send a MongoDB operator object such as `{"$ne": null}` in the password field, bypass the Mongoose credential comparison, and decode the flag stored in the resulting cookie.
- **Difficulty:** medium
- **Link:** https://medium.com/%40Welcome0To0MyWorld/no-sql-injection-challenge-76357f51e2d2

### 16. NoSQL operator injection to bypass authentication — PortSwigger lab writeup
- **Idea:** Replace login scalar values with MongoDB `$ne`, `$in`, and `$regex` objects, identify the randomized administrator username, and authenticate without knowing its password.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/nosql-injection/nosqli-2/

### 17. NoSQL injection to extract administrator data — PortSwigger lab writeup
- **Idea:** Inject JavaScript into a `$where`-backed user lookup, use response differences as a Boolean oracle to recover the administrator password character by character, then log in as that user.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/nosql-injection/nosqli-3/

### 18. Detecting JavaScript-expression NoSQL injection — PortSwigger lab writeup
- **Idea:** Trigger MongoDB syntax errors, compare true/false conditional responses, and append an always-true JavaScript expression to expose unreleased products.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/nosql-injection/nosqli-1/

### 19. Flag Shop — HSCTF 10 (author blog)
- **Idea:** Break out of a MongoDB `$where` JavaScript predicate in the search API, then use a Boolean `includes()` oracle to recover the flag one character at a time.
- **Difficulty:** high
- **Link:** https://theromanxpl0.it/posts/2023/06/hsctf-10-flag-shop/

### 20. NoSequel — NahamCon CTF 2025
- **Idea:** Abuse a MongoDB-backed regex search over the hidden `Flags` collection, use server error messages to discover the accepted query grammar, and brute-force the flag prefix through match/no-match responses.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40282

### 21. NoSQL — Cybertalent CTF 2026
- **Idea:** Bypass a blacklist intended to stop SQL injection in an Express flag checker, then use SQL-expression quirks and the checker’s Boolean response as an inference oracle to recover the flag.
- **Difficulty:** high
- **Link:** https://www.cs.princeton.edu/~ri8992/2026/01/cybertalent/

### 22. NoSQL operator injection — PortSwigger lab notes
- **Idea:** Replace scalar login fields with MongoDB `$regex` and `$ne` objects, identify the randomized administrator username, and bypass authentication without the password.
- **Difficulty:** medium
- **Link:** https://miranda-bai.github.io/PortSwigger%20Labs/NoSQL%20injection/

### 23. NoSQL syntax injection to extract data — PortSwigger lab notes
- **Idea:** Inject JavaScript into a MongoDB `$where` predicate, use a Boolean response oracle to test password length and characters, and recover the administrator password incrementally.
- **Difficulty:** high
- **Link:** https://yusheng.dev/port-swigger/nosql-injection/#entry-23

### 24. NoSQL injection extraction lab — HACKLIDO walkthrough
- **Idea:** Exploit a MongoDB lookup endpoint with conditional JavaScript expressions, enumerate hidden fields, and use the changed response to extract protected user data.
- **Difficulty:** high
- **Link:** https://hacklido.com/blog/1064-nosql-injection-detection-exploitation-and-fixes

### 25. NoSQL injection detection — PortSwigger Web Security Academy
- **Idea:** Break out of a JavaScript expression in a category filter with a boolean expression, turning a false condition into a true one and exposing unreleased products.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-detection

### 26. NoSQL authentication bypass — PortSwigger Web Security Academy
- **Idea:** Inject MongoDB query operators into JSON login parameters so the password comparison becomes a non-empty object query and authenticates without the password.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-bypass-authentication

### 27. NoSQL data extraction — PortSwigger Web Security Academy
- **Idea:** Use a `$where`/regular-expression style injection as a boolean oracle to enumerate the administrator password character by character.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data#entry-27

### 28. flag-shop — HSCTF 10
- **Idea:** Exploit blind JavaScript/NoSQL injection in the MongoDB-backed search predicate, turn conditional evaluation into a response oracle, and recover the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37188#entry-28

### 29. Tammy’s Tantrums — NiteCTF 2024
- **Idea:** Inject JavaScript into a MongoDB `$where` clause, select the record titled `flag`, and use timing/conditional behavior to exfiltrate the hidden value.
- **Difficulty:** high
- **Link:** https://blog.leonardotamiano.xyz/writeups/nitectf-2024-web-tammys-tantrums/#nosql

### 30. No SQL Injection — picoCTF 2024 (alternate writeup)
- **Idea:** Replace login values with MongoDB operator objects such as `$ne` so the query matches a user without valid credentials, then decode the returned token containing the flag.
- **Difficulty:** medium
- **Link:** https://krill-x7.github.io/2024/03/27/PicoCTF.html

### 31. NoSQL Injection — picoCTF 2024 (Japanese writeup)
- **Idea:** Use `$ne`, `$gt`, or `$or` operator injection against the login query, obtain the post-login token from storage, and decode it to recover the flag.
- **Difficulty:** medium
- **Link:** https://kdnakt.hatenablog.com/entry/2024/04/21/picoctf-2024-writeups

### 32. NoSQL injection extracting unknown fields — PortSwigger Web Security Academy
- **Idea:** Use a `$where` JavaScript predicate as a Boolean oracle, first discover the unknown field name and then recover its value character by character.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-unknown-fields#enumeration

### 33. Second-order NoSQL injection — Intigriti January 2023 challenge
- **Idea:** Inject a NoSQL payload during one workflow step, then trigger its later use in a second-order database operation to change the application’s authenticated behavior.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=bAWOY2sim4o#second-order

### 34. NoSequel — NahamCon CTF 2025
- **Idea:** Inject a MongoDB regex search against the `flags` collection and automate character-by-character prefix testing to extract the flag through a boolean response oracle.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40296#second-analysis

### 35. NoSQL Injection — picoCTF 2024 video walkthrough
- **Idea:** Manipulate the JSON query operators accepted by the challenge’s MongoDB-backed login/search endpoint, then use the returned behavior to bypass the intended query and obtain the flag.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=d3_tfmlWcD4

### 36. FLUXX — KnightCTF 2024
- **Idea:** Abuse the challenge’s InfluxDB query construction with NoSQL-style operator/input manipulation to alter the server-side predicate and recover the flag.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=BdsPxBGhOgw

### 37. flag-shop — HSCTF 10
- **Idea:** Inject JavaScript into a MongoDB `$where` predicate and use a Boolean `flag.includes(prefix)` oracle to recover the flag one character at a time.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37166#alternate

### 38. No Sequels 2 — ångstromCTF 2019
- **Idea:** Use blind MongoDB operator injection against the login flow, testing password prefixes until the authenticated session can be forged and the flag retrieved.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/14942

### 39. speedapp2 — Defcon China CTF 2019
- **Idea:** Inject a MongoDB `$regex` object into the signed login parameters to enumerate the administrator username, then chain the resulting authentication weakness into the challenge’s later RCE.
- **Difficulty:** high
- **Link:** https://r3kapig.com/writeup/20190601-defconchina/

### 40. mogodb — HSCTF 10
- **Idea:** Abuse the web application’s MongoDB-backed lookup with a crafted operator object, bypass the intended credential predicate, and use the resulting authenticated path to reach the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37131#alternate

### 41. Dotlocker 2 — Hack The Vote CTF 2020
- **Idea:** Exploit a subtle NoSQL injection in the CSRF decorator to leak the token, then chain it with SSRF and stored XSS to perform the privileged action as the administrator.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24589#nosql

### 42. Blind NoSQL injection — NiteCTF 2024
- **Idea:** Review a Next.js codebase to locate a blind MongoDB injection, construct a Boolean oracle, and automate extraction of the hidden flag.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=-_HtlNQb9QI

### 43. Moongoose — Fetch the Flag CTF 2022
- **Idea:** Combine directory traversal source disclosure, JavaScript prototype manipulation, and MongoDB query injection to bypass authentication and remove guesswork from the flag lookup.
- **Difficulty:** high
- **Link:** https://snyk.io/jp/blog/fetch-the-flag-ctf-2022-writeup-moongoose/

### 44. Second-order NoSQL injection — Intigriti January 2023 Challenge
- **Idea:** Persist attacker-controlled MongoDB operators during one request, then trigger their interpretation in a later application flow to alter the server-side query.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=bAWOY2sim4o#second-order-nosql

### 45. HackingCamp Web challenge — HackingCamp 2024
- **Idea:** Abuse an omitted MongoDB `$type` operator in a JSON password query to match any string-valued password and obtain the administrator session.
- **Difficulty:** high
- **Link:** https://jhanks.kr/27

### 46. NOSQL — BCA CTF 2024
- **Idea:** Exploit regex construction around an attacker-controlled name parameter to manipulate the application’s lookup and recover the hidden result from the line-based data source.
- **Difficulty:** medium
- **Link:** https://davidshenkerman.github.io/ctfs/2024/06/16/Week-5-BCACTF.html

### 47. Percetron — Cyber Apocalypse 2024
- **Idea:** Chain WebSocket smuggling and SSRF into direct access to the backend MongoDB service, alter privileged data, and continue through Cypher/OS injection to the flag.
- **Difficulty:** high
- **Link:** https://blog.saintbarber.xyz/posts/percetron/

### 48. No vuln, trust me — HumanCTF
- **Idea:** Inject Redis commands through a newline-sensitive parameter and use the server-side data-store query path to read or rename the flag value.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/18603

### 49. FLUXX — KnightCTF 2024
- **Idea:** Abuse an InfluxDB/NoSQL-style query parameter by breaking the intended expression, turning the backend query into an attacker-controlled predicate that reveals protected data.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=BdsPxBGhOgw#fluxx

### 50. Advanced NoSQL injection exploitation guide — Intigriti
- **Idea:** Work through operator injection, JavaScript `$where` execution, timing-based extraction, and authentication/password-reset abuse patterns with concrete request examples.
- **Difficulty:** high
- **Link:** https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-nosql-injection-nosqli-vulnerabilities
