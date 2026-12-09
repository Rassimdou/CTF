# SQL Injection

The strongest CTF SQLi entries use an observable response difference rather
than simply dumping a database: blind predicates, DB-specific operators, and
automation are common escalation patterns.

## Quick reference

- **Typical sinks / entry points:** login, search, numeric IDs, debug/query parameters.
- **Detection signal:** quote/error behavior or a controllable true/false response.
- **Escalation path to flag:** blind extraction, DB-specific file/code primitives, or authentication bypass.
- **Tooling:** Burp, response-difference scripts, sqlmap when appropriate.

## Writeups

### 1. A Simple Question — picoCTF 2018
- **Idea:** Use SQLite blind SQL injection and the response difference between “You are so close” and “Wrong” to extract the answer character-by-character with `LIKE`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/11814

### 2. Hacker Web Store — NahamCon CTF 2024
- **Idea:** Trigger SQLite error-based SQL injection in product creation, use the error/session data to recover the database path and schema, then extract user data and the signing material needed for the flag.
- **Difficulty:** high
- **Link:** https://blog.hamayanhamayan.com/entry/2024/05/26/084627

### 3. SQLi 2 — CTF_INSA 2024
- **Idea:** Find the injectable `id` parameter, determine the column count with `UNION SELECT`, then use MySQL `load_file` and `to_base64` through the union result to read application source and database configuration.
- **Difficulty:** medium
- **Link:** https://nouman404.github.io/CTFs/CTF_INSA_2024/Web/SQLi/

### 4. SQLi 3 — CTF_INSA 2024
- **Idea:** Use a union injection plus `INTO DUMPFILE` to write a PHP command shell into a writable web directory, then use the shell to access the database and continue to the flag.
- **Difficulty:** high
- **Link:** https://nouman404.github.io/CTFs/CTF_INSA_2024/Web/SQLi/#entry-4

### 5. WAF Protected Shop — m0leCon Beginner 2023
- **Idea:** Bypass the SQLi WAF with HTTP Parameter Pollution and an oversized repeated-parameter sequence, then perform blind SQL injection to enumerate tables and retrieve the flag.
- **Difficulty:** high
- **Link:** https://ctf.ulis.se/writeups/moleconbeginner2023/waf_shop/

### 6. Paginator v2 — Nullcon HackIM Goa 2025
- **Idea:** Work around comma splitting in a PHP/SQLite pagination parameter and use blind SQL injection to infer data from a separate flag table.
- **Difficulty:** high
- **Link:** https://mindcrafters.xyz/writeups/nullconctf-2025-web/

### 7. chill-site — TJCTF 2025
- **Idea:** Exploit SQLite blind SQL injection in the login username, using an error-triggering branch as a boolean oracle to enumerate schema data and recover the target account’s secret.
- **Difficulty:** high
- **Link:** https://jonathann403.github.io/posts/tjctf2025/

### 8. Asiacs — HCMUS CTF 2025
- **Idea:** Inject into an SQLite `LIKE` query and use a `UNION SELECT` over the application’s joined tables to expose the separate flag record.
- **Difficulty:** medium
- **Link:** https://linhnph05.github.io/posts/hcmusctf/hcmus2025/#entry-38

### 9. Blueprint Heist — HTB Business CTF 2024
- **Idea:** Inject SQL through the GraphQL `getDataByName` resolver, use a UNION payload to write attacker-controlled content into an error template, and execute it through the PDF-rendering path.
- **Difficulty:** high
- **Link:** https://ctf.smithsecurity.biz/htb-business-ctf-2024/web-blueprint-heist

### 10. What’s My Password? — IrisCTF 2024
- **Idea:** Use a UNION-based login injection to force the query to return a specific target account instead of the first database row, then read the returned password from the authenticated response.
- **Difficulty:** high
- **Link:** https://pshegger.github.io/posts/irisctf-2024/

### 11. A Simple Question — picoCTF 2018 (LionHack writeup)
- **Idea:** Turn a SQLite login-style SQL injection into a blind oracle by using `LIKE` prefixes and response differences, extracting the hidden answer one character at a time.
- **Difficulty:** medium
- **Link:** https://github.com/liuhack/writeups/blob/master/2018/picoCTF/A_simple_question/README.md

### 12. Fare Evasion — UIUCTF 2024
- **Idea:** Abuse a raw-MD5/Latin-1 encoding bug in a SQLite `kid` lookup: choose an input whose MD5 digest contains SQL syntax, inject an always-true `OR` predicate, and disclose the conductor signing key.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39296

### 13. SQL injection with raw MD5 hashes — security research writeup
- **Idea:** Construct an input whose raw MD5 digest contains quote/`OR` bytes, turning a query over binary hash output into an authentication bypass despite the application hashing the attacker’s input first.
- **Difficulty:** high
- **Link:** https://cvk.posthaven.com/sql-injection-with-raw-md5-hashes

### 14. la housing portal — LA CTF 2024
- **Idea:** Inject a comment-free `UNION SELECT` through the search parameter, satisfy the expected column count, and select the flag table’s value despite filters on SQL comment markers.
- **Difficulty:** medium
- **Link:** https://yocchin.hatenablog.com/entry/2024/02/21/234423

### 15. ez-sql — TJCTF 2023
- **Idea:** Bypass a six-character input-length check with an array parameter (`name[0]`), then use SQLite `UNION SELECT` queries against `sqlite_master` and the dynamically named flag table to recover the flag.
- **Difficulty:** high
- **Link:** https://ctf.bugku.com/writeup/detail/id/1096.html

### 16. SQLi filter bypass via XML encoding — PortSwigger lab writeup
- **Idea:** Encode SQL keywords as XML character references inside the stock-check XML, bypass the application’s filter, then use a `UNION SELECT` to enumerate the PostgreSQL schema and extract administrator credentials.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-18/

### 17. Blind SQLi with time delays and information retrieval — PortSwigger lab writeup
- **Idea:** Use conditional database sleep calls as a timing oracle, infer the administrator password one character at a time, and authenticate with the recovered secret.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-15/

### 18. Blind SQLi with conditional errors — PortSwigger lab writeup
- **Idea:** Inject into a tracking cookie, use Oracle `CASE` expressions and divide-by-zero errors as a Boolean oracle, and recover the administrator password character by character.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-12/

### 19. LetMeIn — Insomni’hack CTF 2024
- **Idea:** Satisfy strict prefix/suffix checks while injecting into the middle of a password, using a PostgreSQL `OR 1=1` payload to bypass the login query.
- **Difficulty:** medium
- **Link:** https://v0lk3n.github.io/writeup/Insomihack24/InsomnihackCTF2024-WriteUp.html

### 20. SMS — CyCTF 2024
- **Idea:** Inject through the HTTP `Date` header to insert a controlled account, then combine authenticated access with a PHP filter-chain oracle to recover the flag.
- **Difficulty:** high
- **Link:** https://h4ck.run/ctf/sms-cyctf24-web

### 21. SQL injection vulnerability in a WHERE clause — PortSwigger lab writeup
- **Idea:** Terminate a category predicate with a comment so the hidden product condition is removed and all unreleased products are returned.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-1/

### 22. SQL injection login bypass — PortSwigger lab writeup
- **Idea:** Inject a comment into the username field to remove the password predicate and authenticate as the administrator without knowing the password.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-2/

### 23. UNION injection to determine column count — PortSwigger lab writeup
- **Idea:** Incrementally add `ORDER BY` and `UNION SELECT` probes until the response reveals the number of columns accepted by the vulnerable query.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-3/

### 24. UNION injection to find a text-compatible column — PortSwigger lab writeup
- **Idea:** Use `NULL` placeholders and a marker string across UNION positions to identify which returned column accepts attacker-controlled text.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-4/

### 25. UNION injection to retrieve data from another table — PortSwigger lab writeup
- **Idea:** Enumerate the database schema through UNION results, locate the credential table, and extract administrator credentials from a different table than the original query.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/SQL-Injection/sqli-5/

### 26. WHERE-clause hidden data — PortSwigger Web Security Academy
- **Idea:** Alter a product category predicate with a tautology so the application returns products that the original `released=1` condition was meant to hide.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data

### 27. SQL injection login bypass — PortSwigger Web Security Academy
- **Idea:** Terminate the username string and comment out the password predicate to authenticate as the administrator without knowing the password.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/sql-injection/lab-login-bypass

### 28. UNION attack to determine column count — PortSwigger Web Security Academy
- **Idea:** Use `NULL` values in successive UNION queries to determine how many columns the original SELECT returns before extracting data.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/sql-injection/union-attacks/lab-determine-number-of-columns

### 29. UNION attack for a text-compatible column — PortSwigger Web Security Academy
- **Idea:** Place a supplied marker in each UNION column until one position accepts string data and reflects it in the result.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/sql-injection/union-attacks/lab-find-column-containing-text

### 30. UNION attack retrieving multiple values — PortSwigger Web Security Academy
- **Idea:** Concatenate username and password fields into one returned column when the query exposes only a single useful text position.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-multiple-values-in-single-column

### 31. Database version enumeration — PortSwigger Web Security Academy
- **Idea:** Use UNION output and database-specific version functions to identify the backend and adapt subsequent schema queries.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-mysql-microsoft

### 32. Database contents enumeration — PortSwigger Web Security Academy
- **Idea:** Query system tables through UNION injection to discover table and column names, then retrieve credentials from the discovered users table.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-non-oracle

### 33. Blind SQLi conditional response oracle — PortSwigger Web Security Academy
- **Idea:** Turn a tracking cookie into a boolean oracle, infer password length, and recover each administrator-password character from the presence of a response marker.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/sql-injection/blind/lab-conditional-responses

### 34. Blind SQLi conditional errors — PortSwigger Web Security Academy
- **Idea:** Trigger a database error only when a tested condition is true, using status differences to enumerate the administrator password character by character.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/sql-injection/blind/lab-conditional-errors

### 35. Blind SQLi time-delay extraction — PortSwigger Web Security Academy
- **Idea:** Use conditional `pg_sleep` execution to distinguish correct password characters from incorrect guesses when the application returns identical bodies.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/sql-injection/blind/lab-time-delays-info-retrieval

### 36. Breaking Authentication — CTF@CIT 2025
- **Idea:** Exploit the login form with SQL injection, enumerate the application database, and dump the secrets table to recover the flag.
- **Difficulty:** high
- **Link:** https://www.dkly.top/blog/post/ctf-cit-2025-write-up-breaking-authentication-via-sql-injection

### 37. Blind Me — Cyber Invasion CTF 2025
- **Idea:** Use boolean-based blind SQL injection in a profile identifier, enumerate the database and tables with sqlmap, and extract the flag from the secrets table.
- **Difficulty:** high
- **Link:** https://sajjadsiam.medium.com/cyber-invasion-2025-complete-ctf-writeup-journey-5e1bbcdbb188

### 38. Asiacs — HCMUS CTF 2025
- **Idea:** Inject a UNION branch into an SQLite `LIKE` query to select the flag column directly from the hidden flag table.
- **Difficulty:** medium
- **Link:** https://linhnph05.github.io/posts/hcmusctf/hcmus2025/

### 39. chill-site — TJCTF 2025
- **Idea:** Exploit blind SQLite SQL injection and use an error-triggering function as a conditional oracle to enumerate tables, columns, and the target user’s secret.
- **Difficulty:** high
- **Link:** https://jonathann403.github.io/posts/tjctf2025/#entry-39

### 40. Fare Evasion — UIUCTF 2024 (Landon Crabtree writeup)
- **Idea:** Find SQL injection inside a hashed key lookup, generate an MD5 value whose raw bytes break the quoted query, and recover the conductor signing secret.
- **Difficulty:** high
- **Link:** https://notes.landon.pw/notes/ctf/uiuctf/2024/fare-evasion

### 41. sql — TAMUctf 2018
- **Idea:** Inject through unsanitized login parameters to bypass the `WHERE username/password` predicate, then patch the vulnerable query with proper escaping.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/8897

### 42. SQLite blind SQL injection — Hack The Box Cyber Apocalypse
- **Idea:** Use a boolean/time-based SQLite oracle in the web application and automate character-by-character extraction of the hidden flag.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=WmCioU9F2_8

### 43. Inject the Halls with EXEC Queries — Advent of Cyber 2023
- **Idea:** Identify an unsafely concatenated search parameter, exploit SQL Server behavior and verbose errors, then use the exposed query path to alter or disclose application data.
- **Difficulty:** medium
- **Link:** https://blog.danniranderis.dk/2023/12/10/day-10-sql-injection-advent-of-cyber-2023-tryhackme-challenge/

### 44. too-many-admins — Backdoor CTF 2023
- **Idea:** Use a UNION-based SQL injection to dump the flag from a database column, with a secondary route through PHP magic-hash authentication bypasses.
- **Difficulty:** high
- **Link:** https://ireland.re/posts/Backdoor_CTF_2023_Web/

### 45. Blind SQL Injection — TISC 2023
- **Idea:** Treat the login response as a blind oracle, enumerate the administrator password character by character, and use the recovered secret to solve the reminder application.
- **Difficulty:** high
- **Link:** https://www.csit.gov.sg/docs/default-source/tisc-2023-writeup/ou-yang-zhong-liang-tisc-2023-writeup.pdf

### 46. la-housing-portal — LA CTF 2024
- **Idea:** Exploit the housing portal’s SQL-backed input with a crafted query to bypass the intended lookup and obtain the challenge flag.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=Z4P667ayUsg

### 47. Where is my cash — ALLES! CTF 2020
- **Idea:** Chain reflected XSS, cache behavior, SSRF, and a SQL injection in the internal wallet endpoint to create a privileged wallet and retrieve its flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23282

### 48. Fare Evasion — UIUCTF 2024 (author repository)
- **Idea:** Exploit an SQL statement built from an MD5-derived JWT key identifier, find a hash whose raw bytes inject a boolean expression, and extract signing keys.
- **Difficulty:** high
- **Link:** https://github.com/Samik081/ctf-writeups/blob/master/UIUCTF%202024/web/fare_evasion.md

### 49. Secure Coding — TAMUctf 2019
- **Idea:** Trace the vulnerable SQL construction in the secure-coding challenge and use controlled input to bypass the intended authentication query.
- **Difficulty:** medium
- **Link:** https://github.com/shawnduong/ctf-writeups/blob/master/2019-TAMU/Secure-Coding/SQL.md

### 50. ISCTF 2025 official web writeup
- **Idea:** Analyze a recent web challenge’s SQL query construction and use the documented injection path to bypass filtering and retrieve protected database data.
- **Difficulty:** high
- **Link:** https://2025.isc.tf/wp/WriteUP.pdf
