# CTF Web Exploitation — Writeup Index

A reference library of public CTF writeups for **web exploitation**, grouped by
vulnerability class. Built for use *during* a CTF: skim the "Idea" lines in the
relevant file, find the one that rhymes with the challenge in front of you, open
the link.

## How to use this

1. Identify the class the challenge probably belongs to (look at the stack, the
   source if provided, and the challenge name).
2. Open `writeups/<class>.md`.
3. Read the **Quick reference** block at the top for sinks and escalation paths.
4. Scan the numbered **Idea** lines. They are written so a specific trick is
   recognisable in about five seconds.
5. Open the linked writeup for the full exploit.

## Rules this repo was built under

- Every entry is a **medium or high difficulty** challenge. Intro-level tasks
  were deliberately excluded.
- Every link was **fetched and verified** as live and on-topic at build time.
- No fabricated or guessed URLs.
- Entries favour **distinct ideas** over volume — the goal is 50 different
  tricks per class, not 50 links to the same trick.

## Index

| Class | File | Entries |
|---|---|---:|
| SQL injection | [sql-injection.md](writeups/sql-injection.md) | 50 |
| NoSQL injection | [nosql-injection.md](writeups/nosql-injection.md) | 50 |
| XSS / DOM XSS | [xss.md](writeups/xss.md) | 50 |
| SSTI | [ssti.md](writeups/ssti.md) | 50 |
| Prototype pollution | [prototype-pollution.md](writeups/prototype-pollution.md) | 50 |
| File upload | [file-upload.md](writeups/file-upload.md) | 50 |
| Path traversal / LFI | [path-traversal-lfi.md](writeups/path-traversal-lfi.md) | 50 |
| SSRF | [ssrf.md](writeups/ssrf.md) | 50 |
| XXE | [xxe.md](writeups/xxe.md) | 50 |
| Command injection | [command-injection.md](writeups/command-injection.md) | 50 |
| Deserialization | [deserialization.md](writeups/deserialization.md) | 50 |
| Auth / session / JWT / OAuth | [authentication.md](writeups/authentication.md) | 50 |
| Access control / IDOR | [access-control-idor.md](writeups/access-control-idor.md) | 50 |
| CSRF | [csrf.md](writeups/csrf.md) | 50 |
| CORS | [cors.md](writeups/cors.md) | 50 |
| Request smuggling | [request-smuggling.md](writeups/request-smuggling.md) | 50 |
| Cache poisoning / deception | [cache-poisoning.md](writeups/cache-poisoning.md) | 50 |
| WebSockets | [websockets.md](writeups/websockets.md) | 50 |
| GraphQL | [graphql.md](writeups/graphql.md) | 50 |
| Business logic / race conditions | [business-logic-race.md](writeups/business-logic-race.md) | 50 |

The counts are intentionally explicit. The project is **not complete** until
every class reaches 50 distinct, medium/high-difficulty, content-verified
writeups. The current aggregate count is not a completion metric; progress is
tracked per file above.

## Contributing / extending

`TEMPLATE.md` is the per-file format. Keep the "Idea" line specific: name the
sink, the gadget, and the escalation. "Used prototype pollution" is useless mid-CTF.
