# CTF Pwn / Binary-Exploitation Writeups

Curated non-web CTF writeups focused on binary exploitation. Each entry names
the primary exploitation primitive, difficulty, and a public writeup link.

## Scope

The collection is organized by precise exploitation technique. Entries are
selected from CTF writeups and technical blogs, with preference for medium or
high-difficulty challenges and solutions that explain the relevant primitive.

The repository currently contains 300 entries: 50 per topic across six topic
files. Sources intentionally include CTFtime mirrors, team repositories,
independent research blogs, official CTF PDFs, and technical writeup sites.

| Topic | File | Target |
|---|---|---:|
| Stack Control / Classic Buffer Overflow | [stack-control.md](writeups/stack-control.md) | 50 |
| ret2libc / ROP / Code Reuse | [ret2libc-rop.md](writeups/ret2libc-rop.md) | 50 |
| Format String Exploitation | [format-string.md](writeups/format-string.md) | 50 |
| Heap Allocator Exploitation | [heap-exploitation.md](writeups/heap-exploitation.md) | 50 |
| Use-After-Free / Type Confusion | [uaf-type-confusion.md](writeups/uaf-type-confusion.md) | 50 |
| Kernel / Seccomp / Sandbox Pwn | [kernel-sandbox.md](writeups/kernel-sandbox.md) | 50 |

## Verification standard

- The linked page must be public and describe the named challenge.
- The listed idea must be supported by the writeup, not inferred only from
  the challenge title or tags.
- Difficulty is kept at medium/high/expert; easy-only introductory exercises
  are excluded.
- Repeated challenge names are used only when the writeups demonstrate
  independently identifiable techniques; otherwise a different challenge is
  required.
- The final audit checks entry counts, link counts, exact URL uniqueness, and
  that no mirror-page prompt-injection instructions were copied into the files.
- Live shell-based HTTP probing may be unavailable in restricted environments;
  availability/content should be rechecked by opening the links when using the
  collection.
