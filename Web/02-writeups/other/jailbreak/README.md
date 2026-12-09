# CTF Jailbreak / Sandbox-Escape Writeups

Curated non-AI CTF misc writeups about escaping restricted interpreters,
shells, language sandboxes, and runtime/container jails.

## Scope

This collection excludes AI prompt jailbreaks. Each entry records the main
escape primitive, difficulty, and a public writeup link. The target is 50
content-verified entries per category.

| Category | File | Target |
|---|---|---:|
| Python / PyJail | [pyjail.md](writeups/pyjail.md) | 50 |
| JavaScript / Node Jail | [javascript-jail.md](writeups/javascript-jail.md) | 50 |
| Bash / Restricted Shell | [bash-restricted-shell.md](writeups/bash-restricted-shell.md) | 50 |
| Other Language / Interpreter Jails | [language-jails.md](writeups/language-jails.md) | 50 |
| Seccomp / Namespace / Container Sandbox | [sandbox-escape.md](writeups/sandbox-escape.md) | 50 |
| VM / Runtime Escape | [vm-runtime-escape.md](writeups/vm-runtime-escape.md) | 50 |

## Current progress

| Category | Verified entries |
|---|---:|
| Python / PyJail | 50 |
| Bash / Restricted Shell | 50 |
| JavaScript / Node Jail | 50 |
| Other Language / Interpreter Jails | 50 |
| Seccomp / Namespace / Container Sandbox | 50 |
| VM / Runtime Escape | 50 |

## Verification standard

- The linked page must be public and describe the named challenge or escape.
- The idea must be specific to the entry, not a generic jail-escape tip.
- Challenge solutions are prioritized over generic tutorials.
- Repeated publications are separated only when their writeup sections are
  independently identifiable; otherwise a different source is required.
