# Python / Dynamic-Language Jails

Python challenges that restrict builtins, imports, syntax, names, AST nodes,
or object access and require a sandbox escape.

## Writeups

### 1. PyAuCalc — 0CTF/TCTF 2020 Quals
- **Idea:** Bypass the audit-hook restrictions by using Python bytecode and `/proc/self/mem` for arbitrary process memory writes.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22111

### 2. hell_of_a_jail — INS'hAck 2019
- **Idea:** Bypass dot/underscore/length filters with indirect attribute access, reach `object.__subclasses__()`, recover an `os`-backed class, and execute a shell.
- **Difficulty:** high
- **Link:** https://de298.user.srcf.net/writeups/insa/jail.html

### 3. Pyjail Escape — ALLES! CTF 2020
- **Idea:** Recover the restricted interpreter source through `SourceFileLoader.get_data`, then use loader globals to reach `_os.system` despite cleared builtins.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23292

### 4. Jailbreak — SuSeC CTF 2020
- **Idea:** Use the already-loaded `ctypes` module and an alphanumeric/symbol-only payload to execute shellcode inside the Python jail.
- **Difficulty:** high
- **Link:** https://ptr-yudai.hatenablog.com/#394pts-Jailbreak-4-solves

### 5. Made Sense — WolvCTF 2024
- **Idea:** Escape a MakeJail by controlling a generated Makefile recipe and turning the build step into command execution.
- **Difficulty:** medium
- **Link:** https://nopedawn.github.io/posts/ctfs/2024/wolv-ctf-2024/#made-sense

### 6. pyjAil iS Mad — HeroCTF v4
- **Idea:** Recover a usable object graph from a filtered Python execution context and pivot through Python internals to restore command execution.
- **Difficulty:** medium
- **Link:** https://github.com/animant/Writeups/tree/master/HeroCTF2022/pyjAil

### 7. Pyjail — HeroCTF v5
- **Idea:** Use `object.__subclasses__()` and a reachable class initializer’s globals to obtain `os.system` while `eval` and `exec` are blacklisted.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/HeroCTF-v5/Misc/PyJail/

### 8. Python jail — Hack.lu CTF 2012
- **Idea:** Exploit the restricted Python environment’s object and exception behavior to recover the hidden key under severe syntax limitations.
- **Difficulty:** high
- **Link:** https://sysexit.wordpress.com/2012/10/26/hacklu-ctf-2012-python-jail-200-write-up/

### 9. Rattler Read — UIUCTF 2023
- **Idea:** Abuse `RestrictedPython` string-formatting behavior to obtain a guarded callable and invoke `/bin/sh` from the restricted execution environment.
- **Difficulty:** high
- **Link:** https://github.com/nikosChalk/ctf-writeups/blob/master/uiuctf23/pyjail/rattler-read/writeup/README.md

### 10. Python Jail Escape Techniques — CTF challenge collection
- **Idea:** Compare practical escapes through Unicode filters, walrus expressions, builtin recovery, object subclasses, and import machinery across challenge jails.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html

### 11. blindnesspyjail — jailCTF 2025
- **Idea:** Redirect the flag to stderr despite closed stdout, then use the classic `object.__subclasses__()` path to reach `os.system`.
- **Difficulty:** medium
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/blindness.html

### 12. dc jail — jailCTF 2025
- **Idea:** Build a `dc` program from alphabetic characters only, synthesize the required command byte, and use `dc`’s execute primitive for RCE.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/dc-jail.html

### 13. computer-monitor — jailCTF 2025
- **Idea:** Exploit Python 3.12 monitoring callbacks by changing the imported environment and triggering `antigravity` to launch the configured browser command.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/computer-monitor.html

### 14. impossible — jailCTF 2025
- **Idea:** Satisfy a letters/dot/brackets-only `eval` filter using attribute lookup and comprehension side effects to reconstruct `__import__('os').system('sh')`.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail/jailctf-2025-impossible.html

### 15. get and call — jailCTF 2024
- **Idea:** In an interactive Python jail that permits only attribute access and zero-argument calls, recursively walk `__dir__`, `__class__`, `__base__`, and `__subclasses__` until reaching builtins through an imported module, then use the debugger hook to read the flag.
- **Difficulty:** extreme
- **Link:** https://zenn.dev/tchen/articles/5c446d9dbd9920#%E2%9C%85-get-and-call-1068pts-22-715solves-%E3%82%AF%E3%83%AA%E3%82%A2%E7%8E%87-3.1

### 16. rustjail — jailCTF 2025
- **Idea:** Write a Rust program using only the allowed character set and abuse a compiler error path to print the bytes read from the flag file.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/rustjail.html

### 17. battlecode — jailCTF 2025
- **Idea:** Use an allowed import in the RestrictedPython game runner to pivot from the simulated robot environment into host-side command execution.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/battlecode.html

### 18. brainfudge — jailCTF 2025
- **Idea:** Find an expression whose behavior matches both Brainfuck interpretation and Python evaluation, turning the dual-language comparison into a flag disclosure.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/brainfudge.html

### 19. calc defanged — jailCTF 2025
- **Idea:** Rebind `license`’s printer setup or abuse object representation so the supposedly defanged calculator invokes a debugger and then a shell.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2025-10-04-jailctf-2025/calc-defanged.html

### 20. one — jailCTF 2025
- **Idea:** Work around the single-dot restriction by reusing `__getattribute__`, then traverse subclasses to recover a command-execution primitive.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#jailctf-2025-one

### 21. primal — jailCTF 2025
- **Idea:** Avoid banned attribute helpers and builtins by using `__reduce_ex__` globals, while constructing only prime-length words.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#jailctf-2025-primal

### 22. pyfuck — CrewCTF 2025
- **Idea:** Build the required payload using only alphabetic characters, parentheses, and a limited number of plus signs through generator expressions.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#crewctf-2025-pyfuck

### 23. Bytecode Bonanza — CrewCTF 2025
- **Idea:** Program with a tiny permitted opcode set, using stack duplication, inversion, addition, and conditional jumps to synthesize required arithmetic.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#crewctf-2025-bytecode-bonanza

### 24. TitleCase — WHY2025 CTF
- **Idea:** Use Unicode characters that evade a title-casing filter while remaining accepted by the Python parser and challenge validator.
- **Difficulty:** medium
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#why2025-ctf-titlecase

### 25. Michael Scottfield — FortID CTF 2025
- **Idea:** Trigger an interactive debugger without strings or numbers, then reach Python subclasses and builtins from the debugger context.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#fortid-ctf-2025-michael-scottfield

### 26. farquaad — LACTF 2025
- **Idea:** Recover forbidden names through dictionary enumeration when `e` is banned, then use subclasses to reach a command-execution path.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#lactf-2025-farquaad

### 27. Modulo — scriptCTF 2025
- **Idea:** Reconstruct lowercase strings with `%c`, synthesize integers arithmetically, and use subclass traversal without dots or builtins.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#scriptctf-2025-modulo

### 28. Astea — UIUCTF 2024
- **Idea:** Invoke a callable without ordinary calls using an f-string conversion side effect, then recover builtins from the callable’s globals.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#uiuctf-2024-astea

### 29. filterd — jailCTF 2024
- **Idea:** Turn a short input-length limit into a larger effective expression and reuse an existing callable to re-evaluate code.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#jailctf-2024-filterd

### 30. easyJail — HKCERT CTF 2025 Quals
- **Idea:** Exploit the specific builtin and syntax restrictions in a small Python jail to recover object capabilities and execute the flag-reading primitive.
- **Difficulty:** medium
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#hkcert-ctf-2025-quals-easyjail

### 31. the quasar files — jailCTF 2026
- **Idea:** Recover shell access without builtins or brackets by using `__getitem__` and docstring character extraction.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#jailctf-2026-the-quasar-files

### 32. collatz — jailCTF 2026
- **Idea:** Match a word-length Collatz sequence while traversing Python subclasses to import `subprocess` and launch a restricted shell.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#jailctf-2026-collatz

### 33. increasing — SECCON CTF 14 2026 Final
- **Idea:** Satisfy increasing token-length constraints with padded literals while recovering builtins through `__setattr__.__objclass__.__subclasses__()`.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#seccon-ctf-14-2026-final-increasing

### 34. sponsored — hxp 39C3 CTF 2025
- **Idea:** Use each punctuation character only once, saving intermediate values through comprehensions before reaching the `os._wrap_close` system primitive.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#hxp-39c3-ctf-2025-sponsored

### 35. SafePickle — TSG CTF 2025
- **Idea:** Avoid blocked pickle opcodes by using `BUILD` to overwrite a printer callback and trigger `code.interact` during object display.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#tsg-ctf-2025-safepickle

### 36. excepython — SECCON CTF 14 2025 Quals
- **Idea:** Store intermediate values in exception keys to avoid repeated punctuation and use subclass traversal to recover `system`.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#seccon-ctf-14-2025-quals-excepython

### 37. FÄNGELSE — Hack.lu CTF 2025
- **Idea:** Leak the flag through an exception argument while defeating a five-character limit using rebinding and Unicode identifiers.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#hacklu-ctf-2025-fängelse

### 38. no-nonsense — jailCTF 2024
- **Idea:** Use decorators instead of assignment/calls, Unicode AST-name confusion, and carriage returns to bypass the parser filter.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#jailctf-2024-no-nonsense

### 39. Jail Zero — UofTCTF 2024
- **Idea:** Replace alphabetic characters, digits, and underscores with Unicode mathematical/fullwidth lookalikes, then recover builtins through subclasses.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#uoftctf-2024-jail-zero

### 40. 1linepyjail — SECCON CTF 13 2024 Quals
- **Idea:** Fit the exploit on one line by reaching `pdb.set_trace()` through the subclass graph while avoiding direct builtin access.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#seccon-ctf-13-2024-quals-1linepyjail

### 41. ok-nice — ImaginaryCTF 2024
- **Idea:** Use arithmetic and indexing exceptions as a character oracle while reusing a small alphabet under a distinct-character limit.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#imaginaryctf-2024-ok-nice

### 42. calc — ImaginaryCTF 2024
- **Idea:** Turn an expression-only input into multi-statement execution with comprehensions, bypass the regex, and tamper with the audit-hook path.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#imaginaryctf-2024-calc

### 43. Snekbox — NTUA_H4CK 2024
- **Idea:** Bypass dangerous-function name filters through indirect lookup in `globals()` while staying within ASCII input.
- **Difficulty:** medium
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#ntua-h4ck-2024-snekbox

### 44. Squeezing Tightly On Arm — TBTL CTF 2024
- **Idea:** Respect one-occurrence character limits by caching intermediate objects, then use subclasses to recover restricted capabilities.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#tbtl-ctf-2024-squeezing-tightly-on-arm

### 45. typically not a revenge — TCP1P CTF 2024
- **Idea:** Replace digits, calls, assignments, commas, spaces, and `sys` with expression tricks and the `os._wrap_close` path.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#tcp1p-ctf-2024-typically-not-a-revenge

### 46. functional — TCP1P CTF 2024
- **Idea:** Construct a valid chain of zero-argument functions whose names satisfy a restrictive regular expression.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#tcp1p-ctf-2024-functional

### 47. unipickle — Dice CTF 2024 Quals
- **Idea:** Use pickle `STACK_GLOBAL` and `BINPUT` byte consumption to create a valid UTF-8 payload without whitespace.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#dice-ctf-2024-quals-unipickle

### 48. PyMagic — TCP1P CTF 2023
- **Idea:** Replace calls with `__class_getitem__`, synthesize strings and numbers from existing objects, and use carriage returns as whitespace.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#tcp1p-ctf-2023-pymagic

### 49. Blacklisted — b01lers CTF 2023
- **Idea:** Use decorators, form-feed whitespace, duplicate-word stripping, and Unicode normalization to evade a broad blacklist.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#b01lers-ctf-2023-blacklisted

### 50. just-another-pickle-jail — Sekai CTF 2023
- **Idea:** Abuse pickle `BUILD`, `BINPERSID`, and `NEXT_BUFFER` to overwrite an unpickler and invoke arbitrary functions despite opcode and module restrictions.
- **Difficulty:** extreme
- **Link:** https://jia.je/ctf-writeups/misc/pyjail.html#sekai-ctf-2023-just-another-pickle-jail
