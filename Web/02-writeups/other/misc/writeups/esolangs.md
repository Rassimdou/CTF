# Language Jails / Esolangs / Custom Interpreters

Non-Python language sandboxes and restricted interpreters used in CTF misc
challenges.

## Writeups

### 1. Baby PHP — Hack.lu CTF 2018
- **Idea:** Combine PHP stream wrappers with loose type juggling to satisfy staged checks and reach the flag condition.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/11846

### 2. zshfuck — DiceCTF 2024 Quals
- **Idea:** Choose a six-character Zsh alphabet and exploit Zsh expansions and coprocess behavior to execute the filesystem’s `getflag` binary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38954

### 3. Gondola — SekaiCTF 2025
- **Idea:** Reverse a LuaJIT/WASM checker and its embedded WASI shim to understand the restricted runtime and derive an accepted flag.
- **Difficulty:** high
- **Link:** https://writeups.thebusfactoris1.online/posts/gondola-sekaictf-2025/

### 4. PHP stream-wrapper jail — Hack.lu CTF 2018
- **Idea:** Use `data://` input as a file-like source, then exploit PHP’s numeric conversion rules to bypass an exact-value comparison.
- **Difficulty:** medium
- **Link:** https://n3on.github.io/ctf/2018/10/28/hacklu-baby-php.html

### 5. Luaky — HITCON CTF 2017 Quals
- **Idea:** Work inside a Lua environment with `os` and `io` removed, then exploit the exposed game callback and predictable PRNG state to defeat the service.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/7956#luaky

### 6. curl | zsh — LakeCTF Qualifications
- **Idea:** Use the constrained Zsh execution environment and shell expansion behavior to operate on the challenge’s Git-backed data and recover the protected value.
- **Difficulty:** medium
- **Link:** https://jh123x.com/blog/2022/lakectf-misc-curl-zsh/

### 7. zshfuck — DiceCTF 2024 Quals alternate writeup
- **Idea:** Use Zsh globbing as a wildcard substitute while selecting no more than six permitted characters, then execute the nested `getflag` path.
- **Difficulty:** high
- **Link:** https://nightxade.github.io/ctf-writeups/writeups/2024/Dice-CTF-Quals-2024/misc/zshfuck.html

### 8. Secure OCaml Sandbox — PlaidCTF 2021
- **Idea:** Use OCaml runtime callbacks and a deliberately unsafe type-confusion path to escape a heavily reduced standard library and reach native memory corruption.
- **Difficulty:** extreme
- **Link:** http://eternal.red/2021/secure-ocaml-sandbox/

### 9. mini converter — CODEGATE CTF 2019 Preliminary
- **Idea:** Exploit Ruby’s interpolated `String#unpack` format and the affected runtime’s under-read behavior to obtain arbitrary memory disclosure from the conversion service.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/13012

### 10. pearl — ImaginaryCTF 2025
- **Idea:** Abuse Perl’s two-argument `open` pipe semantics through a URL-decoded newline and a single trailing pipe that the blacklist fails to reject, yielding command execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40430

### 11. Jailoo Warmup — FwordCTF 2020
- **Idea:** Use PHP’s case-insensitive function names, string increments, and allowed punctuation to synthesize a `readfile` payload without entering letters directly.
- **Difficulty:** high
- **Link:** https://www.y4y.space/2020/08/31/fword-ctf-writeup/

### 12. Slasher — Nullcon Berlin HackIM 2025
- **Idea:** Build a quote-free and digit-free PHP expression from permitted functions, reconstruct the filename, and read `flag.php` through an `eval` filter bypass.
- **Difficulty:** high
- **Link:** https://blog.hitc.at/posts/ctf/nullcon-berlin-hackim-2025-ctf/slasher/

### 13. Cloud Computing — 0CTF/TCTF 2020 Quals
- **Idea:** Defeat a PHP upload/eval filter and `open_basedir` using array-shaped parameters, dynamically built identifiers, and the `phuck3` directory-boundary bypass.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/22014

### 14. hard to say — HITCON CTF 2015 Quals
- **Idea:** Write a ten-byte non-alphanumeric Ruby payload using backtick command execution, interpolation, and the `$.` line-number variable to synthesize `$0`.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/1969

### 15. LFA — 34C3 CTF 2017
- **Idea:** Exploit a heap out-of-bounds read/write in a Ruby native extension, then use the only permitted `readv` syscall on the pre-opened flag descriptor.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/8518

### 16. phpfuck_fixed — UIUCTF 2021
- **Idea:** Generate a PHP expression using only a tiny character alphabet, then satisfy the five-distinct-character restriction and evaluate it to read `flag.php`.
- **Difficulty:** high
- **Link:** https://ctf.0xff.re/2021/uiuctf_2021/phpfuck

### 17. Jail — Singapore Cyber Conquest 2017
- **Idea:** Recover command execution from a Ruby blacklist that removes methods incorrectly, then call the still-functional `Kernel.system` through the evaluated top-level binding.
- **Difficulty:** medium
- **Link:** https://nandynarwhals.org/scc2017-jail/

### 18. little riddle — CODE BLUE CTF 2018 Quals
- **Idea:** Bypass Ruby `$SAFE=3` with the untaint-aware `Fiddle::Pointer` interface, obtain arbitrary memory access, and finish with a constrained ROP chain.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10594

### 19. Red Island — Cyber Apocalypse CTF 2022
- **Idea:** Reach Redis through SSRF/Gopher, then escape its Lua scripting sandbox with `package.loadlib` and Lua I/O to execute the flag reader.
- **Difficulty:** high
- **Link:** https://www.hackthebox.com/blog/red-island-ca-ctf-2022-web-writeup

### 20. Rainy Redis — BSidesTLV CTF 2021
- **Idea:** Analyze a Redis Lua sandbox and use the challenge’s modified Lua implementation plus unsafe loading behavior to regain native-side capabilities.
- **Difficulty:** extreme
- **Link:** https://pwner.gg/ctf-writeups/2021-09-19-bsides-tlv-ctf-rainy-redis

### 21. phpjail — ImaginaryCTF 2022
- **Idea:** Bypass a PHP character blacklist by bitwise-complementing the desired function name and arguments, URL-encoding the resulting bytes, and invoking the recovered function dynamically.
- **Difficulty:** medium
- **Link:** https://imaginaryctf.org/ArchivedChallenges/22

### 22. Jail Escaping PHP — Ringzer0 Team Online CTF
- **Idea:** Evade disabled functions and a quote/slash/letter filter by using PHP filesystem primitives and wildcard-based name construction to read the jailed flag.
- **Difficulty:** high
- **Link:** https://blog.dornea.nu/2016/06/20/ringzer0-ctf-jail-escaping-php/

### 23. Luaky — HITCON CTF 2017 Quals
- **Idea:** Work within a Lua interpreter with `os` and `io` removed, exploit the predictable incrementing opponent, and build a valid `play()` strategy using only the permitted runtime.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/7956

### 24. Very Luaky — HITCON CTF 2017 Quals
- **Idea:** Precompute jumps through the remaining Lua PRNG state and identify the active opponent from observed hands, solving the harder multi-bot variant without filesystem APIs.
- **Difficulty:** high
- **Link:** https://github.com/ymgve/ctf-writeups/tree/master/hitcon2017quals/crypto-very_luaky

### 25. Lutella — ASEAN Cyber Shield 2024 Preliminaries
- **Idea:** Recover original Lua I/O functions retained in `debug.getregistry().safe_method` after the jail deletes `io` and `os` from globals, then use them to read the flag.
- **Difficulty:** high
- **Link:** https://vicevirus.github.io/posts/acs-2024-writeup/

### 26. nocaml — UIUCTF 2025
- **Idea:** Bypass an OCaml standard-library blacklist by reaching runtime primitives such as `caml_sys_open`, `caml_ml_input_char`, and `Stdlib__Sys.command` through the compiled environment.
- **Difficulty:** high
- **Link:** https://theromanxpl0.it/posts/2025/07/uiuctf-25-nocaml/

### 27. grunt — 33C3 CTF 2016
- **Idea:** Abuse a Lua game’s unchecked removal of a nonexistent attack to create an out-of-bounds attack table, then overwrite a GOT entry and redirect it to `system`.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/5242

### 28. prolog-jail — ImaginaryCTF 2025
- **Idea:** Treat the apparent Prolog jail as a Node service and exploit Tau-Prolog’s prototype-pollution bug in `put_attr/3` to reach JavaScript capabilities.
- **Difficulty:** high
- **Link:** https://imaginaryctf.org/ArchivedChallenges/61

### 29. baby ruby — DownUnderCTF 2023
- **Idea:** Use Ruby backtick execution through a four-character `eval` limit, then redirect the spawned shell’s stdout to stderr because the wrapper hides normal output.
- **Difficulty:** medium
- **Link:** https://silk.one/blog/2023/09/03/downunderctf-2023-baby-ruby--real-baby-ruby-writeups/#baby-ruby

### 30. real baby ruby — DownUnderCTF 2023
- **Idea:** Evade the four-character Ruby limit without backticks by constructing `/chal/flag` with `?/`, appending it to `ARGV`, and reading it through the `ARGF` stream.
- **Difficulty:** high
- **Link:** https://silk.one/blog/2023/09/03/downunderctf-2023-baby-ruby--real-baby-ruby-writeups/#real-baby-ruby

### 31. Baby Ruby Escaping — HITCON CTF 2017 Quals
- **Idea:** Defeat a Ruby TracePoint blacklist by using the retained `Readline` object and callback behavior to execute a shell while avoiding monitored method/class names.
- **Difficulty:** extreme
- **Link:** https://ultramangaia.github.io/blog/2017/hitcon-ctf-2017.html#baby-ruby-escaping

### 32. Jail Escaping PHP — Ringzer0 Team Online CTF Level 4
- **Idea:** Work around disabled PHP functions and a heavily filtered input by using PHP’s filesystem and string primitives to reach the flag under a custom `php.ini`.
- **Difficulty:** high
- **Link:** https://woj.app/2398.html

### 33. safe-compiler — Hspace CTF 2023
- **Idea:** Bypass a C compiler jail’s `;`, `include`, syscall, and memory-function blacklist using expression statements, implicit declarations, and compiler-supported constructs.
- **Difficulty:** high
- **Link:** https://littledev0617.tistory.com/68

### 34. C Jail Level 3 — Ringzer0 Team Online CTF
- **Idea:** Evade a C source filter banning `asm`, syscalls, and `\x` escapes by using octal/integer character construction and the preloaded dynamic environment.
- **Difficulty:** high
- **Link:** https://blog.dornea.nu/2016/09/19/ringzer0-ctf-jail-escaping-c/

### 35. C jailbreak revenge — Layer7 CTF
- **Idea:** Defeat a C jail’s identifier blacklist with token-pasting macros such as `m##a##i##n`, then compile a payload that reaches command execution.
- **Difficulty:** high
- **Link:** https://ggyul-e.tistory.com/6

### 36. jellyjail — jailCTF 2024
- **Idea:** Use the overlooked lowercase Jelly `v` atom to read a second line and evaluate it, bypassing the two-character blacklist and reaching Python’s `open()`.
- **Difficulty:** extreme
- **Link:** https://gist.github.com/ky28059/e9170fdb1df865a9811ef434c097e781

### 37. cppjail — b01lers CTF 2024
- **Idea:** Abuse C++ template instantiation and the supplied `Jail`/`Lock` types as a compile-time oracle, leaking flag characters despite bans on identifiers, spaces, and preprocessor directives.
- **Difficulty:** high
- **Link:** https://cyber.bliu.tech/posts/b01lers-ctf-2024/

### 38. Escape From Italy — Hackappatoi CTF 2023
- **Idea:** In a Ruby jail allowing only `aelv` plus punctuation, build arbitrary source with `String#<<` and numeric code points, then invoke `eval` to read the flag.
- **Difficulty:** high
- **Link:** https://nightxade.github.io/ctf-writeups/writeups/2023/Hackappatoi-CTF-2023/misc/escape-from-italy.html

### 39. Ruby Master — THUCTF 2018, Level 3
- **Idea:** Use Ruby `ObjectSpace.each_object(String)` to search live heap strings for the flag that remains embedded in a loaded source file, despite seccomp and a short input limit.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2018-09-28-thuctf2018/misc/Ruby_Master_Level_3.html

### 40. Ruby jail revenge — CTFREI 2024
- **Idea:** Generate a Bash command using only a tiny punctuation alphabet, then feed a BashFuck payload through the restricted shell to retrieve the flag.
- **Difficulty:** high
- **Link:** https://ctf.thaysan.com/ctf-and-writeups/2024-or-ctfrei-intro/systeme/bash-jail-revenge

### 41. Simple calculator — L3akCTF 2024
- **Idea:** Bypass a PHP calculator’s alphabetic-character filter with backtick execution and octal escapes, then use a wildcard path to read the flag.
- **Difficulty:** high
- **Link:** https://blog.hamayanhamayan.com/entry/2024/05/28/060145

### 42. PHP Jail 1 — Ringzer0 Team Online CTF
- **Idea:** Identify that the filter blocks common command functions but leaves `readfile()` available, then use the surviving PHP filesystem primitive to print the flag.
- **Difficulty:** medium
- **Link:** https://medium.com/@pwn4magic/ringzer0ctf-php-jail-1-1076a97ece98

### 43. phpjail — ImaginaryCTF 2022, `show_source` variant
- **Idea:** Use PHP bitwise complement and URL-encoded bytes to synthesize `show_source` and its filename argument, bypassing the character regex without using literal letters.
- **Difficulty:** medium
- **Link:** https://imaginaryctf.org/ArchivedChallenges/22#phpjail-100pts---2210

### 44. PHP Jail Level 3 — Ringzer0 Team Online CTF
- **Idea:** With PHP command functions disabled and letters/slashes filtered, call `highlight_file` on a glob-selected flag filename to disclose the file.
- **Difficulty:** high
- **Link:** https://blog.dornea.nu/2016/06/20/ringzer0-ctf-jail-escaping-php/#level-3

### 45. Catastrophe — TSG CTF 2021
- **Idea:** Exploit an OCaml compiler pattern-match unsoundness: mutate a value in a match guard, force an invalid later pattern match, and turn the resulting memory corruption into code execution.
- **Difficulty:** extreme
- **Link:** https://www.robertxiao.ca/hacking/tsg2021-catastrophe/

### 46. OJail — Cryptoverse CTF 2023
- **Idea:** Use the OCaml REPL’s still-available `Sys.command` to leave the intended language jail and locate the real flag in the challenge’s secret directory.
- **Difficulty:** medium
- **Link:** https://zenn.dev/t0m3y/scraps/345fc9d5ad68fe

### 47. mlml — SECCON 2020 Online CTF
- **Idea:** Abuse OCaml’s documented pattern-matching unsoundness to trigger a controlled invalid option dereference and escape the compiler-enforced sandbox.
- **Difficulty:** extreme
- **Link:** https://moraprogramming.hateblo.jp/entry/2020/10/14/185946

### 48. Secure OCaml Sandbox — PlaidCTF 2021, callback variant
- **Idea:** Register a value with `Callback.register`, then exploit an OCaml runtime type mismatch between the registered handler and uncaught-exception machinery to obtain native memory corruption.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/28166

### 49. Ruby Master — THUCTF 2018, Level 1
- **Idea:** Use the first level’s Ruby object and method restrictions to recover capabilities from the live interpreter rather than relying on direct file APIs.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2018-09-28-thuctf2018/misc/Ruby_Master_Level_1.html

### 50. Ruby Master — THUCTF 2018, Level 2
- **Idea:** Bypass the intermediate Ruby jail’s restricted evaluator by introspecting loaded classes and recovering a permitted path to the flag-bearing runtime state.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2018-09-28-thuctf2018/misc/Ruby_Master_Level_2.html
