# Jails / Restricted Shells

Bash, rbash, shell-parser, command-filter, and character-restricted shell
challenges from CTF misc categories.

## Writeups

### 1. bashlex — Union CTF 2021
- **Idea:** Pass a bashlex AST validator using nested command substitution, write a script through allowed shell behavior, and execute it to read the flag.
- **Difficulty:** medium
- **Link:** https://github.com/qxxxb/ctf/tree/master/2021/union_ctf/bashlex

### 2. Bash Jail Revenge — CTFREI Intro 2024
- **Idea:** Generate BashFuck syntax using only the jail’s permitted characters, then use arithmetic expansion and command substitution to execute the forbidden command.
- **Difficulty:** high
- **Link:** https://ctf.thaysan.com/ctf-and-writeups/2024-or-ctfrei-intro/systeme/bash-jail-revenge

### 3. babybash — 34C3 Junior CTF
- **Idea:** Reconstruct forbidden lowercase commands from environment-variable substrings and invoke the flag reader without directly typing banned characters.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/8530

### 4. Bad Words — H@cktivityCon 2021
- **Idea:** Use an escaped shell executable to leave the restricted command parser and browse to the flag file.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/30333

### 5. oShell — HITCON CTF 2020
- **Idea:** Trace the shell’s hidden enable-password read, use the elevated command set to write a `top` configuration through packet data, and launch `sh` from `top`.
- **Difficulty:** extreme
- **Link:** https://github.com/FrenchRoomba/ctf-writeup-HITCON-CTF-2020/blob/master/oShell/README.md

### 6. Nash2 — DawgCTF 2020
- **Idea:** Start `more` without spaces using a permitted pipeline, then use its bang escape to execute `sh` against the flag file.
- **Difficulty:** medium
- **Link:** https://github.com/m3ssap0/CTF-Writeups/blob/master/DawgCTF%202020/Nash2/README.md

### 7. special — Securinets CTF Quals 2018
- **Idea:** Extract characters from Bash variables under a filter, build an editor command, and use Vim’s `:!sh` escape.
- **Difficulty:** high
- **Link:** https://github.com/p4-team/ctf/tree/master/2018-03-24-securinets/pwn_special

### 8. Jail — Evlz CTF 2019
- **Idea:** Launch `/bin/bash` from the restricted prompt, use tab completion to discover the flag path, and redirect command substitution to stderr.
- **Difficulty:** medium
- **Link:** https://blog.welcomethrill.house/2019/02/al-capwn-evlz-ctf-20190202-20190203.html

### 9. made-functional — WolvCTF 2024
- **Idea:** Escape a Make/Bash jail with the `source` builtin so the flag contents are parsed as a command and echoed in the resulting error.
- **Difficulty:** medium
- **Link:** https://github.com/C0d3-Bre4k3rs/WolvCTF2024-Writeups/tree/main/made-functional

### 10. Escaping Restricted Shell — CTF technique collection
- **Idea:** Compare practical restricted-shell escapes through writable `PATH`/`SHELL`, editor commands, scripting interpreters, `find`, `awk`, and SSH command execution.
- **Difficulty:** medium
- **Link:** https://d00mfist.gitbooks.io/ctf/content/escaping_restricted_shell.html

### 11. Jailbreak — Evlz CTF 2019 alternate publication
- **Idea:** Invoke Bash from the restricted input loop, discover the flag with completion, and redirect command-substitution output to stderr.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/13200

### 12. Made Functional — WolvCTF 2024
- **Idea:** Use Bash’s `source` builtin inside the Make recipe to parse the flag as a command and reveal it through the resulting diagnostic.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38835

### 13. Junior CTF babybash — 34C3 alternate publication
- **Idea:** Reconstruct `/get_flag` from Bash variables and substring expansion while lowercase letters, globbing, and dots are forbidden.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/8530#environment-variables-solution

### 14. Bad Words — H@cktivityCon alternate publication
- **Idea:** Escape the command restriction with a backslash-prefixed shell invocation, then use the newly available shell to locate and read the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/30333#solve

### 15. zshfuck — DiceCTF 2024 Quals
- **Idea:** Treat a character-limited Zsh coprocess as a jail and abuse shell expansion features available within the selected alphabet.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38954

### 16. Shjail — 0x41414141 CTF 2021
- **Idea:** Work around a Bash character blacklist and hidden stdout by using stderr-producing errors, glob patterns, and an interpreter error to reveal the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/25802

### 17. Shelle — H@cktivityCon 2021
- **Idea:** Fuzz a custom pseudo-shell’s character restrictions until Bash option parsing becomes reachable, then use the resulting command mode to escape the intended interface.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30341

### 18. bash cat with pipe — b01lers CTF 2024
- **Idea:** Analyze a shell that prefixes every command with a pipe, bypass the blocked `flag` token through `tr`/`printf`, and make the pipeline read the target file.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/39148

### 19. Cshell — corCTF 2021
- **Idea:** Reverse a restricted C shell’s user/profile logic and combine memory corruption with privilege-state manipulation to reach its root-only Bash path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29952

### 20. oShell — HITCON CTF 2020 alternate publication
- **Idea:** Use an allowed interactive monitor to trace the password-gated command, then abuse tcpdump and a crafted configuration file to launch a real shell.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25090

### 21. Rbash Yet Another Calculator — San Diego CTF 2022
- **Idea:** Use Bash globbing and command substitution inside a restricted Bash calculator to read a flag file even though common file-reading commands are unavailable.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/33734

### 22. vimjail — Boston Key Party CTF 2017
- **Idea:** Escape `rbash` through Vim’s `:set shell` and `:shell` commands, then use the discovered privileged helper to read the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5823

### 23. vimjail — Boston Key Party CTF 2017 alternate route
- **Idea:** Break out of `rbash`, then abuse Python support embedded in restricted Vim (`rvim`) to execute commands and capture the privileged flag-reader output.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5784#solution

### 24. JailBoss — FwordCTF 2020
- **Idea:** Exploit unquoted Bash word splitting so the jail counts only the first word, then use `.` plus wildcard expansion to source a script and expose its flag environment variable.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23450

### 25. Shell-JAIL-1/2 — WPICTF 2018
- **Idea:** Bypass substring filters with `?` globbing, and in the second shell use `source` when `PATH` is cleared to make the flag appear in the interpreter’s error output.
- **Difficulty:** high
- **Link:** https://github.com/Aurel300/empirectf/blob/master/writeups/2018-04-13-WPICTF/README.md#get-a-job

### 26. Baby Shock — HITCON CTF 2020
- **Idea:** Inject a command separator into a custom command dispatcher, then use the newly reachable `vim` binary’s `:shell` escape to obtain an interactive shell.
- **Difficulty:** medium
- **Link:** https://github.com/FrenchRoomba/ctf-writeup-HITCON-CTF-2020/blob/master/baby-shock/README.md

### 27. Bash is fun — FwordCTF 2020
- **Idea:** Abuse `eval` in a sudo-invoked Bash helper by injecting a function-body terminator through a username argument, then spawn a shell with the elevated identity.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23208

### 28. SSSH — NahamCon CTF 2025
- **Idea:** Review a sudo-runnable SSH-key manager, abuse its unsafe shared-library loading path, and use a constructor in a malicious `.so` to obtain a root shell.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40285

### 29. Made Harder — WolvCTF 2024
- **Idea:** Use GNU Make automatic variables inside a character-restricted Make/Bash jail so `$@ $<` expands to a forbidden `cat flag.txt` command.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38837

### 30. Made With Love — WolvCTF 2024
- **Idea:** Combine Make-jail variable expansion with a Bash `source` path to read the flag when `PATH` is empty and normal utilities are unavailable.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38838

### 31. Special — picoCTF 2023
- **Idea:** Exploit the spell-check wrapper’s capitalization and shell expansion, then combine wildcard discovery with input redirection to reveal a flag under the jailed interface.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/picoCTF-2023/General-Skills/Special/

### 32. sequence_gallery — CrewCTF 2023
- **Idea:** Use Bash’s `$IFS` to synthesize whitespace and wildcard expansion to bypass the `flag` filename filter in a command-injection path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37413

### 33. Restricted Shell — NYP Infosec December CTF 2024
- **Idea:** Navigate a Docker restricted shell with glob patterns, disambiguate `/bin/base64` from similarly named paths, and encode the hidden file for recovery.
- **Difficulty:** high
- **Link:** https://dev.to/cyberfate/nyp-infosec-december-ctf-2024-writeup-22ff

### 34. cat flag — hxp CTF 2018
- **Idea:** Recognize that the shell’s apparent permission error is an ANSI escape sequence in the file output, then use `cat -v` to expose the hidden flag text.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/12522

### 35. Bash Jail 1 — Ringzer0 Team Online CTF
- **Idea:** Break out of the input wrapper with `/bin/bash`, then route output through stderr because the jail suppresses stdout.
- **Difficulty:** medium
- **Link:** https://sithlab.tistory.com/4912

### 36. Bash Jail 2 — Ringzer0 Team Online CTF
- **Idea:** Bypass forbidden spaces and letters with command substitution and Bash’s `<file` shorthand, reading the flag directly through `eval`.
- **Difficulty:** medium
- **Link:** https://omar-akermi.github.io/posts/Ringzer0CTF-Challenge30/

### 37. Shell-JAIL-1 — WPICTF 2018
- **Idea:** Use `?` globbing to reconstruct forbidden characters in a setuid access helper and read a protected `flag.txt` without writing blocked words.
- **Difficulty:** medium
- **Link:** https://ethicalhackers.club/wpictf-2018-write-up/#shell-jail-1

### 38. Shell-JAIL-2 — WPICTF 2018
- **Idea:** With `PATH` removed and slash/keywords filtered, invoke Bash’s `source` builtin through wildcarded filenames to print the protected flag.
- **Difficulty:** high
- **Link:** https://ethicalhackers.club/wpictf-2018-write-up/#shell-jail-2

### 39. SansAlpha — picoCTF 2024
- **Idea:** Escape a letters-only Bash jail by using glob expansion to discover the flag path and shell redirection/utility syntax that avoids alphabetic characters.
- **Difficulty:** high
- **Link:** https://sportshead.dev/2024/04/03/picoctf24-general-skills/#sansalpha

### 40. suckmore-shell — WPICTF 2019
- **Idea:** Enumerate the restricted SSH environment with recursive search, locate the hidden flag file, and recover it from the jailed filesystem.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/14716#suckmore-shell

### 41. Nash2 — DawgCTF 2020
- **Idea:** With spaces and input redirection blocked, pipe process output into `more`, then use its shell escape to execute `flag.txt` through `sh`; the resulting error reveals the file contents.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/19854

### 42. bashlex — Union CTF 2021
- **Idea:** Bypass a Bash AST validator with nested backtick substitutions, then use the recovered shell to create and execute a Base64-decoded script without typing the forbidden `cat` or flag path.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/26064

### 43. vimjail — Boston Key Party CTF 2017
- **Idea:** Escape `rbash` through Vim’s `:set shell=/bin/bash` and `:shell`, then use the permitted restricted Vim/Python chain to invoke the flag reader.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5784

### 44. Baby Shock — HITCON CTF 2020
- **Idea:** Inject a semicolon into the command wrapper to run an additional program, launch Vim despite the command list, and obtain an interactive shell with `:shell`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/25092

### 45. bashjail — FIC 2018
- **Idea:** Encode the word `bash` with ANSI-C octal quoting to defeat character filtering, then leak the flag through the shell prompt using `PS1=$(cat flag.txt)`.
- **Difficulty:** high
- **Link:** https://malware.news/t/fic-2018-random-forensics-challenges-write-up/17730

### 46. Shelle⌗ — H@cktivityCon CTF 2021
- **Idea:** Enumerate environment variables from the restricted command set, find an environment variable containing `bash`, and expand it to spawn an unrestricted shell.
- **Difficulty:** medium
- **Link:** https://blog.ikuamike.io/posts/2021/hacktivitycon-2021-ctf/

### 47. Shjail — 0x41414141 CTF 2021
- **Idea:** Exploit the mismatch between command execution and output suppression: send flag data to stderr, then use forbidden-character-free command construction to get the result back.
- **Difficulty:** high
- **Link:** https://github.com/ryan-cd/ctf/tree/master/2021/0x41414141/shjail

### 48. oShell — HITCON CTF 2020
- **Idea:** Trace the restricted shell’s `enable` process through `htop`, recover its secret password, then abuse `tcpdump` and `top` configuration injection to launch `sh`.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25090#short-solution

### 49. Bash is fun — FwordCTF 2020
- **Idea:** Abuse a sudoable shell script and its unsafe argument/environment handling to cross from the limited SSH account into the privileged command context.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23208#solution

### 50. zysgmzb — SUSCTF 2025
- **Idea:** Exploit a Bash command-generation service’s state machine and request handling: send the expected User-Agent sequence to reach the branch that returns a shell command, then use it to obtain the flag.
- **Difficulty:** high
- **Link:** https://seusus.com/susctf-2025-official-writeup/
