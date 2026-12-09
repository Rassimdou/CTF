# Format String Exploitation

### 1. Form — ImaginaryCTF 2023
- **Idea:** Use a format-string leak/write primitive to defeat the binary’s checks and redirect a control-flow target.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37682

### 2. Baby Formatter — BackdoorCTF 2023
- **Idea:** Bypass a filter that blocks common leak specifiers, then use `%s`/`%n` writes to construct a stack ROP chain despite Full RELRO.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38350

### 3. Format — Access Denied CTF 2022
- **Idea:** Overwrite `puts` to keep the interaction alive, leak libc, write a one-gadget to `__malloc_hook`, and trigger it with a large format expansion.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34310

### 4. Reading List — NahamCon CTF 2022
- **Idea:** Exploit a format string stored outside the stack, use the available pointer structure to write through a protected-looking application state, and finish with a one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33542

### 5. pwn4 — ENCRYPT CTF 2019
- **Idea:** Turn `%n` into a byte-wise GOT overwrite of `printf`, with the alternate route leaking the stack cookie for the adjacent `gets` overflow.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/14315

### 6. Coffee — TSG CTF 2021
- **Idea:** Use the format string to overwrite a GOT entry with a pop sled, then pivot the stack into a ROP chain stored in the input buffer.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/30724

### 7. Jupiter — SunshineCTF 2024
- **Idea:** With no PIE and no RELRO, overwrite `puts@GOT` with the hidden `win` function using `fmtstr_payload`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/39577

### 8. Smol Overflow — UTCTF 2022
- **Idea:** Use a first overflow to place a format string in a stack object, then overwrite `putchar@GOT` with `get_flag`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32533

### 9. Queens Gambit — Tenable CTF 2021
- **Idea:** Locate the user-controlled name on the stack and use `%hn` writes to overwrite `exit@GOT`, preserving the program long enough to reach the flag path.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/26114

### 10. The Pwn Inn — 0x41414141 CTF
- **Idea:** Patch the program’s forced `exit` path by overwriting `printf@GOT` with `system`, sorting multi-part writes so randomized libc addresses fit the output budget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25903

### 11. printf — TokyoWesterns CTF 2019
- **Idea:** Combine printable-only and unrestricted format strings with an `alloca` stack/library gap to reach a libc one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16369

### 12. Blackhole ROP — Space Heroes 2022
- **Idea:** Use the format string to write `/bin/sh` into writable memory, then combine a syscall gadget with a crafted sigreturn frame to invoke `execve`.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32981

### 13. Naughty — TJCTF 2020
- **Idea:** Leak stack/libc data, overwrite `.fini_array` to obtain a second format-string pass, and use the resulting write-what-where primitive for code reuse.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20798

### 14. pwn4 — Midnight Sun CTF 2020 Quals
- **Idea:** Use positional `*` width and `%n` to copy a secret stack value into the checked variable without knowing the value directly.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/19333

### 15. Not Really AI — Really Awesome CTF 2020
- **Idea:** Locate the format-string argument on the stack and perform a compact `%hn` GOT overwrite of `puts` to the flag function.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/21355

### 16. nothing more to say 2020 — TokyoWesterns CTF 6th
- **Idea:** Repeatedly exploit an unrestricted `printf(buf)` to leak addresses and write the final control-flow target with `%n`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/23573

### 17. Smash — csictf 2020
- **Idea:** Chain format-string GOT rewrites and a stack overflow: leak libc, redirect `free` to `main`, then redirect `printf` to `system`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22454

### 18. Global-Warming — csictf 2020
- **Idea:** Use `fmtstr_payload` to write the required magic value into a global `admin` variable without a buffer overflow.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/22545

### 19. Simple Format Returned — MetaCTF CyberGames 2021
- **Idea:** Leak libc and stack pointers, then use a repeated format-string write while waiting for address-byte constraints to fit the output budget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31708

### 20. form — ImaginaryCTF 2023 alternate
- **Idea:** Use the form handler’s controllable format argument to locate a stack target and convert a leak into an arbitrary write.
- **Difficulty:** medium
- **Link:** https://hackmd.io/ZUh0OGgQRRq6pwb-iT89SA#Form

### 21. stiller printf — Lexington Informatics Tournament CTF 2023
- **Idea:** Build a leakless format string with `%*c` and arithmetic-like width behavior, making the write reliable without first printing a pointer.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37720

### 22. Global-Warming — csictf 2020 alternate
- **Idea:** Use `%n` writes to set the global authorization value directly, with no stack overflow and no need to redirect a return address.
- **Difficulty:** medium
- **Link:** https://github.com/crypt0n1te/Write-Ups/blob/master/csictf-2020/pwn/global-warming.md

### 23. Format — NACTF 2020
- **Idea:** Leak the stack canary/pointer guard through the uncontrolled `printf`, then use `%n`-style writes to satisfy the target condition and redirect execution.
- **Difficulty:** high
- **Link:** https://pwner.gg/ctf-writeups/2020-11-13-nactf-format

### 24. money-printer-2 — SDCTF 2023
- **Idea:** Use a one-shot format string and chained format-string pointers to reach writable control data despite a canary and a non-usable `.fini_array` path.
- **Difficulty:** extreme
- **Link:** https://www.jackfromeast.site/blog/SDCTF-2023-Writeup

### 25. R0b0b1rd — Hack The Box
- **Idea:** Overwrite `__stack_chk_fail@GOT` to loop through `main`, leak libc with the format string, then replace the GOT target with a one-gadget.
- **Difficulty:** high
- **Link:** https://github-wiki-see.page/m/Pez1181/CTF/wiki/HTB-R0bob1rd-writeup

### 26. Octopus — Alfa Surfing CTF 2025
- **Idea:** Use `%n` to rewrite a vtable-related pointer and then `printf@GOT` to `system@PLT`, turning a format-string write into a shell.
- **Difficulty:** high
- **Link:** https://revervand.github.io/ctf/writeup/2025/09/14/Alfa-Surfing-CTF-2025-Octopus-Writeup.html

### 27. Thumper's PWN — Hacky Easter 2023
- **Idea:** Discover the format-string argument offset incrementally, then use the resulting stack read/write primitive to redirect execution.
- **Difficulty:** medium
- **Link:** https://www.bigigloo.de/download/Write-Up_HackyEaster_2023.pdf

### 28. Pwn-02 — e-Security 2018 CTF
- **Idea:** Use a format-string arbitrary write to alter the command selector and the fixed program name, replacing an `htop` launch with a shell.
- **Difficulty:** high
- **Link:** https://0x00-0x00.github.io/ctf%2C/write-up/2019/01/05/HTOPwned-Pwn2-Writeup.html

### 29. salt2 — Hackfest CTF 2020
- **Idea:** Combine negative-index state corruption with a feedback format string to leak or modify the relevant program pointers under PIE.
- **Difficulty:** high
- **Link:** https://niftic.ca/posts/salt2/

### 30. format — FCSC 2022
- **Idea:** Exploit a difficult stripped format-string target with staged leaks and carefully sized writes against modern protections.
- **Difficulty:** high
- **Link:** https://voydstack.re/posts/fcsc-2022/formatage/

### 31. printf — TokyoWesterns CTF 2019 blog
- **Idea:** Use the format string to bypass the challenge’s output-size limitation and redirect a callable target into the shell path.
- **Difficulty:** high
- **Link:** https://blog.bushwhackers.ru/tokyo2019-printf/

### 32. Aladdin — BeginCTF / LA CTF writeup
- **Idea:** Use positional format parameters and `%n` writes to change a protected value and reach the challenge’s success branch.
- **Difficulty:** medium
- **Link:** https://hackmd.io/%40UP3cFsveRW6bZNTt6Trcsw/r12f7AA1kl

### 33. format — CTF pwn blog challenge
- **Idea:** Bypass full RELRO and PIE by using the format string to overwrite the caller’s return state or an allocator hook after recovering the required addresses.
- **Difficulty:** high
- **Link:** https://cavefxa.com/posts/format0/

### 34. Wallstreet32 — PBjar CTF 2021
- **Idea:** Solve a one-shot, heavily filtered format string using only permitted positional writes and no ordinary leak specifiers.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/30390

### 35. uncurved — Digital Overdose 2021
- **Idea:** Use a heap-resident format string to leak the canary and return to `main`, then exploit the separate overflow for an open/read/write seccomp-compatible chain.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/30827

### 36. pwn4 — Midnight Sun CTF 2020 Quals
- **Idea:** Use dynamic field widths and `%n` to copy a secret stack value into the checked guess variable, even though the output becomes very large.
- **Difficulty:** high
- **Link:** https://r0ck3tz.github.io/midnightsunctf-pwn4/

### 37. Tic Tac Toe — Hexion CTF 2020
- **Idea:** Overwrite the game’s difficulty function pointer with a format-string short write so the AI takes the exploitable move path.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/19791

### 38. Beginner's Pwn — TSG CTF 2020
- **Idea:** Use `scanf(buf)` as a format-string sink whose stack pointer can be redirected, combining a GOT overwrite with a controlled stack overflow.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22570

### 39. Smash — csictf 2020
- **Idea:** Chain format-string GOT rewrites, libc disclosure, and a return-to-main loop; the writeup also compares the pure-ROP alternative.
- **Difficulty:** high
- **Link:** https://dunsp4rce.github.io/csictf-2020/Pwn/

### 40. Wallstreet32 alternate — PBjar CTF 2021
- **Idea:** Use a restricted one-shot `%n` primitive to perform writes without `%p`, `%x`, or ordinary stack-leak specifiers.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/PBjar.CTF.2021/pwn/Wallstreet32

### 41. nothing more to say — TokyoWesterns CTF 2020
- **Idea:** Use a basic format-string leak and write path to recover a code pointer and redirect the challenge into its shell/ROP path.
- **Difficulty:** medium
- **Link:** https://balsn.tw/ctf_writeup/20190831-tokyowesternsctf/

### 42. Gibson — US Cyber Open CTF Season II
- **Idea:** Adapt format-string leaking and subsequent stack control to big-endian s390x, including the challenge’s input XOR transformation.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34603

### 43. Rocket — Space Heroes 2022
- **Idea:** Leak PIE through a format string, then use seccomp-compatible ROP to open and send the flag file rather than invoking `execve`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33032

### 44. Not Really AI — RACTF 2020
- **Idea:** Use a 32-bit format string to perform compact half-word GOT writes and redirect `puts` to the hidden flag function.
- **Difficulty:** medium
- **Link:** https://gitlab.com/rogeriobastos/ctf-write-ups/-/blob/master/2020/RACTF/binary/Not_Really_AI/README.md

### 45. TokyoWesterns CTF 2019 pwn collection — format-string reference
- **Idea:** Use the collection’s format-string material to study iterative arbitrary writes and the output/control-flow constraints that shape the exploit.
- **Difficulty:** high
- **Link:** https://ptr-yudai.hatenablog.com/entry/2019/07/01/143652

### 46. my first echo server — DownUnderCTF 2020
- **Idea:** Combine a format-string leak with a PIE/stack disclosure and a final ROP chain that calls `system` on the controlled command.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23574

### 47. ws3 / Canary — ångstromCTF 2020
- **Idea:** Leak the stack canary with a positional format string, then use a second stack overflow to reach the flag function.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/19011

### 48. Leet Haxor — NahamCon CTF 2020
- **Idea:** Work around the input transformation, leak libc, overwrite the `printf` GOT entry with `system`, and use the infinite loop for a final command.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21492

### 49. formats_last_theorem — DCTF 2021
- **Idea:** In an endless format-string loop, leak libc and overwrite the malloc hook, then trigger it with a format operation that performs allocation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/28455

### 50. ForMatt Zelinsky — BlueHens CTF 2021
- **Idea:** Use the provided stack and PIE leaks to turn a format string into a ROP-chain write and one-gadget execution under full RELRO.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26750
