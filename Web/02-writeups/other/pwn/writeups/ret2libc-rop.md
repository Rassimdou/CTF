# ret2libc / ROP / Code Reuse

### 1. ROP Revenge — HKCERT CTF 2023
- **Idea:** Defeat the challenge’s anti-ROP hurdles, recover the needed code/libc addresses, and construct a constrained chain without relying on the usual convenient gadget set.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/38340

### 2. Anti-Libc — BxMCTF 2023
- **Idea:** With no libc functions available, use a minimal static binary’s native syscall gadgets to perform ret2syscall and invoke `execve`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37200

### 3. Pwn3 — n00bzCTF 2023
- **Idea:** Leak a GOT function pointer with a first ROP chain, return to `main`, calculate libc, and perform a second ret2libc chain.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37244

### 4. echo2 — WolvCTF 2023
- **Idea:** Partially overwrite the PIE return address to regain a stable leak, then use libc gadgets under glibc 2.35 to complete ret2libc.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36615

### 5. Pandora's Box — Cyber Apocalypse 2023
- **Idea:** Leak `puts` through the PLT/GOT, calculate libc under ASLR, and call `system` with libc’s `/bin/sh` string.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/36460

### 6. roprop — DarkCTF 2020
- **Idea:** Use a standard leak-then-return-to-main ROP sequence, calculate the remote libc base, and finish with aligned `system("/bin/sh")`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/23764

### 7. ROP 'til you drop — BCACTF 4.0 2023
- **Idea:** Leak a stack canary and libc address, then use a one-gadget/libc code-reuse payload against a PIE-enabled binary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37246

### 8. Blackhole ROP — Space Heroes 2022
- **Idea:** Pair a format-string memory write with a syscall gadget and SIGROP frame to create an `execve` chain without a supplied binary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32981

### 9. Moving signals — 0x41414141 CTF
- **Idea:** Use a syscall to leak the stack, then SROP to set all registers and stage shellcode in a known writable region.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25805

### 10. push — US Cyber Open CTF Season II
- **Idea:** Perform blind ROP over a black-box service, locate stop/pop gadgets from leaked code, and use a SIGROP frame to control the final syscall.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34577

### 11. small_boi — CSAW CTF 2019
- **Idea:** Use the only meaningful syscall gadgets to invoke `rt_sigreturn`, populate a complete register frame, and call `execve`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16551

### 12. echo — 0x41414141 CTF
- **Idea:** Make two controlled reads so `rax` becomes 15, invoke sigreturn, and use the crafted frame to execute `/bin/sh`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25900

### 13. Typop — idekCTF 2022
- **Idea:** Leak the canary and PIE with non-null-terminated output, partially overwrite the return address, then use ret2csu or ret2libc for the final read/print path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36083

### 14. Minimelfistic — Cyber Santa is Coming to Town
- **Idea:** Use the universal `__libc_csu_init` gadget to control `rdx` when the binary lacks a direct `pop rdx`, leak libc with `write`, and return to libc.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31605

### 15. Cookie Library — TJCTF 2020
- **Idea:** Recover the randomized cookie choice, then use the stack overflow to leak libc and jump to a matching one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20749

### 16. babyrop — DiceCTF 2021
- **Idea:** Build a ret2csu leak using `write`, identify the remote libc, and perform the second-stage `system("/bin/sh")` chain.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/25967

### 17. bunnydance — b01lers CTF
- **Idea:** Automatically recover the overflow offset across randomized binaries and use pwntools’ ret2dlresolve payload to resolve `system` without a libc leak.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26960

### 18. external — 0x41414141 CTF
- **Idea:** Use ret2csu and syscall gadgets to leak libc and stage a larger second ROP chain in `.bss`, ending at a one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25806

### 19. static — HACKFEST'8 QUALS
- **Idea:** Use a static binary’s native syscall gadgets for ret2syscall, choosing a register-controlled `execve` route rather than writing a conventional libc chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38915

### 20. profile — SECCON 2018 Online CTF
- **Idea:** Corrupt the internal pointer of a C++ `string` object for an arbitrary read, leak canary/libc, and return into a libc one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/12082

### 21. Here's a LIBC — picoCTF 2021
- **Idea:** Leak `puts`, compute the provided libc base, correct stack alignment, and jump to a compatible one-gadget.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/27392

### 22. Chainblock — corCTF 2021
- **Idea:** Use a first ROP chain to print a GOT pointer, return to `main`, and execute a second aligned ret2libc chain.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/29935

### 23. pcg — pingCTF 2022
- **Idea:** Reach a hidden `gets` overflow, use a leftover libc pointer in `rdi` to leak ASLR, and chain through `puts` into libc.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36126

### 24. ret2the-unknown — redpwnCTF 2021
- **Idea:** Re-enter `main` to obtain a fresh libc pointer leak, calculate libc, then use `pop rdi; ret` and `system` in a second overflow.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/29290

### 25. System dROP — Cyber Apocalypse 2021
- **Idea:** Combine a stack overflow with the challenge’s syscall/ROP surface to stage libc disclosure and a final code-reuse shell.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/28164

### 26. Baby bof — DCTF 2021
- **Idea:** Recover the remote glibc from the supplied container, leak a libc function, and construct a ret2libc payload for `/bin/sh`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/28466

### 27. Minimelfistic — Cyber Santa alternate
- **Idea:** Use ret2csu to synthesize the missing `rdx` control, leak with `write`, and use libc gadgets for the second stage.
- **Difficulty:** high
- **Link:** https://github.com/sharkmoos/ctf-writeups/tree/master/CyberSanta2021/minimelfistic

### 28. Rule of Two — Space Heroes 2022
- **Idea:** Leak a GOT entry with a short first chain, calculate libc, and use a one-gadget with the required register constraint satisfied.
- **Difficulty:** high
- **Link:** https://github.com/knittingirl/CTF-Writeups/tree/main/pwn_challs/space_heroes_22/Rule%20of%20Two

### 29. Simplerop — S2G CTF 2023
- **Idea:** Use a tiny syscall-only binary, control `rax` through read length, and perform two sigreturns: one to write `/bin/sh` into `.data`, another to call `execve`.
- **Difficulty:** extreme
- **Link:** https://ctf.krloer.com/writeups/s2g/simplerop/

### 30. Vaccine — ACSC 2023
- **Idea:** Satisfy a DNA-string comparison while overflowing, leak multiple libc pointers, identify an unknown remote libc, and finish with ret2libc.
- **Difficulty:** high
- **Link:** https://ctf.krloer.com/writeups/acsc/vaccine/

### 31. Canned — boot2root CTF 2020
- **Idea:** Leak the stack cookie with format string, leak libc through a first ROP pass, return to `main`, and execute a second ret2libc chain.
- **Difficulty:** high
- **Link:** https://pwner.gg/ctf-writeups/2020-12-08-boot2root-ctf-canned

### 32. Void — TAMUctf 2022
- **Idea:** Use SROP in a libc-less syscall binary: first `mprotect` a known page, return for another read, then invoke `execve` from a second frame.
- **Difficulty:** extreme
- **Link:** https://www.aynakeya.com/articles/ctf/pwn-srop-power-of-sigreturn/

### 33. nameserver — TamilCTF 2021
- **Idea:** Build a one-shot OOB-write ROP chain that leaks libc and immediately follows it with a second libc-based chain.
- **Difficulty:** high
- **Link:** https://pwner.gg/ctf-writeups/2021-10-01-tamil-ctf-pwn-summary#nameserver

### 34. Babysteps — NahamCon CTF 2022
- **Idea:** Use a simple `gets` overflow with pwntools’ ret2dlresolve payload to resolve `system` without knowing libc.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/33540

### 35. Warehouse — Pwn2Win CTF 2017
- **Idea:** Construct a libc-independent ret2dlresolve chain by forging the dynamic-linker structures in writable memory.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/7865

### 36. Pet Companion — Cyber Apocalypse 2024
- **Idea:** Leak `write` with a first ROP pass, rebase the supplied libc, and return a second time into a constrained one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38748

### 37. babyrop — DiceCTF 2021 alternate
- **Idea:** Use ret2csu to call `write` on GOT entries, identify the remote libc, and then invoke `system` through a second chain.
- **Difficulty:** medium
- **Link:** https://github.com/thekidofarcrania/CTF-Writeups/tree/master/DiceCTF2021/babyrop

### 38. ForMatt Zelinsky — BlueHens CTF 2021 alternate
- **Idea:** Write an entire ROP chain through a format-string primitive after using the explicit stack and PIE leaks to defeat ASLR.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26750

### 39. Pwn Inn — 0x41414141 CTF
- **Idea:** Use multiple format-string passes to repair the exit path, identify libc, and finish with a ret2libc chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25903

### 40. ROP 'til you drop — BCACTF 4.0 alternate
- **Idea:** Recover canary and libc values from the service output, then select a one-gadget whose register constraints fit the final stack layout.
- **Difficulty:** high
- **Link:** https://github.com/peace-ranger/CTF-WriteUps/tree/main/2023/BCACTF%204.0/%28pwn%29%20ROP%20%27til%20you%20drop

### 41. zip_parser — UMassCTF 2022
- **Idea:** Use a constrained overflow and a forged dynamic-linker state to perform ret2dlresolve when ordinary output functions and libc leaks are unavailable.
- **Difficulty:** extreme
- **Link:** https://acad.garywei.dev/blog/2022/ctf-zip-parser/

### 42. SROP — IITB Trust Lab CTF 2023
- **Idea:** Convert a limited syscall surface into arbitrary register control with a forged sigreturn frame, then use SROP to reach the final syscall path.
- **Difficulty:** high
- **Link:** https://www.cse.iitb.ac.in/~khushangsingla/blog/writeups/2k23/iitbctf/writeup-iitbctf-round1-srop/

### 43. ret2csu — ROP Emporium practice writeup
- **Idea:** Use the universal `__libc_csu_init` gadgets to control the otherwise missing third function argument and call a target function reliably.
- **Difficulty:** medium
- **Link:** https://notsafe-ctf.github.io/writeups/ropemporium-ret2csu/

### 44. Resolve — UTCTF 2021
- **Idea:** With only a tiny `gets` overflow and no useful symbol to jump to, place a pwntools ret2dlresolve payload in writable memory and resolve `system` dynamically.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26409

### 45. bacon — HacktivityCon CTF
- **Idea:** Pivot the stack into `.bss`, load a larger chain, and invoke the dynamic linker manually with forged relocation data to call `system("sh")`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22778

### 46. FixedASLR — Google CTF 2022
- **Idea:** Recover the challenge’s predictable canary state, derive code addresses, and use SIGROP to set `execve` registers despite a small gadget set.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34483

### 47. gosu bof — SECCON CTF 2021
- **Idea:** Build a blind ret2csu chain against a full-RELRO binary, using the provided libc and stack pivoting instead of relying on a writable GOT.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31804

### 48. baby ROP but unexploitable — GPN CTF 2023
- **Idea:** Combine a deliberately limited stack ROP injection with a path-parsing weakness that supplies the missing address disclosure needed for code reuse.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37175

### 49. groppling-hook — TJCTF 2023
- **Idea:** Bypass a return-address validation check by overwriting a later stack frame, then account for libc stack alignment while entering the win path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37104

### 50. BabyArmROP — Zh3r0 CTF V2
- **Idea:** On AArch64, leak PIE through an unterminated string and reproduce ret2csu-style argument setup with the architecture’s paired-register gadgets.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/28643
