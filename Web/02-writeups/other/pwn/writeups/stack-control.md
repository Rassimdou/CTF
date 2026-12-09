# Stack Control / Classic Buffer Overflow

### 1. Finches in a Stack — Really Awesome CTF 2020
- **Idea:** Leak the stack canary with the format-string bug, then use the separate `gets` overflow to reach the non-PIE flag path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21249

### 2. Lost Canary — UIUCTF 2024
- **Idea:** Identify a constant canary hidden in generated station functions, choose an input primitive whose terminators do not destroy it, and ROP through the resulting stack overflow.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39305

### 3. dead-canary — redpwnCTF 2020
- **Idea:** Work around a constrained overflow by reusing the existing stack layout, leak libc, and return through a prepared second invocation instead of writing an arbitrarily long chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21899

### 4. compression — Google CTF 2021
- **Idea:** Abuse the decompression path’s multi-stage stack corruption to disclose and then overwrite protected stack state across separate operations.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29291

### 5. Not Beginner's Stack — zer0pts CTF 2021
- **Idea:** Bypass a custom shadow stack that prevents ordinary return-address overwrites by corrupting the saved base pointer and redirecting the alternate control-flow mechanism.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/26261

### 6. sloader — TSG CTF 2023
- **Idea:** Use an unbounded `scanf("%s")` read to overwrite the saved return state and call `system` with a libc `/bin/sh` pointer.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38176

### 7. ROP 'til you drop — BCACTF 4.0 2023
- **Idea:** Leak the canary and PIE base through the program’s format-string primitive, then use the stack overflow for a libc-backed ROP chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37246

### 8. Contrived Shellcode — TAMUctf 2023
- **Idea:** Construct shellcode under a byte whitelist by using arithmetic self-modification to synthesize forbidden instruction bytes at runtime.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36932

### 9. Free Your Mind — b01lers CTF bootcamp
- **Idea:** Fit a working x86 shellcode payload into a 16-byte executable buffer by using compact staged shellcode rather than a normal `shellcraft.sh` payload.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/24007

### 10. i-love-birds — TJCTF 2025
- **Idea:** Calculate the stack offsets around the canary and return address, preserve the canary, and redirect execution with a precisely packed little-endian payload.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/40312

### 11. Buffet Overflow — TexSAW 2024
- **Idea:** Combine a format-string address leak with a stack overwrite, using the leaked code pointer to calculate the hidden function address under the challenge’s constraints.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38886

### 12. pwn4 — ENCRYPT CTF 2019
- **Idea:** Leak the stack cookie with the format string and use the adjacent `gets` overflow, or directly turn the format string into a byte-wise GOT overwrite.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/14315

### 13. shellcode — Access Denied CTF 2022
- **Idea:** Feed executable shellcode directly into an RWX segment, using a deliberately unprotected code buffer to obtain the shell.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/34301

### 14. odd shell — UIUCTF 2022
- **Idea:** Build an `execve` shellcode whose every byte is odd, dynamically modifying future instructions to synthesize forbidden even-byte opcodes and duplicate the socket descriptors.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34832

### 15. segfault labyrinth — Google CTF 2022
- **Idea:** Use seccomp-compatible shellcode to probe randomized memory with `write`, recognize the flag-sized response, and exit cleanly.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34500

### 16. Baffling Buffer 1 — MetaCTF CyberGames 2020
- **Idea:** Preserve a required secret prefix, inject a null byte to terminate the logical string, and continue the same `gets` overflow into the hidden `win` return address.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/24401

### 17. Beginner's Pwn — TSG CTF 2020
- **Idea:** Exploit a stack buffer whose address is later reused as the `scanf` destination, combining the resulting overwrite with a format-string/GOT path to reach `execve`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22570

### 18. pwn intended 0x2 — csictf 2020
- **Idea:** Overflow a local buffer into a neighboring magic value, satisfying the comparison before the function returns.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/22542

### 19. House of Madness 897 — AUCTF 2020
- **Idea:** Reach a hidden room, overflow its stack buffer, and chain fixed 32-bit function addresses to satisfy the key checks and call the flag routine.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/19680

### 20. nothing more to say — TokyoWesterns CTF 2019
- **Idea:** Combine a stack overflow with a format-string leak, preserve the canary, and redirect execution to the challenge’s privileged code path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16358

### 21. 16-bit — US Cyber Open CTF Season II
- **Idea:** Build a self-modifying base16 shellcode stager from a restricted alphabet, then read a full second-stage shell payload.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34601

### 22. babypwn — CyberSecurityRumble CTF
- **Idea:** Hide shellcode inside an input encoding, align it with a leaked stack address, and return into the executable stack after the decoder accepts the payload.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24788

### 23. Escape — Insomni'hack 2026
- **Idea:** Exploit a 0x1000-byte read into a 0x20-byte stack buffer, then use the resulting control over the stack to build a syscall-oriented file-read chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40684

### 24. Mindgames 1336 — BalCCon2k20 CTF
- **Idea:** Use the high-score stack overflow for a two-stage libc leak and return-to-libc chain when the binary has NX but no canary or PIE.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24043

### 25. Shell Master 2 — Aero CTF 2021
- **Idea:** Chain multiple 16-byte alphanumeric shellcodes, leak the remote libc through the GOT, and use the known register state to stage unrestricted shellcode.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26193

### 26. pwn1 — TAMUctf 2019
- **Idea:** Calculate the exact stack distance to a checked integer and overwrite it with the expected value through the vulnerable input path.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/14437

### 27. Sequential Shellcode — MetaCTF CyberGames 2021
- **Idea:** Use an increasing-byte constraint to build a self-modifying first stage that transforms or jumps into a second shellcode stage.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31652

### 28. shellcoded — H@cktivityCon 2021
- **Idea:** Decode the supplied bytes with the service’s arithmetic transformation, then return into the resulting executable shellcode.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30380

### 29. YABO — H@cktivityCon 2021
- **Idea:** Exploit the unchecked receive into a stack buffer and place a socket-aware shellcode payload in the RWX memory region.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30382

### 30. Filtered shellcode — picoCTF 2021
- **Idea:** Satisfy a byte filter while still producing shellcode, using an allowed instruction subset and a staged read of unrestricted bytes.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/27464

### 31. Secure Boot — Google CTF 2019
- **Idea:** Turn a BIOS password stack overflow into control of the boot security decision, then use the altered boot path to obtain the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15912

### 32. Just pwn it — ASIS CTF 2021
- **Idea:** Abuse a negative-index write primitive to construct a staged `mprotect`/input/shellcode sequence despite the restricted write interface.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31085

### 33. Favourite Architecture Flag1 — *CTF 2021
- **Idea:** Treat the RISC-V input area as executable control data and craft architecture-specific ORW shellcode instead of relying on x86 conventions.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25778

### 34. babyrarf — Union CTF 2021
- **Idea:** Find the exact saved-return-address offset in a small stack buffer and redirect execution to the challenge’s privileged function.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/26059

### 35. shell->code — CSAW CTF 2018
- **Idea:** Split shellcode across two short inputs, use a tiny jump/decoder stub, and overwrite the instruction pointer to execute the combined payload.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11155

### 36. Shellfind — Real World CTF 5
- **Idea:** Exploit a MIPS UDP service’s base64-decoding stack overflow, leak a stack location with ROP, and send a second payload.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/36058

### 37. Retro2Win — 1337UP LIVE CTF
- **Idea:** Reach a hidden input path, overwrite RIP with a parameterized win routine, and satisfy both 64-bit key arguments through the stack layout.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/39686

### 38. babystack — *CTF 2018
- **Idea:** Use a stack overflow to leak libc and alter the thread-local stack guard, then bypass the canary and return through a libc one-gadget.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10819

### 39. Baby buffer overflow — #kksctf Open 2019
- **Idea:** Overflow the 32-bit stack frame and place a ret2win address plus its expected argument values after the saved return pointer.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/17860

### 40. babypwn2 — WolvCTF 2024
- **Idea:** Use the `gets` overflow to replace the saved RIP with `get_flag`, calculating the offset from the compiler-generated stack frame.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38940

### 41. basic-overflow — UofTCTF 2024
- **Idea:** Redirect the return address from a `gets`-backed buffer directly to the `shell` function that invokes `execve`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38451

### 42. ret2win — Access Denied CTF 2022
- **Idea:** Use an unprotected 32-bit stack overflow to replace the saved return address with the binary’s `win` function.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/34302

### 43. Name Tag — BsidesBOS CTF
- **Idea:** Reuse multiple input bugs, write a ROP chain into a controllable buffer, and pivot the stack to that chain while preserving the canary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23778

### 44. stackoverflow — ImaginaryCTF 2021
- **Idea:** Track the stack layout around the user-controlled value and use the overflow path to satisfy the hidden comparison that gates the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/29746

### 45. warm-up — THEM?!CTF 2026
- **Idea:** Overwrite RIP through the unchecked `read`, respect a byte blacklist, and use a compact binary-only ROP chain under NX.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40852

### 46. Buffer Overflow 2 — picoCTF 2018
- **Idea:** Overflow the stack and place the required pair of arguments after the overwritten return address to reach the parameterized `win` routine.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/11583

### 47. Alien Math — CSAW CTF Quals 2021
- **Idea:** Complete the preceding logic gates, then use the final unchecked input to overwrite the return address with the flag-printing routine.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/30202

### 48. seashells — TJCTF 2020
- **Idea:** Overflow a stack buffer and use a `pop rdi; ret` gadget plus stack alignment to call the internal shell function with its required magic argument.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20804

### 49. OSRS — TJCTF 2020
- **Idea:** Use a leaked stack-area hint, a NOP sled, and a 32-bit shellcode payload to survive the approximate return-address calculation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20802

### 50. El Primo — TJCTF 2020
- **Idea:** Combine a leaked stack pointer with a PIE-aware epilogue pivot, placing short shellcode before the controlled return state.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20803
