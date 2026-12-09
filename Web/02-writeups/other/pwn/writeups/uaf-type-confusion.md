# Use-After-Free / Type Confusion

### 1. CTF Sim — TAMUctf 2022
- **Idea:** Reuse a freed C++ challenge object so its virtual/function-pointer dispatch is interpreted through attacker-controlled replacement data.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33344

### 2. babyrop — DiceCTF 2022
- **Idea:** Convert a struct UAF into arbitrary read/write, then build an open-read-write ROP chain because glibc hooks are removed and seccomp blocks `execve`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32260

### 3. FamilyRecipes — TeamItaly CTF 2022
- **Idea:** Trigger an integer wrap in the recipe count so `krealloc(..., 0)` frees the pointer while leaving it live, then reclaim the stale kernel list and overwrite credentials.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/35417

### 4. softshell — PatriotCTF 2023
- **Idea:** Abuse malformed command parsing to control a freed heap pointer, then use an unchecked tag pointer as a write-what-where primitive to replace the allowed command.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37878

### 5. SchlossbergCaves — saarCTF 2020
- **Idea:** Exploit a JIT language’s function and array type confusion to reinterpret data, obtain out-of-bounds reads/writes, and redirect a runtime callback.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/19012

### 6. babyheap — FireShell CTF 2019
- **Idea:** Use a stale heap pointer to poison the next allocation, point it at `atoi@GOT`, leak libc, and replace `atoi` with `system`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/12962

### 7. The Butterfly effect — Infobahn CTF 2025
- **Idea:** Abuse a V8 bounds check that accepts `array.length` as an index, flip a bit out of bounds in a packed-double array, and turn the resulting type confusion into code execution.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40480

### 8. Baby Kernel — UIUCTF 2025
- **Idea:** Free a kernel buffer, reclaim it as `tty_struct`, forge its operations table, and use the resulting UAF to overwrite `modprobe_path`.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40357

### 9. Cache of Castaways — corCTF 2022
- **Idea:** Perform cross-cache reclamation so a freed kernel object is viewed as a different slab object, yielding controlled fields and a privilege-escalation write.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34887

### 10. klibrary — 3kCTF 2021
- **Idea:** Pause a kernel copy with `userfaultfd`, reclaim the freed object during the pause, and return attacker-controlled data through the stale callback path.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/28528

### 11. Wide Open — BlueHens CTF 2022
- **Idea:** Leave freed application pointers live, edit tcache metadata through the UAF, decode safe-linked pointers, and reach an arbitrary stack write.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/35951

### 12. Children Tcache — HITCON CTF 2018
- **Idea:** Use the challenge’s stale allocation state together with null-byte poisoning to move between tcache and unsorted-bin metadata and gain controlled allocation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11929

### 13. pawn — ångstromCTF 2021
- **Idea:** Abuse a UAF in the heap-backed chess game to reclaim a piece object and overwrite the allocator hook with a one-gadget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/27124

### 14. Full Chain — Google CTF 2021
- **Idea:** Chain a renderer TypedArray OOB, a Mojo OOB, and a Linux kernel UAF to cross three privilege boundaries and gain kernel arbitrary read/write.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/29352

### 15. Meereen — Nuit du Hack CTF Quals 2018
- **Idea:** Free a master object while slave objects retain its reference, then use the stale virtual-table path to leak heap/libc and pivot into a ROP chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/9511

### 16. Coffee Shop — idekCTF 2021
- **Idea:** Keep a complaint pointer after freeing it, reclaim the chunk with attacker data, and overwrite the manager callback with `system`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31843

### 17. University Pwn — Tamil CTF 2021
- **Idea:** Exploit the editable heap pointer to read freed metadata, poison tcache metadata, and place `system` at `__free_hook`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30563

### 18. Save The Plane — Aero CTF 2020
- **Idea:** Use an unchecked offset to overwrite a resolved libc function pointer with a one-gadget, winning the race against the bomb thread.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/18768

### 19. cratecrack — bi0sCTF 2025
- **Idea:** Exploit a native-library UAF in a custom allocator, recover allocator state from stale notes, and use the leak to solve the later native/crypto stages.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40314

### 20. Pwnable01 — WhiteHat Grand Prix 06 alternate
- **Idea:** Race the unlocked `scull_shift` ioctl so reads/writes occur after buffers are freed but before pointers are shifted, producing kernel-controlled stale access.
- **Difficulty:** extreme
- **Link:** https://trungnguyen1909.github.io/blog/post/WhiteHatGrandPrix06/Pwn01/

### 21. Breakfast Menu — San Diego CTF 2022
- **Idea:** Combine a stale order pointer with negative-index writes into libc’s stdout object to leak heap/libc and then redirect a control-flow target.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33838

### 22. beehive — PASECA CTF 2019
- **Idea:** Trigger C++ vector shallow-copy behavior, creating UAF/double-free conditions that can be groomed into a controlled heap object under Full RELRO.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16283

### 23. Unionized — MetaCTF CyberGames 2021
- **Idea:** Confuse a union’s character and pointer interpretations to overwrite a heap function pointer, brute-forcing only the remaining ASLR bits.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31771

### 24. Setjmp — HITCON CTF 2024 alternate analysis
- **Idea:** Exploit the current-user pointer surviving deletion to corrupt tcache metadata, bypass double-free detection, and overwrite `__free_hook`.
- **Difficulty:** extreme
- **Link:** https://blog.quarkslab.com/heap-exploitation-glibc-internals-and-nifty-tricks.html

### 25. cratecrack — bi0sCTF 2025 allocator analysis
- **Idea:** Read allocator source to understand why stale note objects cannot collide normally, then use the UAF as the intended heap-leak primitive.
- **Difficulty:** high
- **Link:** https://github.com/s41nt0l3xus/CTF-writeups/tree/master/bi0sctf-2025/cratecrack

### 26. CTF Sim — TAMUctf 2022 alternate
- **Idea:** Reclaim the freed challenge struct with a writeup allocation so the stale array entry dispatches through an attacker-supplied function pointer.
- **Difficulty:** high
- **Link:** https://github.com/Eurus163/ctf-writeups/tree/main/TAMUctf2022/CTF%20Sim

### 27. Pet Hotel — Cyberlandslaget Qualification 2023
- **Idea:** Reclaim a freed C++ data chunk with an object of the same size, leak heap/PIE pointers, and overwrite a virtual-method pointer with `win`.
- **Difficulty:** high
- **Link:** https://ctf.krloer.com/writeups/cyberlandslaget/pet_hotel/

### 28. UAF — pwnable.kr
- **Idea:** Reuse freed C++ `Man`/`Woman` objects so a stale virtual dispatch pointer resolves to the hidden shell function.
- **Difficulty:** medium
- **Link:** https://icthieves.github.io/2017/05/24/Use-After-Free-fun-in-glibc.html

### 29. UAF — pwnable.kr alternate analysis
- **Idea:** Free two polymorphic objects, place attacker-controlled bytes in the reclaimed fastbin chunks, and invoke the stale vtable/function pointer.
- **Difficulty:** medium
- **Link:** https://corruptedprotocol.medium.com/uaf-writeup-pwnable-use-after-free-862dec0377ae

### 30. Kappa — PlaidCTF 2014
- **Idea:** Replace one subclass object with another without updating its type tag, creating a type-confused structure that permits unintended reads and calls.
- **Difficulty:** high
- **Link:** https://www.skullsecurity.org/2014/plaidctf-writeup-for-pwn-275-kappa-type-confusion-vuln

### 31. Notepad — BlahajCTF 2024
- **Idea:** Free a note without clearing its pointer, reclaim the chunk as a larger object, and overwrite the note’s function pointer with `win`.
- **Difficulty:** medium
- **Link:** https://bof.rip/blog/blahaj24/

### 32. The Butterfly effect — Infobahn CTF 2025 alternate blog
- **Idea:** Abuse a V8 array-boundary mistake to mutate a value outside the declared array and turn the resulting type confusion into a browser-pwn primitive.
- **Difficulty:** extreme
- **Link:** https://deayzl.tistory.com/entry/Infobahn-CTF-2025PWNV8-The-Butterfly-effect

### 33. Wasm Notetaker — BCACTF 3.0
- **Idea:** Use a stale Wasm note pointer to poison the emscripten allocator and make a later allocation overlap a flag-bearing global.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34226

### 34. Error Program — Defenit CTF 2020
- **Idea:** Combine a large-chunk UAF with the challenge’s other restricted primitives to leak libc and obtain an allocator-controlled write.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21192

### 35. melodrama2 — Ugra CTF Quals 2020
- **Idea:** Exploit an incorrectly sized cleanup operation so deleted article data remains readable and editable, then recover the hidden content through an off-by-one length change.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/20701

### 36. Encryption Service — UTCTF 2019 alternate
- **Idea:** Preserve a dangling message object while manipulating neighboring chunks, then use a null-byte overwrite to create overlapping allocations.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/13857

### 37. CSAW CTF 2023 UAF/heap writeup
- **Idea:** Use a freed object and allocator reuse to obtain the primitive needed for a modern heap attack, with safe-linking and metadata checks accounted for.
- **Difficulty:** high
- **Link:** https://tripoloski1337.github.io/ctf/pwn/uaf/heap/2023/09/18/csawctf2023-writeup.html

### 38. LYKNCTF 2026 pwn notes
- **Idea:** Chain an off-by-one UAF with safe-linking and unsorted-bin leaks, then hijack the notes table and finish with stack ROP.
- **Difficulty:** extreme
- **Link:** https://cybersecurityelite.com/ctf-writeups/lyknctf-2026-pwn-writeup/

### 39. ISCTF 2023 official pwn writeup
- **Idea:** Exploit a copied index that leaves two entries pointing to one heap object, producing a UAF and a controlled object-reuse path.
- **Difficulty:** high
- **Link:** https://2023.isc.tf/wp/WriteUP.pdf

### 40. SimpleGC — 34C3 CTF
- **Idea:** Leak libc through a freed object and overwrite `free@GOT` with `system`, demonstrating a classic UAF-to-GOT route with tcache present.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15061

### 41. ShadowStuck — KipodAfterFree CTF 2020
- **Idea:** Use the challenge’s stale object state to corrupt a function pointer and bypass the intended object-lifetime assumptions.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24900

### 42. mailman — ImaginaryCTF 2023
- **Idea:** Create an unsorted-bin/UAF state, use House of Botcake to obtain an arbitrary write, and then combine FSOP with ROP under seccomp.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37671

### 43. catastrophe — DiceCTF @ HOPE 2022
- **Idea:** Turn a large-chunk UAF into a safe-linking-aware arbitrary write aimed at `stdout`, then use FILE corruption and a final syscall-oriented chain.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34812

### 44. Tallocator — bi0sCTF 2024
- **Idea:** Study a custom allocator’s free-list behavior, use a stale native note pointer to corrupt links, and turn the resulting overlap into a controlled read/write.
- **Difficulty:** high
- **Link:** https://blog.bi0s.in/2024/02/26/Pwn/Tallocator-bi0sctf2024/

### 45. ezv8 revenge — bi0sCTF 2024
- **Idea:** Exploit V8 type confusion and the sandbox boundary to corrupt WebAssembly state and redirect a jump-table entry to attacker-controlled code.
- **Difficulty:** extreme
- **Link:** https://d0ublew.github.io/writeups/bi0s-2024/pwn/ezv8-revenge/index.html

### 46. Setjmp — HITCON CTF 2024 Quals
- **Idea:** Keep a deleted C++ user reachable, overwrite the tcache key to bypass double-free detection, and poison the freelist toward `__free_hook`.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/39355

### 47. Yet Another HR Management Framework — RITSEC CTF 2018 alternate classification
- **Idea:** Reclaim a freed metadata object after a heap edit/size mismatch and use the confused fields to redirect a later allocator operation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/12283

### 48. SimpleGC — 34C3 CTF alternate technical source
- **Idea:** Track shared group/player ownership through deletion, reclaim the stale structure, and convert the UAF into a GOT overwrite.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/8503

### 49. Unintended — RaRCTF 2021
- **Idea:** Reclaim a freed heap object at a chosen size to leak the libc arena, then use the stale allocation state to reach `system("/bin/sh")`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29760

### 50. Full Chain — Google CTF 2021
- **Idea:** Combine a renderer out-of-bounds/type-confusion-style primitive, Mojo corruption, and a Linux-kernel UAF into a complete browser-to-kernel exploit chain.
- **Difficulty:** extreme
- **Link:** https://ret2.life/posts/Google-CTF-2021/
