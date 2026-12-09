# Kernel / Seccomp / Sandbox Pwn

### 1. insecure_seccomp — UIUCTF 2021
- **Idea:** Supply a seccomp BPF rule that makes a privileged helper misinterpret a failed `faccessat` check as success, then cross the intended privilege boundary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29648

### 2. Sandboxed ROP — BlueHens CTF 2021
- **Idea:** ROP under a filter that permits only file-oriented syscalls, using the allowed `open`/`read`/`write` family instead of `execve`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26751

### 3. B1 - Boris — Digital Overdose 2021
- **Idea:** Analyze a restrictive seccomp profile and use the permitted syscall set, including signal-return behavior, to turn a constrained overflow into flag access.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30832

### 4. tea — 33C3 CTF
- **Idea:** Reverse a child-process seccomp filter and exploit the deliberately exposed file-reading interface while respecting its restricted descriptors and mappings.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5241

### 5. Easy Kernel — K3RN3LCTF
- **Idea:** Exploit a custom Linux character device, recover the kernel layout, and convert its device-operation bug into a kernel privilege escalation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31392

### 6. Baby Kernel — UIUCTF 2025
- **Idea:** Reclaim a freed kernel buffer with `tty_struct`, leak kernel and heap pointers, forge tty operations, overwrite `modprobe_path`, and trigger the helper.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40357

### 7. Broken Trust — SAS CTF 2025 Quals
- **Idea:** Exploit a double-free/UAF in an OP-TEE kernel extension to reach a privileged SMC handler in the secure world.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40255

### 8. krwd — TRX CTF 2026
- **Idea:** Abuse a delayed user-pointer dereference from a kernel workqueue to obtain a probabilistic arbitrary read/write primitive in PID 1’s address space.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40711

### 9. hangbuzz101 — corCTF 2025
- **Idea:** Trigger a kernel networking hang through the `fq` qdisc’s `stab` configuration and use the resulting kernel bug as the challenge’s exploitation primitive.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40432

### 10. Seccomp Hell — HITCON CTF 2024 Quals
- **Idea:** Escape a userland/kernel sandbox by combining the permitted seccomp behavior with LDT-based state manipulation and a controlled kernel transition.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/39332

### 11. palindromatic — bi0sCTF 2024
- **Idea:** Exploit the challenge’s kernel-facing palindrome logic to corrupt kernel state and pivot from a user-controlled request into privileged memory access.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38714

### 12. kmemo — SECCON CTF 2023 Quals
- **Idea:** Use the custom kernel memo device’s lifetime and reference-management flaw to obtain controlled kernel memory reuse and escalate through a kernel ROP chain.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37934

### 13. Cache of Castaways — corCTF 2022
- **Idea:** Use a cross-cache allocation strategy to reclaim a freed kernel object with a different slab type, then turn the reclaimed fields into a privilege-escalation primitive.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34887

### 14. kRCE — zer0pts CTF 2022
- **Idea:** Exploit a kernel bug to gain arbitrary read/write, defeat KASLR, and execute a kernel ROP chain that returns to userspace with elevated credentials.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32582

### 15. Bloat — UTCTF 2022
- **Idea:** Abuse the custom kernel interface’s oversized operation and use the resulting memory corruption to leak addresses and overwrite a privileged kernel target.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32493

### 16. d3bpf-v2 — D^3CTF 2022
- **Idea:** Chain a verifier or eBPF memory-safety mistake into arbitrary kernel memory access and finish with a credential overwrite.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32428

### 17. Nightclub — pbctf 2021
- **Idea:** Turn a kernel heap lifetime bug into a cross-cache/object-reuse exploit, leak the kernel base, and corrupt a privileged object.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/30786

### 18. krypto — CSAW CTF 2021
- **Idea:** Exploit the custom cryptographic kernel driver’s unchecked operation to obtain controlled memory corruption and pivot to kernel code reuse.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30250

### 19. Wall of Perdition — corCTF 2021
- **Idea:** Exploit a Linux kernel object lifetime bug, use heap grooming and an info leak to defeat KASLR, then overwrite credentials.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/29983

### 20. Fire of Salvation — corCTF 2021
- **Idea:** Use a vulnerable kernel interface to build an arbitrary read/write primitive and execute a ret2usr-style privilege escalation under the provided mitigations.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/29982

### 21. K-HOP — BSides Noida CTF 2021
- **Idea:** Abuse the kernel module’s controlled pointer operation to hop from an ioctl bug into a kernel write primitive and credential escalation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29736

### 22. sockcamp — Circle City Con CTF 2021
- **Idea:** Combine a socket-related kernel bug with seccomp constraints, leak kernel pointers, and use an allowed control-flow path to obtain root.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/28797

### 23. klibrary — 3kCTF 2021
- **Idea:** Exploit a kernel library UAF with `userfaultfd`-assisted timing to reclaim the object, control its function pointers, and escalate.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/28528

### 24. Kernel Module #1 — HeroCTF v3
- **Idea:** Identify an unchecked kernel-module request, use the resulting arbitrary access to modify the process credentials, and return to userspace as root.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/27853

### 25. meowmow — zer0pts CTF 2020
- **Idea:** Exploit an offset/length mismatch in `/dev/memo` for an out-of-bounds kernel read/write, reclaim the slab with a tty object, and hijack its function pointer under SMEP/SMAP.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/18793

### 26. Hfsipc — Midnight Sun CTF 2019 Quals
- **Idea:** Use a one-byte heap overflow in a channel’s data buffer to corrupt adjacent channel metadata and turn it into an arbitrary kernel read/write.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/14531

### 27. hotrod — CUCTF 2020
- **Idea:** Race an unlocked ioctl with `userfaultfd` and `copy_from_user` to create a kernel UAF, reclaim it with `timerfd_ctx`, and execute a KPTI-aware kernel ROP chain.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/24223

### 28. d3bpf — D^3CTF 2022
- **Idea:** Abuse a deliberately weakened eBPF verifier to inject an invalid JIT sequence and obtain privileged kernel memory access.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32427

### 29. SecureCheck — Balsn CTF 2019
- **Idea:** Exploit the parent/child seccomp design: make the restricted child exit successfully so the unsandboxed parent executes the supplied shellcode.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16714

### 30. Kernel Crackme — X-MAS CTF 2019
- **Idea:** Reverse the user/kernel driver protocol and its custom encryption path, then construct the input accepted by the device rather than using a traditional memory-corruption chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/24919

### 31. Pwnable01 — WhiteHat Grand Prix 06
- **Idea:** Combine a kernel UAF with a race condition to reclaim the freed object and control a callback in kernel context.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25499

### 32. Pwnception — pbctf 2020
- **Idea:** Escape a nested emulator/kernel boundary by exploiting the emulated device’s unchecked memory operation and pivoting to the host-side flag path.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25249

### 33. Whats_A_Syscall? — UIUCTF 2020
- **Idea:** Reverse the syscall filter and use the permitted syscall interface to cross the intended kernel/user boundary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23015

### 34. Time_To_Start — UIUCTF 2020
- **Idea:** Interact with the custom pwnyOS kernel through its syscall interface, identify the sandbox escape syscall, and submit the corresponding machine-code payload.
- **Difficulty:** medium
- **Link:** https://yocchin.hatenablog.com/entry/2020/07/24/085100

### 35. Yet Another House — ASIS CTF Finals 2020
- **Idea:** Combine a poison-null-byte heap bug with tcache stash-unlink behavior under glibc 2.32 and finish through a seccomp-compatible chain.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25500

### 36. Seccomp Hell — HITCON CTF Quals 2024 blog analysis
- **Idea:** Work through the three-layer design—userland memory corruption, kernel attack surface, and a final seccomp escape—rather than treating the sandbox as a standalone filter.
- **Difficulty:** extreme
- **Link:** https://w0y.at/writeup/2024/07/16/hitcon-ctf-2024-quals-seccomp-hell.html

### 37. Halloween — HITCON CTF Quals 2024
- **Idea:** Analyze the intentionally vulnerable Linux kernel challenge and use its device interface to move from a user-controlled kernel bug to privilege escalation.
- **Difficulty:** extreme
- **Link:** https://u1f383.github.io/ctf/2024/07/16/hitcon-ctf-qual-2024-pwn-challenge-part-1-halloween-and-v8sbx.html

### 38. Kinc — BlackHat MEA CTF Qualification 2025
- **Idea:** Exploit a kernel-module UAF, reclaim freed objects with dirty pages, manipulate page-table entries for arbitrary physical access, and escalate through kernel state.
- **Difficulty:** extreme
- **Link:** https://blog.bushwhackers.ru/blackhat-mea-ctf-qualification-kinc/

### 39. THREE NINETY GADGET — CTFZone 2022
- **Idea:** Port a kernel gadget-chain concept to s390x, use saved-register control rather than a conventional x86 ROP stack, and reach privileged code execution.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/34999

### 40. Ipsecs — M*CTF 2025 Quals
- **Idea:** Escape a read/write/exit seccomp sandbox through the parent-process IPC interface and a heap primitive, then reach the protected flag reader.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40503

### 41. execve sandbox — Google CTF 2018 Quals
- **Idea:** Abuse a mismatch between the intended seccomp policy and the available kernel/runtime state to obtain code execution outside the apparent syscall restrictions.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10388

### 42. ret2cds — corCTF 2021
- **Idea:** Use a userspace ROP chain that survives a seccomp policy, then abuse kernel-exposed structures and iovecs to cross the sandbox boundary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/29958

### 43. chaos-firmware — HITCON CTF 2021
- **Idea:** Solve a staged firmware/kernel/sandbox sequence, moving from the exposed interface into kernel control and finally through the challenge’s sandbox layer.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/31792

### 44. writeonly — Google CTF 2020
- **Idea:** Treat a shellcode-only process with a restrictive seccomp policy as a syscall-composition problem and build an ORW-style solution from the allowed primitives.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23144

### 45. Kernel pwn — ImaginaryCTF 2023
- **Idea:** Reclaim a freed kernel object, leak a kernel pointer from a function table, forge operations, and overwrite `modprobe_path` to obtain root.
- **Difficulty:** high
- **Link:** https://blog.elmo.sg/posts/imaginary-ctf-2023-kernel-pwn/

### 46. Backdoor — DUCTF 2025
- **Idea:** Analyze and exploit a vulnerable kernel module from a standard CTF image, using a controlled kernel primitive to escalate from the challenge process.
- **Difficulty:** high
- **Link:** https://justinapplegate.me/2025/ductf-backdoor/

### 47. Baby Kernel — UIUCTF 2025 alternate blog
- **Idea:** Reclaim a freed slab object with `tty_struct`, leak kernel/tty addresses, forge a tty operations table, and overwrite `modprobe_path`.
- **Difficulty:** high
- **Link:** https://razvan.sh/writeups/baby-kernel-uiuctf/

### 48. File No! — ASIS CTF 2025
- **Idea:** Turn a vulnerable kernel-module file operation into a controlled kernel read/write, then use the resulting primitive to escalate privileges in the supplied image.
- **Difficulty:** high
- **Link:** https://jkrshnmenon.github.io/blog/2025/asisctf25fileno/

### 49. messenger — LA CTF 2025
- **Idea:** Exploit an out-of-bounds kernel write and reclaim a page with page-table data, using the resulting physical-memory access to modify credentials.
- **Difficulty:** extreme
- **Link:** https://terawhiz.github.io/2025/2/oob-write-to-page-uaf-lactf-2025/

### 50. Linux kernel CTF exploitation collection
- **Idea:** Work through a curated set of public kernel-pwn challenge writeups covering UAF, heap spraying, cross-cache reuse, page tables, and credential overwrites.
- **Difficulty:** high
- **Link:** https://github.com/arttnba3/Linux-kernel-exploitation/tree/main/CTF
