# Seccomp / Namespace / Container Sandbox

Jails enforced by seccomp, namespaces, chroot, Docker/container mistakes,
capabilities, filesystem isolation, or syscall filters.

## Writeups

### 1. UTCTF Sandbox — UTCTF 2023
- **Idea:** Analyze the custom Unicorn/VM sandbox boundary and exploit the exposed emulation interface to escape the intended guest-memory constraints.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36298

### 2. execve sandbox — Google CTF 2018 Quals
- **Idea:** Exploit the mismatch between the seccomp filter’s `execve` pointer check and the ELF/memory layout to execute the protected flag binary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10388

### 3. Seccomp Hell — HITCON CTF 2024 Quals
- **Idea:** Chain a userland ROP primitive with a kernel LDT call-gate backdoor to disable seccomp and corrupt the current task for privilege escalation.
- **Difficulty:** extreme
- **Link:** https://w0y.at/writeup/2024/07/16/hitcon-ctf-2024-quals-seccomp-hell.html

### 4. insecure_seccomp — UIUCTF 2021
- **Idea:** Supply a BPF filter that changes the result of a checked syscall, bypassing the challenge’s intended policy and obtaining root.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29648

### 5. sandbox-caas — Google CTF 2019
- **Idea:** Race the RPC validation around a shared-memory clone and retarget a validated socket to the internal flag service despite namespaces and seccomp.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15869

### 6. segfault labyrinth — Google CTF 2022
- **Idea:** Use a seccomp-constrained shellcode runner as a memory oracle, probe candidate RAM locations, and identify the randomly placed flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34500

### 7. tea — 33C3 CTF
- **Idea:** Analyze the constrained child process and its clone stack/memory behavior to use permitted file operations and recover protected data.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5241

### 8. Sandboxed ROP — BlueHens CTF 2021
- **Idea:** Build a ROP chain using only the syscalls permitted by the seccomp filter, then open and read `/pwn/flag.txt`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26751

### 9. Ipsecs — M*CTF 2025 Quals
- **Idea:** Use the parent process’s pipe-based IPC from a read/write/exit-only seccomp sandbox to reach the privileged flag-reading helper.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40503

### 10. gurke — 32C3 CTF 2015
- **Idea:** Abuse unsafe pickle deserialization inside a seccomp process to obtain code execution despite the restricted syscall set.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/2247

### 11. writeonly — Google CTF 2020
- **Idea:** Use shellcode and the allowed file syscalls to bypass the sandbox’s intended write-only restriction and read the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23144

### 12. Writeonly — Google CTF 2020 alternate writeup
- **Idea:** Use the unsandboxed child process and `/proc/<pid>/mem` to overwrite its read routine with shellcode while the parent is trapped by seccomp.
- **Difficulty:** extreme
- **Link:** https://raw.githubusercontent.com/TheWinRaRs/Writeups/master/Google/Sandbox/Writeonly.md

### 13. threading — Google CTF 2020
- **Idea:** Exploit a race or memory-safety issue in the userland threading implementation to break the guarantees of the custom sandboxed language.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23896

### 14. wasmcloud — UIUCTF 2021
- **Idea:** Analyze the Node/NSJail WebAssembly runner and abuse process-level behavior to communicate beyond WebAssembly’s normal import-only boundary.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29642

### 15. Return to what’s revenge — DownUnderCTF 2020
- **Idea:** Perform ORW using only the seccomp-allowed `open`, `read`, and `write` syscalls after a constrained ROP chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23455

### 16. sandybox — PlaidCTF 2020
- **Idea:** Turn a ten-byte ptrace-supervised shellcode stage into a larger payload and exploit the supervisor’s syscall decision boundary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/20115

### 17. Abyss I — HITCON CTF 2018
- **Idea:** Exploit unchecked VM stack-pointer updates in `swap`/`rotate` to obtain arbitrary memory read/write and jump from the custom VM to native code.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/12044

### 18. B1 — Digital Overdose 2021 Autumn
- **Idea:** Reverse the syscall whitelist and use the allowed descriptor/syscall combination to recover data from a seccomp-constrained process.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/30832

### 19. insecure_seccomp — UIUCTF 2021 alternate publication
- **Idea:** Supply a BPF rule that returns a favorable result for `faccessat`, defeating the intended security check and reaching the privileged path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29648#exploitation

### 20. Sandbox compat — Google CTF 2018 Quals
- **Idea:** Abuse x86 segmentation and flag behavior to cross the sandbox’s intended 32-bit address restriction.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10351

### 21. mirc2077 — SEC-T CTF 2019
- **Idea:** Exploit an IPC cache use-after-free to obtain cross-process arbitrary read/write and then ROP out of the seccomp sandbox.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/16602

### 22. sandboxgrind — hxp CTF 2021
- **Idea:** Analyze a Valgrind-backed sandbox and exploit the instrumented execution boundary to regain a useful native primitive.
- **Difficulty:** extreme
- **Link:** https://eternal.red/2021/sandboxgrind/

### 23. 日本旅行 — hxp CTF 2021
- **Idea:** Combine ptrace supervision and seccomp policy weaknesses to manipulate the sandboxed process and escape its syscall boundary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/31923

### 24. chaos-firmware — HITCON CTF 2021
- **Idea:** Abuse the custom CHAOS firmware sandbox’s syscall emulation and shared-memory architecture to access data outside the emulated device.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/31792

### 25. babyshellcode — ISITDTU CTF 2019 Quals
- **Idea:** Use a timing/termination side channel under an alarm-only seccomp policy to recover the XOR-protected flag byte by byte.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15902

### 26. pysandbox — TokyoWesterns CTF 2018
- **Idea:** Exploit an incomplete AST traversal that fails to inspect comprehension generators, then use the overlooked node to bypass the Python sandbox.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10886

### 27. Sandstone — Google CTF 2019 Quals
- **Idea:** Escape a safe-Rust sandbox through a compiler soundness bug that turns supposedly safe generated code into native execution.
- **Difficulty:** extreme
- **Link:** https://voidma.in/posts/writeups/2019/06/24/writeup-gctf19quals-sandstone.html

### 28. sandbox-caas — Google CTF 2019 alternate publication
- **Idea:** Race the two SafeRead checks using a shared-memory clone and redirect a validated connection to the internal flag service.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15869#exploit

### 29. tua-cugina — corCTF 2025
- **Idea:** Escape a read-only nsjail through a SUID `tc` library-loading path, then use `/proc` and kernel helper configuration to cross the jail boundary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/40397

### 30. sandboxgrind — hxp CTF 2021 alternate publication
- **Idea:** Exploit assumptions in a Valgrind-based syscall sandbox, whose dynamic-analysis machinery is not a complete security boundary.
- **Difficulty:** extreme
- **Link:** https://fastb.in/posts/sandboxgrind/

### 31. 日本旅行 — hxp CTF 2021 author solution
- **Idea:** Desynchronize the tracer’s syscall state by causing a second `ptrace` transition, bypassing canonical path filtering for `openat`.
- **Difficulty:** extreme
- **Link:** https://github.com/TheMaccabees/ctf-writeups/tree/master/hxpCTF2021/%E6%97%A5%E6%9C%AC%E6%97%85%E8%A1%8C/solution

### 32. Seccomp Hell — HITCON CTF 2024 Quals alternate team writeup
- **Idea:** Chain constrained ROP, a staged socket-fed loader, an LDT call gate, kernel shellcode, and a seccomp-disabling credential overwrite.
- **Difficulty:** extreme
- **Link:** https://github.com/mephi42/ctf/tree/master/2024.07.13-HITCON_CTF_2024_Quals/Seccomp%20Hell

### 33. Asian Parents — Balsn CTF 2022
- **Idea:** Coordinate parent/child seccomp filters and ptrace-traced syscalls so the child’s ROP chain can perform the forbidden flag-file open/read/write sequence.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/35285

### 34. Rocket — Space Heroes 2022
- **Idea:** Use a seccomp filter that blocks `execve` as a constraint, then build an ORW ROP chain to read the flag without spawning a shell.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33032

### 35. babyrop — DiceCTF 2022
- **Idea:** Turn a use-after-free into leaks and a seccomp-constrained ROP chain that uses allowed file syscalls to emit the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32259

### 36. qmemo — SECCON CTF 2023 Quals
- **Idea:** Escape from a QEMU-hosted environment by exploiting a vulnerable custom device and crossing the guest-to-host boundary with an arbitrary write.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37935

### 37. Work Computer: `fold` file read — Google CTF 2019 Quals
- **Idea:** Use an allowlisted BusyBox `fold` invocation as an unintended arbitrary-file reader inside the command-restricted environment.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/15932

### 38. Work Computer: `run-parts` shell pivot — Google CTF 2019 Quals
- **Idea:** Abuse an allowlisted `run-parts` execution path to run a script outside the original command filter and obtain a broader shell.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16003

### 39. Work Computer: BusyBox utility confusion — Google CTF 2019 Quals
- **Idea:** Turn the restricted shell’s incomplete BusyBox allowlist into command execution by selecting a utility whose arguments are interpreted as a program.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15822

### 40. DevMaster: privileged fetch race — Google CTF 2019 Quals
- **Idea:** Win a symlink replacement race between a sandboxed build and a privileged fetch operation to redirect the read outside the build directory.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15825

### 41. DevMaster: worker replacement race — Google CTF 2019 Quals
- **Idea:** Replace a temporary assembly artifact between validation and execution so the privileged worker compiles or executes attacker-controlled content.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15838

### 42. JIT: Unicode integer overflow — Google CTF 2019 Quals
- **Idea:** Use non-ASCII digit handling to desynchronise the JIT’s length arithmetic, then redirect execution into generated code that was assumed unreachable.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15880

### 43. JIT: unaligned generated-code jump — Google CTF 2019 Quals
- **Idea:** Exploit an unaligned jump target in the JIT output to enter an instruction stream at a different byte boundary and bypass the validator.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15826

### 44. JIT: executable-data confusion — Google CTF 2019 Quals
- **Idea:** Abuse the compiler’s separation failure between writable data and executable code to alter native instructions after validation.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15816

### 45. Escape — Insomni’hack 2026
- **Idea:** Perform ORW under a read/open-only seccomp policy and exfiltrate the flag through a timing oracle created by an infinite-loop ROP path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40684

### 46. An Attempt Was Made — DiceCTF 2023
- **Idea:** Build a seccomp-compatible ROP chain that avoids forbidden output syscalls and uses permitted process/file primitives to recover the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31661

### 47. Memory — Securinets CTF 2022
- **Idea:** Combine arbitrary memory access with a seccomp allowlist and `setcontext`-style ROP to perform file operations from the constrained process.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/33222

### 48. Tenet — HITCON CTF 2020
- **Idea:** Satisfy a forward-and-reverse ptrace verifier by designing shellcode whose state transition is reversible under single-stepping.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25114

### 49. Easy Escape — Real World CTF 3rd
- **Idea:** Trigger a QEMU device use-after-free during guest DMA handling to corrupt host-side monitor state and cross the VM boundary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25671

### 50. virtio-note — bi0sCTF 2024
- **Idea:** Drive a custom virtio device from a guest kernel and exploit malformed note processing in the host backend for QEMU escape.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/38708
