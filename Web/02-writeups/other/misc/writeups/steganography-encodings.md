# VM / Emulator / Runtime Escapes

Escape techniques against emulators, language runtimes, embedded VMs, and
purpose-built CTF sandbox engines.

## Writeups

### 1. V8 sandbox escape — Google CTF research/writeup references
- **Idea:** Use V8 engine internals and sandbox memory primitives to cross the JavaScript runtime’s intended isolation boundary.
- **Difficulty:** extreme
- **Link:** https://insuyun.github.io/pubs/2024/lee%3Av8-ctf-slides.pdf

### 2. MathSH — Google CTF 2020
- **Idea:** Escape a .NET CAS/AppDomain calculator by abusing trusted assemblies and reflective JScript resolver internals to load a file-reading stage.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/23904

### 3. UTCTF Sandbox — UTCTF 2023
- **Idea:** Exploit the vulnerable guest program under a Unicorn-based loader, then turn the guest-side memory corruption into control over the sandboxed execution.
- **Difficulty:** high
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/UTCTF.2023/pwn/UTCTF.Sandbox

### 4. Abyss I — HITCON CTF 2018
- **Idea:** Abuse unchecked custom-VM stack-pointer arithmetic to obtain arbitrary memory access and redirect execution into native code.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/12044

### 5. threading — Google CTF 2020
- **Idea:** Break the custom sandboxed programming language through its userland threading implementation and escape its assumed isolation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23896

### 6. wasmcloud — UIUCTF 2021
- **Idea:** Study the WebAssembly process runner, its Node bindings, and NSJail policy to find a runtime/process boundary that permits data exfiltration.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29642

### 7. JS_is_not_a_jail — CODEGATE 2016 alternate source
- **Idea:** Manipulate V8 globals and the challenge’s random-selection logic until the restricted JavaScript verifier receives the required sequence.
- **Difficulty:** medium
- **Link:** https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2016/CODEGATE/misc/jsisnotajail

### 8. LambDash — picoCTF 2018
- **Idea:** Escape the intended functional-language subset by finding a permitted AST construction that invokes the hidden Node callback.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11670

### 9. v8sbx — HITCON CTF 2024 Quals
- **Idea:** Abuse a V8 sandbox trusted-pointer-table primitive to turn an in-sandbox memory corruption into control over an external code object.
- **Difficulty:** extreme
- **Link:** https://u1f383.github.io/ctf/2024/07/16/hitcon-ctf-qual-2024-pwn-challenge-part-1-halloween-and-v8sbx.html

### 10. Sandstone — Google CTF 2019 Quals
- **Idea:** Use a Rust compiler soundness flaw to generate native behavior that violates the safe-language sandbox’s assumptions.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15845

### 11. sandbox-caas — Google CTF 2019
- **Idea:** Exploit the interaction of namespaces, RPC validation, shared-memory cloning, and a constrained shellcode runtime to reach the internal service.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/15869

### 12. Changement d’architecture II — 404 CTF 2022
- **Idea:** Exploit out-of-bounds register access in an ARM-like VM to corrupt a `FILE` structure, then use FSOP for native code execution.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/404.CTF.2022/pwn/Changement.darchitecture.II

### 13. Simple VM — RCTF 2018
- **Idea:** Reverse-engineer a bytecode interpreter and emulate its custom opcodes to recover the input transformation and construct the required flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10138

### 14. kid vm — Real World CTF 2018 Quals
- **Idea:** Analyze a KVM-backed guest and turn a virtual-machine memory-management bug into a guest-to-host escape primitive.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10573

### 15. sc2elf — CTFZone 2021
- **Idea:** Abuse the WebAssembly/Wasmtime execution pipeline and overwrite data in the generated ELF/template path to break out of the intended runtime boundary.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/29106

### 16. Captivating Canvas Contraption — SekaiCTF 2025
- **Idea:** Cross the WebAssembly-to-JavaScript boundary, walk reachable browser objects, and use the resulting capability to access the bot’s protected state.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40410

### 17. The Vault — BambooFox CTF 2021
- **Idea:** Reverse-engineer a WebAssembly module and its host interface to identify the runtime-level checks controlling access to the secret.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25737

### 18. QLaaS — Real World CTF 4th
- **Idea:** Treat the Qiling emulator and its filesystem sandbox as an attack surface, then use the emulated Windows program’s exposed host interaction to escape the intended service.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32134

### 19. cipher — RCTF 2020
- **Idea:** Recover the behavior of a custom virtual machine/cipher implementation and exploit its instruction semantics rather than treating the challenge as a conventional cryptosystem.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21024

### 20. babysandbox — Meepwn CTF Quals 2018
- **Idea:** Bypass a Unicorn-based syscall filter using overlooked syscall paths and emulator-hook logic, then use the resulting native shellcode capability to exfiltrate the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10415

### 21. CRAPSaaS — THC CTF 2021
- **Idea:** Exploit unchecked read/write behavior in a custom CRAPS CPU emulator to move from guest instructions to arbitrary host-side memory operations and code execution.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/28813

### 22. Secure OCaml Sandbox — PlaidCTF 2021
- **Idea:** Defeat a restricted OCaml standard library through runtime callback registration and type confusion, turning a language-level sandbox into native memory corruption.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/28166

### 23. boj — BCTF 2017
- **Idea:** Chain an x32/seccomp bypass with chroot and namespace escape techniques, then abuse the online-judge runner to reach host files outside the intended execution jail.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/6414

### 24. Secret Mailer Service 2.0 — CODE BLUE CTF 2018 Quals
- **Idea:** Exploit an off-by-one in an Emscripten/WebAssembly service, abuse writable WebAssembly memory and heap metadata, and overwrite a JavaScript callback string.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10595

### 25. vm_escape — 0CTF 2017 Finals
- **Idea:** Reverse a custom QEMU device and chain a device-side memory corruption into host-side code execution, escaping the guest VM.
- **Difficulty:** extreme
- **Link:** https://blog.eadom.net/writeups/qemu-escape-vm-escape-from-0ctf-2017-finals-writeup/

### 26. Easy Escape — Real World CTF 3rd
- **Idea:** Trigger a use-after-free in a QEMU emulated device’s DMA/result handling to obtain illegal host-memory accesses and break out of the virtual machine.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/25671

### 27. virtio-note — bi0sCTF 2024
- **Idea:** Attack a custom virtio backend from a guest kernel module, turning malformed note operations into a QEMU host escape.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/38708

### 28. Full Chain — Wall Maria — HITCON CTF 2023 Quals
- **Idea:** Exploit unchecked MMIO offsets in a custom QEMU PCI device and convert the resulting host read/write primitive into QEMU code execution.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37930

### 29. cs2101 — HackTM CTF Finals 2023
- **Idea:** Detect whether shellcode is running under Unicorn by timing instructions, then use an emulator-only `hlt` path to pass validation while native execution performs the unrestricted stage.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37025

### 30. qmemo — SECCON CTF 2023 Quals
- **Idea:** Exploit an information leak and arbitrary write in a custom QEMU device, targeting translated-code structures to obtain host code execution.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37935

### 31. ec3 — DEF CON CTF Qualifier 2018
- **Idea:** Use unchecked heap-relative accesses in a custom QEMU PCI device to corrupt allocator metadata and redirect a host pointer table.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/10167

### 32. ptmoon — m0leCon CTF 2023 Finals
- **Idea:** Reverse a patched QEMU device, find the guest-controlled host pointer arithmetic bug, and turn the resulting device primitive into a monitor escape.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/38307

### 33. infiltration — JerseyCTF III 2023
- **Idea:** Reconstruct an undocumented PPC custom VM from its opcode behavior and memory snapshot, then exploit the VM’s trust boundary while emulating the malicious program.
- **Difficulty:** high
- **Link:** https://gist.github.com/gynvael/755f138ec4c6e656d2614b5749271f14

### 34. SUBformore — HITCON CTF 2023 Quals
- **Idea:** Overflow a Subleq VM’s input region into its jump table, redirect the VM program counter into attacker-controlled code, and use missing bounds checks for libc leaks and ROP.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37911

### 35. LessEQualmore — HITCON CTF 2023 Quals
- **Idea:** Lift a self-modifying Subleq program into an intermediate representation, recover its dispersed matrix operations, and invert the checker’s transformation to derive the accepted input.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/37915

### 36. cs2100 — HackTM CTF Quals 2023
- **Idea:** Exploit missing bounds checks in a RISC-V emulator’s `LOAD` and `S_TYPE` instructions for stack out-of-bounds read/write, leak libc/stack pointers, and build an ORW ROP chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36237

### 37. tinyvm — Real World CTF 5th
- **Idea:** Abuse missing stack bounds checks in a small C virtual machine to read libc memory, reconstruct the remote libc, and overwrite exit-handler state for code execution.
- **Difficulty:** extreme
- **Link:** https://rivit.dev/post/real-world-ctf-5th-tinyvm-pwn/

### 38. kawaii_vm — bi0sCTF 2022
- **Idea:** Reverse a custom VM’s instruction and memory model, then turn an unchecked operand/index path into an out-of-bounds write and native code-execution primitive.
- **Difficulty:** extreme
- **Link:** https://blog.bi0s.in/2023/01/25/Pwn/bi0sCTF22-kawaii_vm/

### 39. Lua.efi — UIUCTF 2025
- **Idea:** Escape an embedded Lua 5.2 interpreter inside a signed UEFI application, then use the resulting shellcode execution in the firmware environment to access the protected boot-time target.
- **Difficulty:** extreme
- **Link:** https://0xm4hm0ud.me/posts/uiuctf-2025

### 40. Bootkit — UIUCTF 2025
- **Idea:** Persist code injected through the Lua.efi UEFI interpreter across reboot, then modify the boot chain and SMM/kernel state to recover the disk secret without keyboard input.
- **Difficulty:** extreme
- **Link:** https://ctf.gg/blog/bootkit

### 41. SVME — Real World CTF 4th
- **Idea:** Abuse a custom stack VM’s out-of-bounds global load/store primitives to leak libc, overwrite `__free_hook` with a one-gadget, and escape when the VM is freed.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32099

### 42. trojan-turtles — corCTF 2024
- **Idea:** Exploit a backdoored KVM kernel module from inside a guest VM to access host-side memory and read the parent machine’s flag.
- **Difficulty:** extreme
- **Link:** https://blog.zolutal.io/corctf-trojan-turtles/

### 43. Peaky and the Brain — FwordCTF 2021
- **Idea:** Overflow a brainfuck interpreter’s stack buffer under seccomp and use an open/read/write ROP chain to exfiltrate the flag without `execve`.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/Fword.CTF.2021/pwn/peaky.and.the.brain

### 44. bflol — CyberSecurityRumble CTF 2020
- **Idea:** Move a brainfuck data pointer beyond its buffer to leak the canary/libc, then overwrite the return address with a libc one-gadget.
- **Difficulty:** high
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/CyberSecurityRumble.CTF.2020/bflol

### 45. ezvm — 0CTF/TCTF 2022
- **Idea:** Exploit an out-of-bounds write in a stack-machine VM, leak heap state through program logic, and obtain exit-time execution by forging a destructor table.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/0CTF.TCTF.2022/pwn/ezvm

### 46. UTCTF Sandbox — UTCTF 2023
- **Idea:** Escape a Unicorn sandbox through syscall-emulation bugs: first gain guest ROP, then exploit the host loader to leak addresses and execute a host syscall.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/UTCTF.2023/pwn/UTCTF.Sandbox/

### 47. Brainjit — zer0pts CTF 2023
- **Idea:** Exploit incorrect x86 code generation in a JIT brainfuck compiler to redirect execution from generated code into attacker-controlled shellcode.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/zer0pts.CTF.2023/pwn/brainjit

### 48. tua-cugina-systems — corCTF 2025
- **Idea:** Chain application-level execution, privilege escalation, and namespace/sandbox mistakes to escape an nsjail-style runtime boundary.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/blob/main/corCTF.2025/pwn/tua-cugina-systems/README.md

### 49. riscv-jit — CyberSecurityRumble CTF 2022
- **Idea:** Cross two interpreter boundaries: use a RISC-V BSON parser bug for shellcode, then exploit an out-of-bounds write in the JIT’s RWX area to jump into host-architecture code.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/CyberSecurityRumble.CTF.2022/pwn/riscv-jit

### 50. bfc — RCTF 2022
- **Idea:** Escape a brainfuck recompiler with heap underflow/out-of-bounds access, then overwrite libc GOT entries and trigger them through the allocator’s error path.
- **Difficulty:** extreme
- **Link:** https://github.com/nobodyisnobody/write-ups/tree/main/RCTF.2022/pwn/bfc
