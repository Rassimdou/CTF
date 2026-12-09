# Other Architectures (ARM/ARM64/MIPS/RISC-V) — Hard CTF Pwn Cheatsheet

> Cross-architecture pwn. Most CTF binaries are x86_64, but **embedded/IoT/router** challenges use ARM/MIPS. **Apple Silicon** macOS / **modern iOS** / **modern Android** use ARM64 with PAC. **RISC-V** appearing in newer CTFs.
> CTF reality: every x86-pwn technique applies — but assembly, calling convention, syscall numbers, and gadget shapes differ. The first 1-hour learning curve is "syntax shock"; after that, the same exploits work.
> **Beginner path**: §0–§2 (model + tooling), §3 (ARM64 essentials — the most common non-x86 target), §4 (ARM 32-bit), §5 (MIPS), §6 (RISC-V), §7 (universal cross-arch gotchas). §8 has full ARM64 exploit templates.

---

## 0. The mental model

The pwn workflow is **architecture-agnostic**:

```
1. checksec        → see mitigations
2. Find offset     → cyclic pattern
3. Build payload   → set registers, call functions
4. Trigger         → overflow, fmt-string, etc.
```

What changes per architecture:
- **Assembly syntax** — Intel vs AT&T vs ARM vs MIPS.
- **Calling convention** — which registers hold which args.
- **Syscall numbers** — same name, different number per arch.
- **Gadget shape** — `pop rdi; ret` becomes `ldr x0, [sp]; ret` on ARM64.
- **Endianness** — ARM/MIPS can be either; check `file`.
- **Instruction size** — variable on x86, fixed (4 bytes) on ARM/MIPS/RISC-V.
- **Mitigations** — ARM has PAC, BTI; MIPS has its own quirks.

### Signals it's a non-x86 challenge

- `file ./chal` shows `ARM aarch64-linux-gnu` / `ARM EABI` / `MIPS32 MSB` / `RISC-V`.
- Challenge ZIP contains `qemu-aarch64`, `qemu-arm`, `qemu-mips`.
- README mentions "router firmware", "IoT", "embedded".
- Binary opens with `objdump -d` showing `mov w0, #1` (ARM64) or `addiu $sp, $sp, -32` (MIPS).

### Identifying arch quickly

```bash
file ./chal
# Output examples:
# ELF 64-bit LSB executable, ARM aarch64                  → ARM64
# ELF 32-bit LSB executable, ARM, EABI5                   → ARM 32-bit
# ELF 32-bit MSB executable, MIPS, MIPS-I                 → MIPS32 big-endian
# ELF 32-bit LSB executable, MIPS, N32                    → MIPS32 little-endian
# ELF 64-bit LSB executable, MIPS, MIPS64                 → MIPS64
# ELF 64-bit LSB executable, UCB RISC-V                   → RISC-V

readelf -h ./chal | head                                 # confirm
```

---

## 1. Universal cross-arch tooling

### 1.1 Run foreign-arch binaries

```bash
# Install qemu-user emulators
sudo apt install qemu-user qemu-user-static

# Run ARM64 binary:
qemu-aarch64 -L /usr/aarch64-linux-gnu ./chal
qemu-aarch64-static ./chal                              # if dependencies static-linked

# Cross-binfmt: register handlers so you can just `./chal`
sudo apt install binfmt-support qemu-user-binfmt
./chal                                                    # runs via qemu transparently

# For ARM 32-bit:
qemu-arm -L /usr/arm-linux-gnueabi ./chal
qemu-arm-static -L /usr/arm-linux-gnueabi ./chal

# For MIPS:
qemu-mips -L /usr/mips-linux-gnu ./chal
qemu-mipsel -L /usr/mipsel-linux-gnu ./chal
```

### 1.2 GDB with multi-arch support

```bash
# Install multi-arch gdb
sudo apt install gdb-multiarch

# Use it:
gdb-multiarch ./chal
# In gdb:
(gdb) set architecture aarch64
(gdb) set endian little

# Or use specific cross-gdb:
sudo apt install gdb-arm-none-eabi gdb-mipsel-none-eabi
```

### 1.3 GDB attached to qemu-user

```bash
# Run with -g to start gdbserver on port N:
qemu-aarch64 -g 1234 -L /usr/aarch64-linux-gnu ./chal

# In another shell:
gdb-multiarch ./chal
(gdb) set architecture aarch64
(gdb) target remote :1234
(gdb) b main
(gdb) c
```

### 1.4 pwntools cross-arch

```python
from pwn import *

context.arch = 'aarch64'                                  # or 'arm', 'mips', 'mips64', 'riscv', 'riscv64'
context.endian = 'little'                                 # 'big' for MIPS BE
context.bits = 64                                          # 32 for arm/mips32

elf = ELF('./chal')                                        # auto-detects arch
context.binary = elf                                        # sets arch+endian+bits from ELF

# Cross-arch shellcode
shellcode = asm(shellcraft.aarch64.linux.sh())
shellcode = asm(shellcraft.arm.linux.sh())
shellcode = asm(shellcraft.mips.linux.sh())
shellcode = asm(shellcraft.riscv.linux.sh())             # if pwntools supports
```

### 1.5 Cross-arch tools

| Tool | Use |
|---|---|
| `qemu-aarch64`/`qemu-arm`/`qemu-mips` | run foreign binaries |
| `gdb-multiarch` | debug any arch |
| `objdump -d -M <arch>` | disassemble |
| `ghidra` | RE all arches |
| `radare2` / `r2 -A` | RE any arch |
| `binwalk` | extract firmware (IoT) |
| `pwntools` | exploit scripting |
| `ROPgadget` / `ropper` | gadget hunting (multi-arch) |
| `one_gadget` | x86_64 only; no ARM equivalent |
| `aarch64-linux-gnu-gcc` | cross-compile for testing |
| `mips-linux-gnu-gcc` | same |
| `qiling` | emulation framework |
| `unicorn` engine | symbolic execution helper |

---

## 2. The systematic checksec for any arch

```bash
checksec --file=./chal                                    # works for all arches

# What you'll see:
Arch:     aarch64-64-little
RELRO:    Full RELRO
Stack:    Canary found
NX:       NX enabled
PIE:      PIE enabled
Stripped: No
```

Mitigation meanings are the same as x86_64. **PAC/BTI** are ARM64-specific (see §3).

---

## 3. ARM64 (aarch64) — the modern target ⭐⭐⭐

The default for modern Linux on ARM, Apple Silicon macOS, Android (newer), iOS, Raspberry Pi 4+. **Most common non-x86 CTF arch.**

### 3.1 Register set

```
x0-x7   : argument registers (also returns in x0/x1)
x8      : indirect result location / syscall number
x9-x15  : caller-saved
x16-x17 : intra-procedure call temps (IP0, IP1)
x18     : platform register (reserved on Linux)
x19-x28 : callee-saved
x29     : frame pointer (FP)
x30     : link register (LR) — holds return address
sp      : stack pointer
pc      : program counter (read via adr/adrp)

w0..w30 : lower 32 bits of x0..x30
v0..v31 : SIMD registers (128 bits)
```

### 3.2 Calling convention (AAPCS64)

```
Args 1-8:   x0, x1, x2, x3, x4, x5, x6, x7
Return:     x0 (and x1 if 128-bit)
Syscall #:  x8
Syscall args: x0-x5
Link reg:   x30 (return address — NOT on stack like x86!)
SP:         must be 16-byte aligned
```

**Critical**: `x30` (LR) holds the return address. When `ret` executes, CPU does `pc = lr` (NOT `pc = pop_stack`). So overwriting the saved RIP on the stack is not enough by itself; you need to make the function load it BACK into x30 first.

### 3.3 Common instructions

```nasm
mov x0, #1                  ; x0 = 1
mov x0, x1                  ; x0 = x1
mov x0, sp                  ; x0 = stack ptr
ldr x0, [x1]                ; x0 = *x1                 (load)
ldr x0, [x1, #8]            ; x0 = *(x1 + 8)
ldr x0, [x1, x2, lsl #3]    ; x0 = *(x1 + (x2 << 3))   (array index)
str x0, [x1]                ; *x1 = x0                 (store)
ldp x0, x1, [sp], #16       ; load pair: x0,x1 = *sp; sp += 16  (function epilogue style)
stp x0, x1, [sp, #-16]!     ; store pair: sp -= 16; *sp = x0,x1
add x0, x1, x2              ; x0 = x1 + x2
sub x0, x1, #4              ; x0 = x1 - 4
cmp x0, x1                  ; flags = x0 - x1
b label                     ; unconditional branch
b.eq label                  ; branch if equal
bl func                     ; branch + link (call): lr = next_pc; pc = func
ret                         ; pc = lr
br x0                       ; branch register (indirect jump): pc = x0
blr x0                      ; branch with link register (indirect call)
svc #0                      ; supervisor call (syscall)
adr x0, label               ; PC-relative address (small range)
adrp x0, label              ; page-relative address (used for PIE)
```

### 3.4 Function prologue/epilogue (standard pattern)

```nasm
function:
    stp     x29, x30, [sp, #-32]!     ; save FP and LR
    mov     x29, sp                    ; set FP
    sub     sp, sp, #32                ; allocate locals
    ; ... body ...
    add     sp, sp, #32                ; deallocate
    ldp     x29, x30, [sp], #16        ; restore FP and LR
    ret                                 ; pc = lr (the restored value)
```

**Key insight**: `stp x29, x30, [sp, #-32]!` pushes BOTH `x29` (frame pointer) and `x30` (return address — LR) onto the stack. A buffer overflow that overflows past these will overwrite both. After `ldp x29, x30, [sp], #16`, `x30` holds attacker-controlled value. `ret` then jumps there.

So