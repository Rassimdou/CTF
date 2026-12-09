# Pwn Foundations — Assembly + ELF + GDB + pwntools + Mitigations

> Everything you need to read other pwn cheatsheets. Assembly basics, calling conventions, ELF layout, GOT/PLT mechanics, mitigation glossary, GDB workflow, pwntools idioms.
> **Beginner path**: read top-to-bottom once. Refer back as needed.

---

## 0. The pwn workflow (top-down)

Every pwn challenge follows the same arc:

```
1. file ./chal              → identify arch + format
2. checksec ./chal          → identify mitigations
3. strings + nm + objdump   → find interesting symbols
4. Open in Ghidra/IDA       → decompile, find the bug
5. gdb ./chal               → confirm the bug (crash it)
6. Build pwntools exploit   → automate
7. Test locally with libc   → verify
8. Switch to remote         → win
```

---

## 1. Assembly — x86_64 essentials

### 1.1 Registers (you must memorize these)

```
64-bit | 32-bit | 16-bit | 8-bit | Purpose
-------+--------+--------+-------+----------------
rax    | eax    | ax     | al    | accumulator / syscall # / return value
rbx    | ebx    | bx     | bl    | callee-saved general purpose
rcx    | ecx    | cx     | cl    | counter / 4th arg
rdx    | edx    | dx     | dl    | data / 3rd arg / syscall arg 3
rsi    | esi    | si     | sil   | source / 2nd arg
rdi    | edi    | di     | dil   | destination / 1st arg
rbp    | ebp    | bp     | bpl   | base pointer (saved across calls)
rsp    | esp    | sp     | spl   | stack pointer (top of stack)
r8-r15 | r8d-r15d | r8w-r15w | r8b-r15b | extra (r8/r9 = 5th/6th args; r10 = syscall arg 4)
rip    | eip    | -      | -     | instruction pointer (PC)
rflags | eflags | -      | -     | status flags (ZF, CF, SF, OF, PF, etc.)
```

### 1.2 Common instructions

```nasm
mov    rax, rbx          ; rax = rbx
mov    rax, [rbx]        ; rax = *rbx (load)
mov    [rbx], rax        ; *rbx = rax (store)
lea    rax, [rbx+8]      ; rax = &rbx[8] (address arithmetic, no memory access)
xor    rax, rax          ; rax = 0 (smaller than mov rax, 0)
add/sub rax, rbx
mul/div rbx              ; rax = rax * rbx (or /)
inc/dec rax              ; ++/--
cmp    rax, rbx          ; sets flags from rax - rbx
test   rax, rax          ; sets flags from rax AND rax (test if zero)
jmp    label             ; unconditional jump
je/jz  label             ; jump if equal / zero
jne/jnz label
jg/jl  label             ; jump if greater/less (signed)
ja/jb  label             ; jump if above/below (unsigned)
call   func              ; push rip, jmp func
ret                       ; pop rip
push   rax               ; rsp -= 8; *rsp = rax
pop    rax               ; rax = *rsp; rsp += 8
syscall                   ; invoke syscall (rax = #)
int 0x80                  ; 32-bit syscall (works in 64-bit too)
```

### 1.3 Memory operands

```
[rax]            ; *rax
[rax + 8]        ; *(rax + 8)
[rax + rbx]
[rax + rbx*2]
[rax + rbx*8 + 0x10]   ; *((char*)rax + rbx*8 + 0x10)
qword ptr [rax]  ; explicit 8-byte access
dword ptr [rax]  ; 4-byte
word  ptr [rax]  ; 2-byte
byte  ptr [rax]  ; 1-byte
```

### 1.4 Stack frame anatomy

```
  push rbp           ; save caller's frame pointer
  mov  rbp, rsp      ; new frame begins here
  sub  rsp, 0x40     ; allocate 0x40 bytes of locals
  ...                ; function body
  leave              ; rsp = rbp ; pop rbp
  ret                ; pop rip
```

`leave` = `mov rsp, rbp; pop rbp`. Equivalent to function epilogue.

### 1.5 64-bit calling convention (System V AMD64)

```
Args (in order):  rdi, rsi, rdx, rcx, r8, r9, then stack
Return:           rax (or rax + rdx for 128-bit)
Caller-saved:     rax, rcx, rdx, rsi, rdi, r8-r11
Callee-saved:     rbx, rbp, r12-r15
Stack alignment:  16-byte (RSP+8 at function entry → RSP at first ret)
```

**Syscall convention** (slightly different):
```
nr:    rax
args:  rdi, rsi, rdx, r10 (NOT rcx — syscall clobbers rcx), r8, r9
return: rax
clobbers: rcx, r11
```

### 1.6 32-bit cdecl

```
Args:    all on stack, right-to-left
Return:  eax
Stack cleanup: caller (after `call`, caller does `add esp, N`)
Callee-saved: ebx, esi, edi, ebp
```

### 1.7 Common gadgets

```
pop rdi; ret              ; set 1st arg
pop rsi; ret              ; set 2nd arg
pop rdx; ret              ; set 3rd arg
pop rax; ret              ; set syscall #
syscall; ret              ; do syscall
ret                        ; alignment (16-byte)
leave; ret                 ; stack pivot
xchg eax, esp; ret         ; stack pivot
mov rdi, rax; ret          ; transfer rax to rdi
mov [rdi], rsi; ret        ; write-what-where
mov rax, [rdi]; ret        ; arbitrary read
```

---

## 2. ELF format

### 2.1 Structure overview

```
+------------------+
| ELF Header       |  ← magic 7f 45 4c 46 ; arch ; entry point
+------------------+
| Program Headers  |  ← describes segments for runtime (LOAD, DYNAMIC, ...)
+------------------+
| Sections         |
| .text   (RX)     |  ← code
| .rodata (R)      |  ← read-only data (strings, constants)
| .data   (RW)     |  ← initialized globals
| .bss    (RW)     |  ← uninitialized globals (zeroed at runtime)
| .got    (RW/R)   |  ← Global Offset Table (resolved function ptrs)
| .got.plt (RW)    |  ← writable GOT (lazy resolution)
| .plt    (RX)     |  ← Procedure Linkage Table (jump stubs)
| .symtab          |  ← symbol table
| .strtab          |  ← string table
| ...              |
+------------------+
| Section Headers  |
+------------------+
```

### 2.2 What pwn cares about

- **`.text`** — code. Address of `main`, `win`, all functions.
- **`.bss`** — uninitialized globals. Writable. Common ROP scratch space.
- **`.got.plt`** (writable in partial RELRO) — overwrite to redirect lib calls.
- **`.plt`** — call stubs. `puts@plt` is the address you `call` to invoke `puts`.

### 2.3 GOT/PLT mechanics (the lazy-binding dance)

When binary calls `puts`:

```
call puts@plt            ; jump to PLT stub
  ↓
.plt:
puts@plt:
  jmp [puts@got.plt]     ; jump to address stored in GOT
```

First call:
- `puts@got.plt` initially points back to PLT resolver code.
- Resolver finds real `puts` in libc, writes the real address to `puts@got.plt`.
- Jumps to real `puts`.

Subsequent calls:
- `puts@got.plt` now holds real `puts` address.
- Jump goes directly to libc.

**Pwn relevance**:
- After at least one call to `puts`, `puts@got.plt` = real libc address of puts. Leak it → libc base.
- If you can WRITE to `puts@got.plt` (partial RELRO, no Full RELRO), you can overwrite it with `system`'s address. Next call to `puts(x)` actually calls `system(x)`.

### 2.4 ELF inspection commands

```bash
file ./chal                  # arch + dynamic/static + endianness
readelf -h ./chal            # ELF header
readelf -l ./chal            # program headers
readelf -S ./chal            # section headers
readelf -s ./chal            # symbols
readelf -d ./chal            # dynamic section (deps, RPATH)
readelf -r ./chal            # relocations (PLT/GOT entries)

objdump -d ./chal            # full disassembly
objdump -d -M intel ./chal   # Intel syntax (recommended)
objdump -d ./chal | grep -E "^[0-9a-f].*<main>:"  # main's address
objdump -d -j .plt ./chal    # PLT section only

nm ./chal                    # symbol list
nm -D ./chal                 # dynamic symbols only
nm ./chal | grep " T "       # text (code) symbols

strings ./chal               # printable strings
strings -t x ./chal          # with offsets
strings -t x ./chal | grep -i flag

ldd ./chal                   # which shared libs (and where loaded)
ldd ./chal | grep libc       # find libc

patchelf --print-interpreter ./chal
patchelf --print-needed ./chal
patchelf --set-interpreter ./ld-linux.so.2 ./chal
patchelf --replace-needed libc.so.6 ./libc.so.6 ./chal

file ./libc.so.6             # confirm arch
strings ./libc.so.6 | grep "GNU C Library"   # version
```

### 2.5 ELF structure with Python

```python
from pwn import *
elf = ELF('./chal')

elf.address                  # base (0 if PIE; fill in after leak)
elf.symbols['main']          # address of main
elf.got['puts']              # GOT entry for puts
elf.plt['puts']              # PLT stub for puts
elf.bss(0x100)               # offset into bss
elf.read(addr, n)            # read n bytes from binary
elf.search(b'/bin/sh')       # iterate matching offsets
next(elf.search(b'/bin/sh\x00'))  # first match

libc = ELF('./libc.so.6')
libc.address = leak - libc.symbols['puts']
libc.symbols['system']
next(libc.search(b'/bin/sh\x00'))
```

---

## 3. Mitigations — the wall glossary

### 3.1 ASLR (Address Space Layout Randomization)

OS-level. Randomizes stack, heap, mmap, libc on each run.
- 64-bit: ~28 bits of entropy → impractical to brute.
- 32-bit: ~16 bits → brute-feasible on fork servers.

**Bypass**: leak any address from the region → compute base.

Disable for local debugging:
```bash
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space  # root
setarch -R ./chal                                       # non-root
```

### 3.2 PIE (Position Independent Executable)

Compile flag (`-fPIE -pie`). Binary base randomized. Pre-PIE, binary loads at fixed `0x400000`.

**Bypass**: leak any code pointer (return address, function pointer).

### 3.3 NX / DEP (No-Execute / Data Execution Prevention)

Stack + heap marked non-executable. Shellcode injection SEGVs.

**Bypass**: ROP (chain existing executable instructions).

### 3.4 Stack canary / SSP (Stack-Smashing Protector)

8 bytes (64-bit) of random data between local vars and saved RBP. Function epilogue checks; abort on mismatch.
- Per-thread (TLS).
- First byte = `\x00` (prevents leak via `strcpy`-style).

**Bypass**: leak (format string, partial overwrite, brute-fork) or avoid (write past it via different path).

### 3.5 RELRO (Relocation Read-Only)

| Level | `.got` writable after init | Lazy binding |
|---|---|---|
| **No RELRO** | yes | yes |
| **Partial RELRO** | only `.got.plt` writable; `.got` read-only | yes |
| **Full RELRO** | all GOT read-only | no (resolved eagerly at start) |

**With Full RELRO, GOT-overwrite is impossible.** Use libc hooks / `__exit_funcs` / function pointers instead.

### 3.6 FORTIFY_SOURCE

`-D_FORTIFY_SOURCE=2` replaces `gets`/`strcpy`/`sprintf`/`printf` with `__*_chk` variants. Adds size checks. Blocks `%n` to writable memory.

**Bypass**: bug class still works mostly; specifically for `%n` writes, attack other primitives.

### 3.7 CET / IBT / Shadow Stack (Intel modern)

- **Shadow Stack**: hardware-protected duplicate of return addresses.
- **IBT (Indirect Branch Tracking)**: indirect branches must target `endbr64` instruction.

CTF appearance is rare. Bypass: find gadgets after `endbr64`.

### 3.8 KASLR / SMEP / SMAP / KPTI (kernel mitigations)

Covered in `kernel-pwn.md`.

### 3.9 `checksec` output

```bash
$ checksec --file=./chal
Arch:     amd64-64-little
RELRO:    Full RELRO
Stack:    Canary found
NX:       NX enabled
PIE:      PIE enabled
RUNPATH:  No RUNPATH
SYMBOLS:  93 symbols
FORTIFY:  No
Fortified:0
Fortifiable: 1
```

Each "enabled" = a wall.

---

## 4. GDB — the debugger workflow

### 4.1 Setup (use a plugin)

```bash
# Install pwndbg (recommended)
git clone https://github.com/pwndbg/pwndbg ~/.pwndbg
cd ~/.pwndbg && ./setup.sh
echo 'source ~/.pwndbg/gdbinit.py' >> ~/.gdbinit

# Or GEF
wget -O ~/.gdbinit-gef.py https://gef.blah.cat/py
echo 'source ~/.gdbinit-gef.py' >> ~/.gdbinit

# Or PEDA (legacy)
git clone https://github.com/longld/peda.git ~/peda
echo 'source ~/peda/peda.py' >> ~/.gdbinit
```

Pick ONE and stick with it. pwndbg is the modern default.

### 4.2 Essential GDB commands

```
gdb ./chal              # start
(gdb) r [args]          # run
(gdb) start             # run + break at main
(gdb) starti            # run + break at _start
(gdb) c                 # continue
(gdb) n                 # next (step over)
(gdb) s                 # step (into)
(gdb) ni / si           # instruction-level
(gdb) finish            # run until current function returns
(gdb) until <addr>      # run until address
(gdb) advance <addr>    # similar
(gdb) b *0x401234       # break at address
(gdb) b *main+42        # break at offset
(gdb) b main            # break at function
(gdb) info b            # list breakpoints
(gdb) d <n>             # delete breakpoint N
(gdb) commands <n>      # run commands when breakpoint hits
(gdb) p/x $rip          # print register in hex
(gdb) p (char*)environ  # print environ pointer
(gdb) x/20gx $rsp       # examine 20 8-byte (g) hex words at rsp
(gdb) x/s 0x401234      # examine as string
(gdb) x/i 0x401234      # examine as instruction
(gdb) x/10wx 0x401234   # 10 4-byte (w) words
(gdb) set $rip = 0x401234   # change register
(gdb) set {long}0x404000 = 0x41414141   # write memory
(gdb) info registers
(gdb) info functions
(gdb) info shared       # loaded libs + addresses
(gdb) info proc map     # process memory map
(gdb) info inferiors
(gdb) attach <pid>
(gdb) detach
(gdb) quit
```

### 4.3 Pwndbg-specific commands

```
checksec                # binary mitigations
vmmap                   # memory map (better than info proc map)
got                     # GOT entries
plt                     # PLT entries
telescope $rsp 30       # walk stack
telescope $rdi          # examine pointer chain
heap                    # walk heap (heap challenges)
bins / tcachebins / fastbins / unsortedbin
arena                   # main_arena status
vis_heap_chunks         # color-coded heap
malloc_chunk <addr>     # decode chunk
rop                     # find ROP gadgets
rop --grep "pop rdi"    # specific gadget
search "/bin/sh"        # find string in memory
search -t pointer 0x401234  # find pointer
nearpc                  # context around current rip
context                 # full status (regs, stack, code)
ctx                     # alias
hexdump <addr>          # hex dump
emu <n>                 # emulate next n instructions
patch <addr> "asm"      # patch instructions
aslr off                # disable ASLR for child
piebase                 # get PIE base after run
libcbase                # get libc base after run
errno                   # show errno
```

### 4.4 Watchpoints (catch writes)

```
(gdb) watch *(int*)0x404000   # break on write to address
(gdb) rwatch *0x404000        # break on read
(gdb) awatch *0x404000        # break on read or write
```

### 4.5 Conditional breakpoints

```
(gdb) b main if $rdi == 0xdeadbeef
(gdb) b malloc
(gdb) commands
> printf "malloc(%d) called\n", $rdi
> c
> end
```

### 4.6 GDB script mode

```bash
echo "b *main\nr\nx/10gx \$rsp\nquit" | gdb -q ./chal
```

Or:

```bash
gdb -q -x script.gdb ./chal
```

### 4.7 Pwntools integration

```python
# Local with gdb attached
io = gdb.debug('./chal', gdbscript='b *main\nc')

# Local without gdb
io = process('./chal')

# Attach gdb to running process
io = process('./chal')
gdb.attach(io, gdbscript='b *main+42\nc')

# Remote
io = remote('target.ctf.com', 31337)
```

```python
io = process('./chal')
gdb.attach(io, '''
break *0x401234
commands
  telescope $rsp 20
  c
end
continue
''')
```

### 4.8 Common debugging recipes

**Find offset of buffer overflow**:
```python
io.sendline(cyclic(200))
io.wait()
core = io.corefile
print(hex(core.fault_addr))            # crashed at this address
offset = cyclic_find(p64(core.fault_addr)[:4])
print(f'Offset: {offset}')
```

**Watch a malloc'd pointer**:
```
(gdb) b *0x401234   # right after malloc
(gdb) commands
> set $p = $rax
> watch *(long*)$p
> c
> end
```

**Find libc base after run**:
```
pwndbg> libcbase
pwndbg> p (long)__libc_start_main
pwndbg> info shared
```

**Track every malloc/free**:
```
(gdb) b malloc
(gdb) commands
> printf "malloc(%lu) -> ", $rdi
> finish
> printf "%p\n", $rax
> c
> end

(gdb) b free
(gdb) commands
> printf "free(%p)\n", $rdi
> c
> end
```

---

## 5. pwntools — the Python framework

### 5.1 Installation

```bash
pip install pwntools
# or for the latest:
pip install --upgrade git+https://github.com/Gallopsled/pwntools
```

### 5.2 The basic template

```python
#!/usr/bin/env python3
from pwn import *

# === SETUP ===
context.binary = elf = ELF('./chal')
libc = ELF('./libc.so.6')

# context.log_level = 'debug'                 # see every send/recv
context.log_level = 'info'
context.terminal = ['tmux', 'splitw', '-h']   # for gdb.attach
# context.arch = 'amd64'                       # set by context.binary

# === CONNECT ===
def conn():
    if args.REMOTE:
        return remote('target.ctf.com', 31337)
    if args.GDB:
        return gdb.debug('./chal', gdbscript='b *main\nc')
    return process('./chal')

io = conn()

# === EXPLOIT ===
# ... your payload here ...

io.interactive()
```

Run modes:
```bash
python3 exploit.py            # local
python3 exploit.py GDB        # local + gdb
python3 exploit.py REMOTE     # vs target
python3 exploit.py DEBUG      # verbose
```

### 5.3 Send/Recv idioms

```python
io.send(data)                        # send raw bytes
io.sendline(data)                    # send + newline
io.sendafter(b'prompt', data)        # wait for prompt, then send
io.sendlineafter(b'> ', b'1')        # most common pattern

io.recv(n)                           # exactly n bytes (or until close)
io.recv()                            # whatever's available
io.recvline()                        # until \n
io.recvuntil(b'>')                   # until pattern
io.recvuntil(b'>', drop=True)        # don't include pattern
io.recvline(keepends=False)
io.recvall(timeout=2)                # everything until EOF

io.clean()                           # discard buffered
io.interactive()                     # hand to user
io.close()
```

### 5.4 Packing / unpacking

```python
p8(0x41)                  # single byte
p16(0x4142)
p32(0x41424344)           # 4 bytes little-endian
p64(0xdeadbeef)           # 8 bytes little-endian
p64(0x401234, endian='big')

u8(b'A')
u16(b'AB')
u32(b'ABCD')
u64(b'ABCDEFGH')

# Common: u64 of N-byte recv padded with nulls
leak = u64(io.recv(6).ljust(8, b'\x00'))      # 6-byte address + 2 nulls
```

### 5.5 ELF helpers

```python
elf = ELF('./chal')
elf.symbols['main']
elf.symbols['win']
elf.got['puts']
elf.plt['puts']
elf.bss(0x100)                       # offset into bss
elf.read(addr, n)                    # read bytes from binary
elf.write(addr, data)                # patch (in-memory ELF only)
elf.save('./patched')                # save patched binary

# Search
next(elf.search(b'/bin/sh'))
list(elf.search(b'/bin/sh'))

# After leak, set base:
elf.address = leak - elf.symbols['some_known_func']
```

### 5.6 ROP helper

```python
rop = ROP([elf, libc])
rop.puts(elf.got['puts'])            # build: puts(puts@got)
rop.main()                            # then call main
rop.system(next(libc.search(b'/bin/sh\x00')))
# Or:
rop.raw(pop_rdi)
rop.raw(binsh_addr)
rop.raw(system)
# Or:
rop.call('open', ['/flag', 0])
rop.call('read', [3, bss, 0x100])
rop.call('write', [1, bss, 0x100])

print(rop.dump())                     # pretty-print chain
chain = rop.chain()                   # bytes
```

### 5.7 Format string helper

```python
payload = fmtstr_payload(offset, {target_addr: value})
payload = fmtstr_payload(offset, {a: x, b: y}, write_size='byte')

# With known number-already-printed:
payload = fmtstr_payload(offset, {a: x}, numbwritten=8)
```

### 5.8 Shellcode (shellcraft)

```python
context.arch = 'amd64'
shellcode = asm(shellcraft.amd64.linux.sh())          # execve /bin/sh
shellcode = asm(shellcraft.amd64.linux.cat('/flag'))  # read+print flag
shellcode = asm(shellcraft.amd64.linux.open_read_write('/flag', 1, 0x100, 1))

# Manual
shellcode = asm('''
    mov rax, 59
    mov rdi, %d
    syscall
''' % binsh)
```

### 5.9 Assembling/disassembling

```python
b = asm('mov rax, 0x1; ret')         # bytes
print(disasm(b))                       # back to asm

# For specific arch:
context.arch = 'arm'
asm('mov r0, #1')

# Big-endian MIPS:
context.arch = 'mips'
context.endian = 'big'
```

### 5.10 Logging

```python
log.info('Started exploit')
log.success(f'libc @ {hex(libc.address)}')
log.warning('Possibly wrong offset')
log.error('Crashed too early')        # raises
log.failure('Leak failed')             # 'failure' status
log.progress('Brute-forcing...')      # progress spinner
```

### 5.11 Encoders (alphanumeric / ASCII-only shellcode)

```python
shellcode = asm(shellcraft.amd64.linux.sh())
ascii_sc = encoders.alphanumeric.amd64(shellcode)
```

### 5.12 Cyclic patterns

```python
print(cyclic(200))                    # De Bruijn sequence
print(cyclic_find(b'laaa'))           # find offset of pattern
```

### 5.13 Misc utilities

```python
hexdump(data)
hex(0xdeadbeef)
bits = bin(0xff)
gdb.attach(io)
pause()                               # wait for keypress
```

---

## 6. Useful one-liners

### 6.1 Identify libc from leak

```bash
# Online libc-database (libc.rip)
curl -X POST 'https://libc.rip/api/find' \
  -H 'Content-Type: application/json' \
  -d '{"symbols":{"puts":"7f...abc", "read":"7f...def"}}'

# Local
git clone https://github.com/niklasb/libc-database
cd libc-database && ./get debian ubuntu
./find printf 7f...
./dump <id> system __libc_start_main __free_hook
```

### 6.2 Patch binary for given libc

```bash
pip install pwninit
pwninit --bin ./chal --libc ./libc.so.6
# Outputs ./chal_patched with --set-interpreter and --replace-needed
```

### 6.3 Find gadgets

```bash
ROPgadget --binary ./chal
ROPgadget --binary ./chal --only "pop rdi|ret"
ROPgadget --binary ./libc.so.6 --only "syscall"
ROPgadget --binary ./chal --string "/bin/sh"

ropper -f ./chal
ropper -f ./chal --search "pop rdi"

one_gadget ./libc.so.6
one_gadget ./libc.so.6 -l 1                   # less strict constraints
```

### 6.4 Run with specific libc

```bash
# Method 1: LD_PRELOAD
LD_PRELOAD=./libc.so.6 ./chal

# Method 2: Patched binary
pwninit && ./chal_patched

# Method 3: pwntools
io = process(['./chal'], env={'LD_PRELOAD':'./libc.so.6'})

# Method 4: explicit ld
./ld-linux.so.2 --library-path . ./chal
```

### 6.5 Disable ASLR system-wide

```bash
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space
# Restore:
echo 2 | sudo tee /proc/sys/kernel/randomize_va_space
```

Per-process (no root):
```bash
setarch -R ./chal
```

### 6.6 Core dump for post-mortem

```bash
ulimit -c unlimited
./chal < crash_input
gdb ./chal core
```

In pwntools:
```python
io.sendline(cyclic(200))
io.wait()
core = io.corefile
print(hex(core.fault_addr))
print(core.registers)
```

### 6.7 Strace / ltrace

```bash
strace ./chal                  # all syscalls
strace -e openat,read,write ./chal
strace -f -e trace=all ./chal  # follow forks

ltrace ./chal                   # library calls
ltrace -f -e malloc+free ./chal
```

---

## 7. Common debugging tactics

### 7.1 "My exploit works locally but not remote"

- Different libc → use `pwninit` to patch local binary.
- ASLR offset differs by a constant → recheck libc base computation.
- Pinned input encoding → check `\n` handling.
- Timing → add `time.sleep(0.5)` between sends, or use `recvuntil` to synchronize.

### 7.2 "Crash without info"

```python
context.log_level = 'debug'        # see every byte sent/received
io.corefile                         # auto-collect core after crash
```

### 7.3 "Where am I in the binary?"

```
(gdb) bt                            # backtrace
(gdb) info frame
(gdb) disas $rip-50,$rip+50         # disasm around current
(gdb) nearpc 30                     # pwndbg
```

### 7.4 "What does this struct look like?"

```
(gdb) ptype struct foo
(gdb) p *(struct foo*)0x404000
```

If no debug symbols, ghidra/IDA's "structs" feature.

### 7.5 Set environment variables (controlled offsets)

```python
io = process('./chal', env={
    'X': 'a' * 100,                # influence stack layout
    'LC_ALL': 'C',
    'TZ': 'UTC',
})
```

CTF: env vars affect ASLR offsets. Trim them for stable testing.

---

## 8. Common gotchas

- **Always `context.binary = elf`** before anything else. Sets arch/endian automatically.
- **Always test with the exact libc the remote uses.** Use `pwninit`.
- **`io.send` vs `io.sendline`** — sendline adds `\n`. Be consistent with target's input parser.
- **`io.recvuntil(b'>')`** to synchronize — never assume timing.
- **64-bit `p64(addr).ljust(8, b'\x00')`** for leak unpacking.
- **`asm('...')` requires `context.arch` set** — or use `asm('...', arch='amd64')`.
- **PIE base != main address** — `main` is at offset within binary. After leak, set `elf.address = ...`.
- **Stack alignment**: 64-bit, often need extra `ret` gadget before calling system/libc.
- **`/bin/sh` in libc** — `next(libc.search(b'/bin/sh\x00'))` after libc leaked.
- **ASLR random per process** — if testing local, restart between attempts (`io.close(); io = conn()`).
- **`gdb.attach()` non-blocking** — sometimes you need `pause()` to wait for gdb to connect.
- **`gdb.debug()` blocks** until you continue in gdb.
- **Don't forget `--no-pie`** if you're compiling test binaries: `gcc -no-pie -fno-stack-protector -z execstack`.
- **For static binaries**: gadgets are abundant in the binary itself; you may not need libc.
- **For C++ binaries**: name mangling — `nm | c++filt` to demangle.

---

## 9. Sources / further reading

- **pwn.college** — start here. Free, browser-based, structured.
- **Nightmare** (guyinatuxedo.github.io) — free book.
- **LiveOverflow YouTube** — visual.
- **ROPemporium** — ROP-focused practice ladder.
- **picoCTF** — beginner CTF with pwn track.
- **OverTheWire Bandit/Behemoth/Utumno** — free, structured.
- **pwntools docs** — docs.pwntools.com.
- **pwndbg wiki** — pwndbg.re.
- **The Shellcoder's Handbook** — classic book.
- **Hacking: The Art of Exploitation** (Jon Erickson) — gentle intro.
- **Phrack** archives — pwn research from 90s–now.

---

**Print this. Drill the §3 mitigation table + §4 GDB commands + §5 pwntools template until you can write a working exploit skeleton in 60 seconds. This is the foundation. Every other pwn cheatsheet assumes these.**
