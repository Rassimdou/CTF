# EVM internals — storage, calldata, addresses, bytecode

> **What is going on.** Solidity is a convenience layer; the chain only knows 32-byte storage slots, raw calldata bytes and
> opcodes. Challenges at this level hide the answer one layer below the source: a variable you must locate by slot number, a
> call you must encode by hand, an address you must predict, or a contract given only as bytecode. Background:
> [00-concepts.md §3–4](00-concepts.md#3-storage).

Offline calculator for everything on this page: [scripts/evmtool.py](../scripts/evmtool.py) (`selector`, `slot-map`, `slot-array`, `create`, `create2`, `addr`, …).
Constants marked ✔ were recomputed locally with keccak.

## 1. Storage layout

```solidity
contract T {
    bool    public locked;        // slot 0, byte 0        ┐
    address public owner;         // slot 0, bytes 1..20   ┘ packed (1 + 20 ≤ 32)
    uint256 public id;            // slot 1
    uint8   a; uint16 b;          // slot 2 (packed)
    bytes32 private password;     // slot 3
    mapping(address => uint) bal; // slot 4  (the slot itself stays empty)
    uint[]  list;                 // slot 5  = length; data from keccak(5)
    string  name;                 // slot 6  (short: inline)
    struct U { address who; uint amt; } U[] users;   // slot 7; element i occupies 2 slots from keccak(7) + 2*i
    uint256 constant X = 1; address immutable Y;     // no slot: in the bytecode
}
```

- Packing goes right-to-left: the **first** variable sits in the **lowest-order** bytes (the right end of the hex you read).
- Inheritance: parent variables come first, in linearisation order (`contract C is A, B` → A's, then B's, then C's).
- `forge inspect <Contract> storage-layout` prints the truth; do it instead of counting when the source compiles.

| Locate | Formula | Command |
|---|---|---|
| `mapping` at slot `p`, key `k` | `keccak256(pad32(k) ‖ pad32(p))` | `cast index address $K p` · `evmtool.py slot-map $K p` |
| nested `m[k1][k2]` | `keccak256(pad32(k2) ‖ keccak256(pad32(k1) ‖ pad32(p)))` | apply twice |
| mapping with `string`/`bytes` key | `keccak256(key_bytes ‖ pad32(p))` (key not padded) | — |
| dynamic array at `p`, element `i` (size `n` slots each) | `keccak256(pad32(p)) + i·n` | `evmtool.py slot-array p i` |
| long `string`/`bytes` at `p` | data from `keccak256(pad32(p))`, length = (slot value − 1) / 2 | — |
| struct in a mapping | base = mapping formula, field `j` at base + j | — |

Known values ✔: `keccak256(pad32(0))` = `0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563` ·
`keccak256(pad32(1))` = `0xb10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6`.

**Arbitrary write through an array** (length underflow on < 0.6, or assembly): element `i` lives at `keccak(p) + i` and slot numbers
wrap at 2^256, so to hit slot `t` use `i = t − keccak(p) mod 2^256` (`evmtool.py array-index p t`).

**Proxy slots (EIP-1967)** ✔ — read them with `cast storage`:

| Slot | Holds |
|---|---|
| `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` | implementation address |
| `0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103` | admin |
| `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50` | beacon |

## 2. Calldata and ABI encoding

```
0xa9059cbb                                                           selector = keccak256("transfer(address,uint256)")[:4]
  000000000000000000000000aabbccddeeff00112233445566778899aabbccdd   arg 0: address, left-padded to 32 bytes
  0000000000000000000000000000000000000000000000000de0b6b3a7640000   arg 1: uint256 (1 ether)
```

- Static types (`uintN`, `address`, `bool`, `bytesN`) take one 32-byte word in place. `bytesN` and strings are **right**-padded, numbers and addresses **left**-padded.
- Dynamic types (`bytes`, `string`, `T[]`) put an **offset** in the head (counted from the start of the arguments), and at that offset: length word, then data.
- The signature string has no spaces and no names; `uint` = `uint256`; structs are tuples `(address,uint256)`.
- The decoder does not check that offsets are canonical → you can hand-craft calldata where a `bytes` offset points somewhere unusual (classic trick when a contract reads calldata at fixed positions with `calldataload`).
- Solidity ≥ 0.5 reverts on calldata shorter than expected; dirty high bits in an `address`/`uint8` argument revert with ABI coder v2, but are silently accepted by v1 (pragma < 0.8) → "short address" style tricks.

Selectors ✔: `transfer(address,uint256)` `a9059cbb` · `transferFrom(address,address,uint256)` `23b872dd` · `approve(address,uint256)` `095ea7b3` ·
`balanceOf(address)` `70a08231` · `totalSupply()` `18160ddd` · `allowance(address,address)` `dd62ed3e` · `owner()` `8da5cb5b` ·
`transferOwnership(address)` `f2fde38b` · `withdraw()` `3ccfd60b` · `withdraw(uint256)` `2e1a7d4d` · `deposit()` `d0e30db0` ·
`initialize()` `8129fc1c` · `upgradeTo(address)` `3659cfe6` · `upgradeToAndCall(address,bytes)` `4f1ef286` · `multicall(bytes[])` `ac9650d8` ·
`isSolved()` `64d98f6e` · `onERC721Received(address,address,uint256,bytes)` `150b7a02` · `Error(string)` `08c379a0` · `Panic(uint256)` `4e487b71`.
Event topics ✔: `Transfer(address,address,uint256)` `0xddf252ad…f523b3ef` · `Approval(address,address,uint256)` `0x8c5be1e5…c7c3b925`.

`abi.encode` pads everything to 32 bytes (unambiguous). `abi.encodePacked` uses the minimal size and no lengths → ambiguous for two adjacent dynamic values.

## 3. Addresses

| Created by | Address | Tool |
|---|---|---|
| EOA | last 20 bytes of `keccak256(public key x ‖ y)` | `evmtool.py addr <privkey>` |
| `CREATE` (`new C()`, deployment tx) | last 20 bytes of `keccak256(rlp([deployer, nonce]))` | `cast compute-address $D --nonce N` · `evmtool.py create $D N` |
| `CREATE2` (`new C{salt: s}()`) | last 20 bytes of `keccak256(0xff ‖ deployer ‖ salt ‖ keccak256(init_code))` | `cast create2` · `evmtool.py create2 $D <salt> <init_code_hex>` |

- An EOA's nonce starts at 0; a **contract's** nonce starts at 1 (its first `new` uses nonce 1).
- Test vector ✔: deployer `0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0`, nonce 0 → `0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d`.
- Uses: find a "lost" contract deployed by a known address; send ETH to an address *before* the contract exists; pass a "must be a contract I deployed" check; `init_code` = creation bytecode **plus** ABI-encoded constructor arguments.
- `keccak256("")` ✔ = `0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470` = `extcodehash` of an EOA that exists.

## 4. Gas and low-level call facts

- `addr.call{value: v, gas: g}(data)` returns `(bool ok, bytes ret)` and **does not revert** on failure; a call to an address with no code **succeeds** (returns true, empty data).
- A sub-call receives at most 63/64 of the remaining gas → the caller always keeps a little to continue after a failed sub-call.
- `transfer` / `send` forward 2300 gas: enough to emit one event, not enough to write storage or call anything.
- `try/catch` only catches failures of the external call itself, not of the code in the same frame.
- `gasleft()` gates: the value depends on compiler version and optimiser → find it by brute force on a fork: loop `target.call{gas: base + i}(…)` until success, or read the `GAS` opcode's result in a `cast run` / `forge test -vvvv` trace.
- Returning huge return data makes the *caller* pay for copying it ("return bomb") → DoS on callers that copy return data.

## 5. Bytecode without source

```bash
cast code $TARGET > code.hex
cast selectors $(cat code.hex)                 # function selectors (and argument types when resolvable)
cast disassemble $(cat code.hex) | less
cast 4byte 0x<selector>                        # signature lookup (needs internet)
python3 scripts/evmtool.py selectors-in code.hex        # offline: every PUSH4 followed by EQ
```

- Online: Dedaub (`app.dedaub.com/decompile`), `ethervm.io/decompile`; offline: `heimdall decompile`, `panoramix`.
- Dispatcher shape: `CALLDATALOAD(0) >> 224`, then a chain of `DUP1 PUSH4 <sel> EQ PUSH2 <dest> JUMPI`. Follow `<dest>` to the function body.
- Look for `SLOAD`/`SSTORE` with constant slots (state), `CALLER`/`ORIGIN` comparisons (auth), `CALLVALUE` checks (payable), `KECCAK256` on calldata (password hash compare), `SELFDESTRUCT`, `DELEGATECALL`.
- Tail of Solidity bytecode = CBOR metadata: `…64736f6c6343` + 3 version bytes + `0033` (`000814` = 0.8.20). Constructor arguments are appended **after** the creation code in the deployment transaction input.
- Creation code vs runtime code: creation code runs once and *returns* the runtime code. `cast code` shows runtime; the deployment tx input shows creation code.

**Opcodes you will meet**

| Hex | Name | Hex | Name | Hex | Name |
|---|---|---|---|---|---|
| `00` | STOP | `35` | CALLDATALOAD | `5a` | GAS |
| `10` `11` `14` `15` | LT GT EQ ISZERO | `36` | CALLDATASIZE | `5b` | JUMPDEST |
| `1b` `1c` | SHL SHR | `39` | CODECOPY | `5c` `5d` | TLOAD TSTORE |
| `20` | KECCAK256 | `3b` `3f` | EXTCODESIZE EXTCODEHASH | `5f` | PUSH0 |
| `30` | ADDRESS | `3d` `3e` | RETURNDATASIZE RETURNDATACOPY | `60`–`7f` | PUSH1–PUSH32 |
| `31` `47` | BALANCE SELFBALANCE | `40` `42` `43` `44` | BLOCKHASH TIMESTAMP NUMBER PREVRANDAO | `80`–`8f` / `90`–`9f` | DUPn / SWAPn |
| `32` `33` | ORIGIN CALLER | `51` `52` | MLOAD MSTORE | `f0` `f5` | CREATE CREATE2 |
| `34` | CALLVALUE | `54` `55` | SLOAD SSTORE | `f1` `f4` `fa` | CALL DELEGATECALL STATICCALL |
| | | `56` `57` | JUMP JUMPI | `f3` `fd` `ff` | RETURN REVERT SELFDESTRUCT |

**Hand-written bytecode** (challenges like "deploy a contract of at most 10 bytes that returns 42"):

```
runtime (10 bytes):  602a 6000 52 6020 6000 f3      PUSH1 0x2a, PUSH1 0, MSTORE, PUSH1 0x20, PUSH1 0, RETURN
creation (12 bytes): 600a 600c 6000 39 600a 6000 f3  copy 10 bytes of code from offset 12 to memory 0, return them
deploy:  cast send --create 0x600a600c600039600a6000f3602a60005260206000f3 --private-key $PK
```

Minimal proxy (EIP-1167) runtime: `363d3d373d3d3d363d73<20-byte implementation>5af43d82803e903d91602b57fd5bf3` — recognise it, then read the implementation address out of the code.

## 6. delegatecall in practice

```solidity
contract Lib   { uint a; uint b;          function setB(uint v) external { b = v; } }   // writes slot 1
contract Vault { address lib; address owner;                                              // owner is slot 1
                 fallback() external { lib.delegatecall(msg.data); } }
```

`Vault.setB(uint160(me))` runs `Lib`'s code on `Vault`'s storage → slot 1 → `owner = me`. Rules of thumb: the callee's code sees the
caller's storage, `address(this)`, balance and the original `msg.sender`/`msg.value`; `selfdestruct` in delegatecalled code destroys
the **caller**; a constructor never ran for the proxy's storage, hence `initialize()`.
