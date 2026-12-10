# Solidity vulnerability classes — recognise, then exploit

> **What is going on.** A contract is a state machine guarded by `require` statements. Every class below is one way a guard
> fails: it is missing, it trusts something you control, it is checked at the wrong moment, or the arithmetic behind it wraps.
> Find the state the win condition needs, then ask which class lets you write it. Background:
> [00-concepts.md §2–4](00-concepts.md#2-how-a-call-works).

Attack-contract templates for the classes marked ★, one file per class: [04-payloads/contracts/](../04-payloads/README.md).

## 1. Class table

| Class | Recognise | Exploit in one line |
|---|---|---|
| **Missing / wrong access control** | state-changing function without a modifier; `public` where `internal` was meant; constructor misspelled (old Solidity: function named like the contract but with a typo); `init`/`initialize` callable by anyone or twice | call it |
| **Secrets in storage** | `private` password, key, seed, "random" number | `cast storage`, pass it as the argument |
| **`tx.origin` auth** | `require(tx.origin == owner)` | make the owner call your contract (phishing), or in CTF: gate `tx.origin != msg.sender` → call via a contract |
| **Reentrancy ★** | external call / ETH transfer **before** the state update; no `nonReentrant` | callback (`receive`) calls `withdraw` again while the balance is still credited |
| **Cross-function / read-only reentrancy** | function A makes the call, function B (not guarded, or a `view` used by another protocol) reads the stale state | re-enter through B instead of A |
| **Callback reentrancy** | `safeTransferFrom`/`_safeMint` (ERC-721/1155 `onReceived`), ERC-777 `tokensReceived`, flash-loan callbacks, any call to an address you supply | same, through the hook |
| **Integer overflow / underflow** | `pragma < 0.8.0` without SafeMath; `unchecked {}`; assembly | `balance - amount` with amount > balance → 2^256 − x; `a + b` wraps to small |
| **Truncating cast** | `uint8(x)`, `uint128(x)`, `int256(uint)`, `uint160` ↔ `address` | choose x so the truncated value passes the check while the full value is used elsewhere |
| **Precision / rounding** | division before multiplication; `amount * rate / 1e18` with small amounts | amounts that round to 0 cost / round up reward; repeat |
| **`delegatecall` to controlled or mismatched code ★** | `addr.delegatecall(msg.data)`; library contract with its own state variables; `fallback` that delegatecalls | your code (or the library's `setX`) writes slot N of the *caller* → overwrite `owner` |
| **Uninitialised proxy / implementation** | `initialize()` never called on the implementation; missing `initializer`; `_disableInitializers` absent | call `initialize` → become owner → `upgradeToAndCall` → `selfdestruct`/drain |
| **Storage collision (proxy)** | proxy keeps variables in slot 0/1 and the implementation also uses slot 0/1 | write the implementation's variable = write the proxy's admin |
| **Forced ETH ★** | `require(address(this).balance == x)`, accounting from `address(this).balance` | `selfdestruct(payable(target))` from a contract holding ETH (works even when `receive` reverts) |
| **Weak randomness ★** | `keccak256(block.timestamp, blockhash(block.number-1), msg.sender…)`, `block.prevrandao`, `blockhash` of a future/too-old block (returns 0 after 256 blocks) | attacker contract computes the same expression and calls in the same transaction |
| **`isContract` / `extcodesize` gate** | `require(msg.sender.code.length == 0)` or `tx.origin == msg.sender` variants | call from the **constructor** of your contract (code size is 0 until it returns) |
| **Gas gates** | `gasleft() % 8191 == 0`, low-level call with fixed gas, `transfer`/`send` (2300 gas) | brute-force `{gas: N}` on a fork; receiver with expensive `receive` breaks `transfer` |
| **Unchecked return value** | `addr.call(...)` / `send` / non-standard ERC-20 `transfer` result ignored | make the call fail silently: state says "paid", nothing moved |
| **Denial of service** | loop that pays a list; "king" pattern that refunds the previous winner with `transfer`; unbounded array | become a receiver that reverts → nobody can ever advance |
| **Signature flaws** | `ecrecover` | see §3 |
| **Hash collision** | `keccak256(abi.encodePacked(a, b))` with two dynamic types | `("ab","c")` and `("a","bc")` hash the same |
| **Front-running / commit without reveal** | answer or secret submitted in clear; `approve` then use | read it from calldata of a pending/past transaction |
| **Arbitrary external call** | `target.call(data)` with both from the user; `multicall` with `delegatecall`; "execute" helpers | make the contract call `token.transfer(you, …)` or `approve` as itself; reuse `msg.value` across a multicall loop |
| **Arbitrary storage write** | dynamic array `length--` underflow (< 0.6), assembly `sstore(slot, v)` with user slot, struct storage pointer uninitialised (< 0.5) | index = `targetSlot − keccak(arraySlot)` (mod 2^256) → write `owner` |
| **Logic / state-machine** | steps can be done out of order, twice, with zero, with self as counterparty, after expiry | — the "business logic" class: enumerate preconditions and break each |
| **Fake contract / interface trust** | target calls `IToken(userSupplied).balanceOf()`, `price()`, `isAllowed()` on an address you pass | deploy a contract that answers what is needed (and can answer differently on the second call) |
| **Inheritance / override mistakes** | missing `super.` call, shadowed variable (< 0.6), modifier without `_;` path, wrong `virtual` order | the guard you see is not the one that runs |
| **Self-destruct / code change** | `CREATE2`-deployed contract that can `selfdestruct` and be redeployed with different code (pre-Cancun semantics) | same address, new logic (metamorphic); after Cancun `selfdestruct` only deletes code in the creation transaction |
| **Timestamp / block dependence** | deadlines, vesting, `block.number` windows | on dev nodes move time (`evm_increaseTime`); otherwise find the arithmetic slip around the deadline |

## 2. Version cheat sheet

| Compiler | Remember |
|---|---|
| < 0.4.22 | constructor = function with the contract's name (typo → public function) |
| < 0.5.0 | uninitialised storage pointers; `var`; `suicide`; functions default to `public` |
| < 0.6.0 | array `.length` writable; state-variable shadowing allowed |
| < 0.8.0 | **no overflow checks**; `now`; `address(this).balance` idioms; `abi.encodePacked` quirks |
| ≥ 0.8.0 | checked arithmetic (panic `0x11`), except `unchecked` and assembly; casts still truncate |
| ≥ 0.8.20 | default EVM version emits `PUSH0` → may not run on old chains |
| ≥ 0.8.24 | transient storage (`tstore`/`tload`): cleared at the end of the **transaction**, not of the call → stale values between calls in one tx |
| Cancun (EIP-6780) | `selfdestruct` no longer deletes code/storage unless in the same tx as creation; it still **sends the ETH** |

Panic codes: `0x01` assert · `0x11` overflow · `0x12` division by zero · `0x21` bad enum · `0x32` array out of bounds · `0x41` out of memory.
Revert selectors: `0x08c379a0` = `Error(string)` · `0x4e487b71` = `Panic(uint256)` · anything else = custom error → `cast 4byte`.

## 3. Signatures (`ecrecover`)

| Flaw | Exploit |
|---|---|
| Result not compared with `address(0)` and the expected signer is unset (zero) | any invalid signature (`v = 0`) returns `address(0)` → authorised |
| No nonce / no "used" mapping | replay the same signature again |
| Used-mapping keyed by the **signature bytes** (not the hash) | malleability: `(r, s, v)` → `(r, n − s, v ^ 1)` is a second valid signature for the same message (`n` = secp256k1 order) |
| No `chainId` / contract address in the signed data | replay on another chain or another instance of the contract |
| Signed data built with `abi.encodePacked` of dynamic fields | shift bytes between fields: same hash, different meaning |
| Signature valid for a *different function's* message shape | cross-function replay |
| `v` not restricted to 27/28, `s` not in the low half | malleability again (OpenZeppelin `ECDSA` < 4.7.3 also accepted compact 64-byte forms) |
| Signer's key derivable: reused `k` in two signatures (same `r`), weak key, key in storage/source | recover the key → [05](05-keys-and-crypto.md) |
| `isValidSignature` (ERC-1271) on a contract you supply | your contract says "valid" |
| Permit front-run / phantom permit (`permit` on a token without it falls into `fallback`) | no revert = treated as approved |

## 4. Reentrancy checklist

1. Who receives control? ETH `call{value:}` → `receive()` · `safeTransfer*`/`_safeMint` → `onERC721Received`/`onERC1155Received` · ERC-777/ERC-1363 hooks · flash-loan `onFlashLoan`/`executeOperation` · any interface call on your address · Uniswap-style `swap` callbacks.
2. What is stale at that moment? balance not yet reduced, share supply not yet updated, a flag not yet set, a price computed from half-updated reserves.
3. What can you call with that stale state? the same function (classic), another function of the same contract (cross-function), another contract that *reads* it (read-only).
4. Stop condition in your callback (`if (address(target).balance >= amount)`), otherwise the whole transaction reverts.
5. `transfer`/`send` forward only 2300 gas → no reentrancy through them (but they make DoS possible).

## 5. Grep before reading

```bash
rg -n 'delegatecall|selfdestruct|tx\.origin|ecrecover|abi\.encodePacked|unchecked|assembly|\.call\{|\.call\(|blockhash|block\.(timestamp|number|prevrandao|difficulty)|gasleft|extcodesize|\.code\.length|initialize|onlyOwner|transferFrom|_safeMint|safeTransferFrom' src/
rg -n '^\s*pragma|^\s*(contract|library|interface) |function [a-zA-Z0-9_]+\(' src/       # skeleton: versions, contracts, every function
rg -n 'function .*(external|public)' src/ | rg -v 'view|pure'                              # every state-changing entry point
```

`slither .` (when installed) prints most of §1 automatically: read the high/medium findings, then `slither . --print human-summary,function-summary`.

More depth: [bug classes](../02-reference/web3-notes/02-bug-classes.md) · [grep arsenal](../02-reference/web3-notes/03-grep-arsenal.md) ·
[web3-audit skill](../02-reference/skills/web3-audit/SKILL.md).
