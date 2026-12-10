# Blockchain challenges — methodology and stuck list

> **What is going on.** The challenge gives you an account on a private chain and a target contract. "Solved" is a boolean the
> `Setup` contract computes from on-chain state. Your job is to move the state to where that boolean is true, using only
> transactions anyone could send. New to this: read [00-concepts.md](00-concepts.md) first; reading list in its
> [§8](00-concepts.md#8-resources--ordered).

Variables used in every sheet:

```bash
export RPC=http://10.10.10.10:8545  PK=0x<your private key>  SETUP=0x<setup address>
export ME=$(cast wallet address --private-key $PK)
export TARGET=$(cast call $SETUP 'TARGET()(address)' --rpc-url $RPC)       # getter name is in Setup.sol (TARGET, target, instance…)
```

In **fish**: `set -x RPC http://…` and `set -x ME (cast wallet address --private-key $PK)`.

## 1. First ten minutes

| Step | Command / action | Sheet |
|---|---|---|
| 1. Collect connection info | the launcher (`nc host port`, or a web page with `/connection_info`, `/restart`, `/flag`) gives RPC, private key, addresses | — |
| 2. Sanity | `cast chain-id --rpc-url $RPC` · `cast block-number` · `cast balance $ME --ether` | [01](01-foundry-and-cast.md) §1 |
| 3. Read the **win condition** | open `Setup.sol` → `isSolved()`; `cast call $SETUP 'isSolved()(bool)'` | — |
| 4. List the state | every state variable of the target: name, slot, who can write it | [03](03-evm-internals.md) §1 |
| 5. Dump storage | `cast storage $TARGET 0`, `1`, `2`… (private variables included) | [01](01-foundry-and-cast.md) §2 |
| 6. List entry points | every `external`/`public` function: guard (modifier / `require`), effect, external calls it makes | [02](02-solidity-vulnerabilities.md) |
| 7. Check versions | `pragma solidity` (< 0.8 → overflow), imported library versions, compiler quirks | [02](02-solidity-vulnerabilities.md) §2 |
| 8. Match a class | table in [02](02-solidity-vulnerabilities.md) §1 | — |
| 9. Exploit | few calls → `cast send`; needs a callback/atomicity → attacker contract with `forge create` or a script | [01](01-foundry-and-cast.md) §3–4, [scripts](../scripts/README.md) |
| 10. Verify, get flag | `cast call $SETUP 'isSolved()(bool)'` → ask the launcher for the flag | — |

## 2. Reading order for a contract

1. **Win condition** — which exact variable/balance must have which value?
2. **Who writes that variable?** Search every assignment to it (including via `delegatecall`, assembly `sstore`, inherited contracts, libraries).
3. **What guards each writer?** `onlyOwner`, `require(msg.sender == …)`, a password, a signature, a state flag, a time lock.
4. **Can the guard's inputs be controlled?** owner changeable? password in storage? signature replayable? flag set by another function? time/blocks under your control?
5. **External calls**: every `.call`, `.transfer`, `.send`, token transfer, `delegatecall`, interface call on an address you supply → reentrancy, callbacks, fake contracts.
6. **Arithmetic**: every `+ - * /` under 0.8 or in `unchecked`, every division before multiplication, every cast.
7. **Constructor and initialisers**: what was *not* set, what can be called again.

## 3. Symptom → idea

| You see | Think |
|---|---|
| `private` password / seed / key in storage | read the slot ([03](03-evm-internals.md) §1) |
| `tx.origin` in a check | call through your contract (or the opposite: the gate wants `msg.sender != tx.origin`) |
| ETH sent **before** the balance is updated | reentrancy |
| token/NFT with callback (`onERC721Received`, ERC-777 hooks, `safeTransfer`, flash-loan callback) | reentrancy through the callback |
| `pragma ^0.4` – `^0.7`, or `unchecked` | overflow / underflow |
| `delegatecall` to an address you influence, or to a library with its own state variables | overwrite the caller's storage (owner slot) |
| `address(this).balance` compared with `==` or used in accounting | force ETH in with `selfdestruct` |
| `block.timestamp` / `blockhash` / `block.number` / `prevrandao` as randomness | compute the same value in an attacker contract, same transaction |
| `extcodesize(msg.sender) == 0` / `isContract` check | call from your constructor |
| `require(gasleft() % N == …)` | brute-force the gas amount on a local fork |
| `ecrecover` | missing zero-address check, replay, malleable `s`, no nonce/chain id |
| `abi.encodePacked` with two dynamic arguments, hashed | collision by moving bytes between arguments |
| `initialize()` without `initializer` protection, or an implementation contract nobody initialised | take ownership |
| loop over an array users can grow / a `transfer` to a list of receivers | DoS: make one receiver revert or the loop run out of gas |
| price from `getReserves()` / `balanceOf(pool)` | manipulate with a large swap or a flash loan ([04](04-defi-and-tokens.md)) |
| only bytecode, no source | decompile, find selectors ([03](03-evm-internals.md) §5) |
| a `bytes4` / interface the target calls on *your* address | return whatever it wants: write a fake contract |
| "you have 1 token, need 1000" with a DEX in the setup | rounding, price manipulation, approval/`transferFrom` logic |

## 4. Stuck list

- Re-read `isSolved()` literally. Is it about the **target**, the **Setup**, or **your** balance? `>` or `>=`? Which token?
- Dump the first 10–20 storage slots and decode every one; compare with the source. Something set in the constructor is the hint.
- Look at the **deployment transaction** and any later ones (`cast block 1 --full`, `cast tx`, `cast receipt`): constructor arguments, a transaction that leaked a secret in calldata, an event.
- Check **inheritance**: the bug is often in a parent contract or a modified copy of an OpenZeppelin file. Diff it against the original version.
- Every function, including `receive`/`fallback` and inherited `public` ones (`renounceOwnership`, `transferOwnership`, `burn`, `multicall`, `permit`).
- Compiler version quirks: search `solidity <version> known bugs` (ABI coder v2, storage write of dirty bytes, `abi.encodePacked`…).
- Try it on a **local fork** (`anvil --fork-url $RPC`) with `console.log` and traces (`cast run <txhash>`, `forge test -vvvv`).
- Unknown function reverts → `cast call` it with a trace; decode the revert selector with `cast 4byte`.
- Can you deploy a contract? (the given key is funded; if not, look for a faucet function or a way to make the target pay.)
- The instance resets: scripts must be re-runnable from zero; keep every step in a file, not in shell history.
- Search the idea, not the challenge: `solidity <pattern> exploit`, `ethernaut <closest level> solution`, Solodit for the code pattern.

## 5. Tools on this box (checked 2026-12-10)

Installed: `node` 26, Python 3 with `pycryptodome` (keccak) → [scripts/evmtool.py](../scripts/evmtool.py) works with no other dependency.
**Not installed:** Foundry (`forge`, `cast`, `anvil`, `chisel`), `solc`, `web3.py`, `eth-account`, `slither`, `hardhat`, `ethers`.
Without Foundry or web3.py you cannot send a transaction comfortably — install at least Foundry before a CTF with a blockchain category.
