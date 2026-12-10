# Blockchain — concepts first (read this once, before the command sheets)

Goal: after this page you can read a challenge contract and say *what state exists, who may change it, and what I can send*.
Coming from web: a smart contract is a **public API whose source and database are both readable by everyone**, where every
request is signed by an account and costs a fee. Most CTF bugs are **authorisation and state-machine bugs** — the same family
as IDOR and business logic — plus a few that only exist because of how the EVM works.

## 1. The pieces

| Word | What it is | Web analogy |
|---|---|---|
| **Chain / node / RPC** | the shared database; a node exposes a JSON-RPC HTTP endpoint (`http://IP:PORT/rpc`) you read from and send transactions to | the backend + its API |
| **Account (EOA)** | a key pair. The **private key** signs; the **address** (20 bytes, `0x…`) is derived from the public key | a user with a password |
| **Contract** | an account with **code** and **storage** and no private key. Created by a transaction, lives at an address | a deployed service |
| **Transaction** | a signed message: `from`, `to`, `value` (ETH sent), `data` (which function + arguments), `nonce`, gas settings | an authenticated POST |
| **Call (`eth_call`)** | run a function locally on the node, read the result, change nothing, free | a GET |
| **Wei / ether** | 1 ether = 10^18 wei. All amounts on chain are integers in wei | cents |
| **Gas** | every operation costs gas; the sender pays `gas used × gas price`. A transaction that runs out of gas reverts | request budget / timeout |
| **Block** | a batch of transactions with a number, timestamp and hash. Miner/validator chooses order and some fields | — |
| **Revert** | execution aborted: every state change of that transaction (or sub-call) is undone | a rolled-back DB transaction |
| **ABI** | the list of functions and argument types of a contract; also the binary encoding of calls | OpenAPI spec + wire format |
| **Event / log** | data a contract emits for off-chain readers; stored in the receipt, not readable by contracts | an audit log |

**Nothing on chain is secret.** `private` in Solidity only means "other contracts cannot read it"; anyone can read any storage
slot through the RPC, and all past transactions with their arguments. Passwords, seeds, "hidden" numbers → just read them.

## 2. How a call works

```
you ──tx: to=C, data=0xa9059cbb…──▶ contract C ──CALL──▶ contract D ──CALL──▶ your contract (callback!)
       msg.sender = you              msg.sender = C        msg.sender = D
       tx.origin  = you              tx.origin  = you      tx.origin  = you
```

- `data` = 4-byte **selector** (first 4 bytes of `keccak256("transfer(address,uint256)")`) + arguments padded to 32 bytes each.
- `msg.sender` = whoever called *this* contract directly. `tx.origin` = the EOA that signed the transaction. Checking `tx.origin`
  for authorisation is a bug; checking `msg.sender == tx.origin` is the "no contracts allowed" gate.
- `msg.value` = ETH sent with the call. Only `payable` functions accept it.
- No matching function → the **`fallback()`** runs; plain ETH with empty data → **`receive()`**. These are *code that runs when
  a contract receives a call or money* — the hook that makes reentrancy possible.
- Calls between contracts are **synchronous**: when C sends ETH to your contract, your code runs *in the middle of C's function*.

| Call type | Whose storage is changed | `msg.sender` seen by the callee | Use |
|---|---|---|---|
| `call` | the **callee's** | the caller contract | normal |
| `delegatecall` | the **caller's** (callee's code runs on the caller's storage, balance, address) | unchanged (original sender) | proxies, libraries — and storage-collision bugs |
| `staticcall` | none (reverts on write) | the caller contract | `view` functions |

## 3. Storage

A contract's state is 2^256 slots of 32 bytes. Solidity assigns state variables to slots **in declaration order** starting at 0;
small variables declared next to each other **share** a slot (packed from the low-order end).

| Type | Where the data is |
|---|---|
| `uint256`, `bytes32`, `address`, `bool`… | slot `p` (packed if they fit) |
| `mapping(K => V)` at slot `p` | value for key `k` at `keccak256(pad32(k) ‖ pad32(p))` |
| dynamic array at slot `p` | length in `p`, element `i` at `keccak256(pad32(p)) + i` |
| `string` / `bytes` ≤ 31 bytes | in slot `p` itself (data left-aligned, last byte = length × 2) |
| `string` / `bytes` longer | `p` holds length × 2 + 1, data at `keccak256(pad32(p))` |
| `constant` / `immutable` | **not in storage**: baked into the bytecode |

Consequences used in challenges: read "private" variables by slot · a `delegatecall` target writes to slot numbers, not names, so a
library with a different layout overwrites the caller's variables · writing to an array at a huge index (old compilers / assembly)
can reach any slot because indices wrap around 2^256.

## 4. Lifecycle facts that create bugs

- **Constructor** code runs once, at deployment, and is *not* part of the deployed code. While it runs, the contract's address has
  **no code yet** (`extcodesize == 0`) → "is the caller a contract?" checks fail for calls made from a constructor.
- A contract's address is deterministic: `CREATE` → from deployer address + deployer nonce; `CREATE2` → from deployer + salt + init code.
  You can know (and fund) an address before anything is deployed there.
- A contract **cannot refuse ETH** sent by `selfdestruct(target)` or set as a block reward recipient → logic relying on
  `address(this).balance == something` can be broken from outside.
- **Integers**: Solidity < 0.8 wraps silently on overflow/underflow; ≥ 0.8 reverts, except inside `unchecked { }` and in assembly.
  Division truncates towards zero. Casting to a smaller type truncates silently in every version.
- **Block values** (`block.timestamp`, `block.number`, `blockhash`, `block.prevrandao`) are known to any contract in the same
  transaction → "randomness" built from them can be computed by an attacker contract just before calling.
- **Proxies**: a small contract holding the storage `delegatecall`s into an implementation contract holding the code. Forgetting to
  initialise either side, or layouts that disagree, are the classic bugs.
- **Mempool**: pending transactions are public before they are mined; others can copy or outbid them (front-running). Rare in CTF
  instances (you are alone on the chain) but common in write-ups.

## 5. What a CTF challenge looks like

You usually get: an RPC URL, **your private key** (funded), the address of a `Setup` contract, and source files.
`Setup` deploys the target and exposes `isSolved()` returning a bool — read it to learn the win condition
(*"target balance is 0"*, *"owner is the player"*, *"this flag variable is true"*). You solve it by sending transactions,
often from a small **attacker contract** you write and deploy, then ask the challenge server for the flag.

The work is: **read the win condition → find which function could change that state → find why the check guarding it can be
passed or skipped → send the transactions.**

## 6. DeFi in five lines (for the harder challenges)

- **ERC-20** = a contract holding a `mapping(address => uint256) balances`; `approve` lets someone else `transferFrom` your tokens.
- **AMM / DEX pool** (Uniswap v2 style): holds reserves `x` and `y`, enforces `x · y = k`; the *price* is just the ratio of the
  reserves → a big swap moves the price.
- **Flash loan**: borrow any amount with no collateral, as long as it is returned in the same transaction → "the attacker is rich
  for one transaction".
- **Oracle**: where a protocol reads a price. If it reads a pool's current ratio, a flash-loan-sized swap controls it.
- **Vault / lending**: deposit asset, receive shares; share price = assets ÷ shares → rounding and donation tricks.

## 7. Glossary

**EVM** the virtual machine executing contract bytecode · **Solidity / Vyper** source languages · **bytecode / opcode** compiled form ·
**selector** 4-byte function id · **calldata** the input bytes of a call · **keccak256** Ethereum's hash (not NIST SHA-3) ·
**nonce** per-account transaction counter · **EOA** externally owned account · **fallback / receive** default entry points ·
**reentrancy** calling back into a contract before its first call finished · **CEI** checks-effects-interactions, the safe ordering ·
**modifier** reusable guard on a function (`onlyOwner`) · **proxy / implementation** upgradeable pair linked by `delegatecall` ·
**EIP / ERC** numbered standards (ERC-20 tokens, ERC-721 NFTs, EIP-712 typed signatures, EIP-1967 proxy slots) ·
**anvil / hardhat node** local test chains · **fork** local chain that copies the state of a remote one · **PoC** a Foundry test or script that performs the exploit.

## 8. Resources — ordered

**Read first (understanding)**

| Resource | Why |
|---|---|
| ethereum.org developer docs — <https://ethereum.org/en/developers/docs/> | accounts, transactions, gas, EVM: short official explanations |
| Solidity docs, *Introduction to Smart Contracts* and *Layout of State Variables in Storage* — <https://docs.soliditylang.org/> | the language, and the storage rules of §3 |
| Solidity by Example — <https://solidity-by-example.org/> | one small runnable contract per feature, plus a *Hacks* section: one page per vulnerability with the exploit |
| evm.codes — <https://www.evm.codes/> | every opcode with stack effects and gas, and an online playground |
| Cyfrin Updraft (free courses) — <https://updraft.cyfrin.io/> | Solidity, Foundry and security from zero |

**Open while working (reference)**

| Resource | Why |
|---|---|
| Foundry book — <https://book.getfoundry.sh/> | `forge`, `cast`, `anvil` and cheatcodes |
| SWC registry — <https://swcregistry.io/> | numbered list of weakness classes with examples |
| DeFiVulnLabs — <https://github.com/SunWeb3Sec/DeFiVulnLabs> | one Foundry test per bug class: copy the pattern |
| DeFiHackLabs — <https://github.com/SunWeb3Sec/DeFiHackLabs> | real hacks reproduced as Foundry PoCs |
| not-so-smart-contracts — <https://github.com/crytic/not-so-smart-contracts> | minimal vulnerable examples |
| 4byte directory — <https://www.4byte.directory/> · openchain — <https://openchain.xyz/signatures> | selector → function signature |
| Dedaub decompiler — <https://app.dedaub.com/decompile> | bytecode → readable pseudo-code when no source is given |
| OpenZeppelin contracts docs — <https://docs.openzeppelin.com/contracts/> | what the standard token/proxy/access code does |
| Solodit — <https://solodit.cyfrin.io/> | searchable audit findings: type a pattern, see how it was exploited |

**Practice**

| Resource | Why |
|---|---|
| Ethernaut — <https://ethernaut.openzeppelin.com/> | the canonical wargame; most CTF challenges are a variation of one of its levels |
| Damn Vulnerable DeFi — <https://www.damnvulnerabledefi.xyz/> | flash loans, oracles, governance, proxies |
| Capture the Ether — <https://capturetheether.com/> | old-compiler classics: overflow, weak randomness, storage tricks |
| Paradigm CTF archives — <https://github.com/paradigmxyz/paradigm-ctf-2023> | hard, realistic |

Local copies with more depth: [bug classes](../02-reference/web3-notes/02-bug-classes.md) ·
[grep patterns](../02-reference/web3-notes/03-grep-arsenal.md) · [Foundry PoC notes](../02-reference/web3-notes/04-poc-and-foundry.md).
