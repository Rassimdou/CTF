# Blockchain (smart-contract challenges)

**Never solved one? Open [00-START-HERE.md](00-START-HERE.md).** It explains the idea in ten lines, gives the loop to repeat in every challenge, and walks 24 real write-ups in a fixed order.

| Folder | What is in it |
|---|---|
| [00-START-HERE.md](00-START-HERE.md) | the learning path |
| [01-cheatsheets/](01-cheatsheets/00-concepts.md) | concepts primer + methodology + six topic sheets (table below) |
| [03-writeups/INDEX.md](03-writeups/INDEX.md) | **79 published write-ups indexed by idea** (17 groups): HackTheBox official, Ethernaut, Damn Vulnerable DeFi, Capture the Ether — plus a several-hundred-challenge collection by vulnerability class. Origins and licences: [SOURCES.md](03-writeups/SOURCES.md) |
| [04-payloads/](04-payloads/README.md) | 16 attacker-contract files (one per class), command recipes per class, raw bytes (bytecode, selectors, calldata layouts, constants) |
| [scripts/](scripts/README.md) | `htb_chain.py` (instance handler → variables), `chain.py` (call / send / deploy with plain Python), `evmtool.py` (offline calculator + ABI encoder), Foundry / web3.py / ethers templates |
| [02-reference/](02-reference/web3-notes/00-START-HERE.md) | audit notes, two audit playbooks, DeFiVulnLabs (about fifty vulnerable-contract + exploit pairs) |

```bash
../s -c blockchain delegatecall      # search this folder        ../s reentrancy   # search the whole repo
```

Start of every challenge: [01-cheatsheets/00-methodology.md](01-cheatsheets/00-methodology.md) — first ten minutes, reading order for a contract, symptom → idea table, stuck list.

| # | Sheet | Use it when |
|---|---|---|
| — | [Concepts and resources](01-cheatsheets/00-concepts.md) | you want to understand what the commands do; glossary; where to read more |
| 00 | [Methodology and stuck list](01-cheatsheets/00-methodology.md) | start of every challenge |
| 01 | [Foundry and cast](01-cheatsheets/01-foundry-and-cast.md) | read state, dump storage, send transactions, deploy an attacker, rehearse on a fork, dev-node RPC tricks |
| 02 | [Solidity vulnerability classes](01-cheatsheets/02-solidity-vulnerabilities.md) | recognise the bug: 28-row class table, compiler-version cheat sheet, signature flaws, reentrancy checklist |
| 03 | [EVM internals](01-cheatsheets/03-evm-internals.md) | storage slots, ABI encoding, selectors, CREATE/CREATE2 addresses, bytecode-only contracts, opcodes |
| 04 | [DeFi and tokens](01-cheatsheets/04-defi-and-tokens.md) | token standards and traps, AMM maths, flash loans, oracles, vaults, governance |
| 05 | [Keys and crypto](01-cheatsheets/05-keys-and-crypto.md) | key ↔ address, ECDSA nonce reuse, malleability, weak keys, wallet-file cracking |
| 06 | [Other chains](01-cheatsheets/06-other-chains.md) | Solana, Move (Sui/Aptos), Bitcoin, Cairo — orientation only |


## By symptom

| You see | Go to (sheet §, write-up group) |
|---|---|
| RPC URL + private key + Setup address, nothing else | 00 §1, 01 §1–2 · write-ups [A](03-writeups/INDEX.md#a-first-contact-connect-call-batch) |
| A `private` variable guards the win | 03 §1, 01 §2 · write-ups [B](03-writeups/INDEX.md#b-nothing-on-chain-is-private) |
| ETH or tokens leave before the balance is updated; any callback | 02 §4 · write-ups [H](03-writeups/INDEX.md#h-reentrancy) |
| `pragma` below 0.8, or `unchecked` | 02 §1–2 · write-ups [E](03-writeups/INDEX.md#e-integer-overflow-underflow-and-casts) |
| `delegatecall`, proxy, `initialize` | 02 §1, 03 §6 · write-ups [F](03-writeups/INDEX.md#f-delegatecall-proxies-and-upgrades) |
| `ecrecover`, signatures, two signatures with the same `r` | 02 §3, 05 §2 · write-ups [P](03-writeups/INDEX.md#p-signatures-and-keys) |
| "Random" number from block values | 02 §1, [04-payloads/contracts/Predict.sol](04-payloads/contracts/Predict.sol) · write-ups [D](03-writeups/INDEX.md#d-predictable-randomness) |
| Only bytecode | 03 §5 · write-ups [L](03-writeups/INDEX.md#l-addresses-and-bytecode) |
| A DEX, a pool, a lending contract, a flash loan function | 04 · write-ups [N](03-writeups/INDEX.md#n-dex-arithmetic) |
| A keystore file, a mnemonic with gaps, a hex blob that might be a key | 05 |
| Rust or Move sources | 06 · write-ups [Q](03-writeups/INDEX.md#q-not-the-evm) |

## Reference

| Path | What |
|---|---|
| [02-reference/web3-notes/](02-reference/web3-notes/00-START-HERE.md) | audit course notes (MIT): foundation, bug classes, grep patterns, Foundry PoCs, DEX/LP attacks, Solana token audit |
| [02-reference/skills/](02-reference/skills/web3-audit/SKILL.md) | two audit playbooks: smart-contract audit, token / rug-pull review |
| [02-reference/DeFiVulnLabs/](02-reference/DeFiVulnLabs/README.md) | one minimal vulnerable contract + Foundry exploit test per class (local only, see [SOURCES.md](03-writeups/SOURCES.md)) |

## Honest status (2026-12-10)

- **Write-ups are real and unmodified** (banner images removed). I did not solve these challenges; the one-line "what is wrong / how it is exploited" summaries in the index are mine, written from reading each write-up, and every index link and anchor was checked by script.
- **Three collections are not in git** because their authors published no licence: `03-writeups/htb-official/`, `03-writeups/multi-ctf-minaminao/`, `02-reference/DeFiVulnLabs/`. They are on this disk; [fetch.sh](03-writeups/fetch.sh) re-downloads them elsewhere (script syntax-checked, not run).
- **No blockchain toolchain is installed on this machine** (no Foundry, solc, web3.py, ethers, Solana or Move tools). Consequences:
  - the Solidity files in `04-payloads/contracts/` and the two Foundry templates were **never compiled** (brace balance only);
  - no `cast` / `forge` command in the sheets was executed;
  - `solve_web3.py` and `solve_ethers.mjs` are syntax-checked only.
- **Tested here:** `evmtool.py selftest` (EIP-1014, EIP-55, ABI-spec examples, init code run in a mini interpreter, signature round trips); `chain.py selftest` (EIP-155 reference transaction reproduced bit for bit in `r`, `s` and signing hash) and a full `chain.py` run against a fake JSON-RPC server; `htb_chain.py` against a fake handler in two output formats. Neither script has touched a real node or a real HackTheBox instance.
- Checked with a local keccak: every selector, topic, proxy slot and well-known address quoted in `04-payloads/raw-payloads.md` and in the sheets; hashcat wallet mode numbers.
- Thinnest page: 06 (other chains). Compiler-version boundaries in 02 §2 are from memory.
