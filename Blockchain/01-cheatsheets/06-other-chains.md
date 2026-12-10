# Other chains — Solana, Move (Sui / Aptos), Bitcoin, Cairo

> **What is going on.** The question is always the same as on Ethereum — *what state exists, who may change it, what can I
> send* — but each chain stores state and checks authority differently, so the classic mistakes differ. This page is the
> minimum to orient yourself; it is thinner than the EVM sheets and entirely from memory (no toolchain for any of these chains
> is installed here). Use the listed references for syntax.

## 1. Solana

**Model.** Programs are stateless code; all data lives in **accounts** that the *transaction* passes in. A program receives a
list of accounts and must itself verify each one: who **owns** it, whether it **signed**, whether it is the **type** and the
**address** expected. Almost every bug is a missing verification.

| Concept | Meaning |
|---|---|
| Account | `lamports`, `data`, `owner` (the program allowed to modify the data), `is_signer`, `is_writable` |
| Program-derived address (PDA) | address derived from seeds + program id, no private key; the program "signs" for it |
| CPI | cross-program invocation (a program calling another) |
| Anchor | the common framework: `#[derive(Accounts)]` structs declare the checks; 8-byte discriminator prefixes each account type |
| SPL Token | the token program; token accounts hold `mint`, `owner`, `amount` |

| Bug class | Recognise | Exploit |
|---|---|---|
| Missing **signer** check | authority is `AccountInfo`/`UncheckedAccount`, not `Signer`; no `is_signer` test | pass the victim's public key as authority without signing |
| Missing **owner** check | account data deserialised without checking `account.owner == program_id` | create a fake account owned by you with crafted data |
| **Type confusion** | two structs with the same layout, no discriminator (native programs, `AccountInfo` + manual `try_from_slice`) | pass an account of type A where B is expected |
| Missing **address / relation** check | no `has_one`, no `constraint = a.key() == b.field`, no seeds check | pass an unrelated vault / mint / config you control |
| **PDA** issues | user-supplied bump (non-canonical), seeds that collide across users, PDA shared between roles | derive an address the program accepts but you control the meaning of |
| **Arbitrary CPI** | the program id of the callee comes from an unchecked account | substitute your own program for the token program |
| Duplicate mutable accounts | same account passed as `from` and `to` | balance written twice / self-transfer doubling |
| Arithmetic | Rust release builds **wrap** on overflow unless `checked_*` or `overflow-checks = true` | under/overflow like Solidity < 0.8 |
| Account closing / revival | lamports drained but data not zeroed; closed account refunded in the same transaction | reuse the "closed" account |
| `init_if_needed`, re-initialisation | initialiser callable again | reset authority to yourself |
| Lamport accounting | direct `**lamports.borrow_mut()` moves without rent/ownership reasoning | drain program-owned accounts |

**CTF format.** Often the OtterSec `sol-ctf-framework`: you upload a compiled **solve program** (`.so`), the server runs one
instruction against it with the challenge accounts and prints the flag if your token balance / a state field meets the condition.
Read `server/src/main.rs` for the win condition and for which accounts you receive.

```bash
solana config set --url http://HOST:8899;  solana address;  solana balance
solana account <pubkey> --output json           # owner, lamports, raw data
anchor build;  cargo build-sbf                  # build the solve program
spl-token accounts;  spl-token balance <mint>
```

References: Neodyme Solana security workshop (`workshop.neodyme.io`), Sealevel attacks repository (`github.com/coral-xyz/sealevel-attacks`),
Anchor book, the local [Solana token audit notes](../02-reference/web3-notes/11-solana-token-audit.md).

## 2. Move (Sui and Aptos)

**Model.** Assets are typed **resources/objects** that cannot be copied or dropped unless their type allows it; authority is
usually a **capability object** (`AdminCap`) or a `&signer`. The compiler prevents reentrancy and double-spend by construction,
so bugs are in *logic and access*.

| Concept | Meaning |
|---|---|
| Abilities | `copy`, `drop`, `store`, `key` — what may be done with a value of that type |
| `public` / `public(friend|package)` / `entry` | who may call a function; `public` functions are callable by any other module |
| Capability | an object whose possession proves a right; check who can obtain or create one |
| Sui object | has a `UID`, is owned (by an address), shared, or immutable |
| Aptos resource | stored under an account address: `move_to`, `borrow_global_mut`, `exists` |

| Bug class | Recognise |
|---|---|
| Capability leak | a `public` function returns or creates the cap, or an `init`-like function is callable again |
| Missing ownership/identity check | function takes a shared object and a user-supplied id without tying them together |
| Generic type confusion | `fun swap<T>(…)` never checks that `T` is the expected coin type → pass a worthless coin you created |
| Arithmetic | `+ - *` abort on overflow, but **shifts (`<<`) do not**; division truncates; `u64` ↔ `u128` casts abort |
| Hot potato / flash loan receipt | the receipt struct can be satisfied without repaying (wrong amount/type check) |
| Witness / one-time-witness misuse | a type meant to be unique can be instantiated twice |
| Randomness / clock | predictable values, same-transaction read |

```bash
sui move build;  sui client call --package <id> --module m --function f --args …;  sui client object <id>
aptos move compile;  aptos move run --function-id 'addr::m::f' --args u64:1
```

CTF format: usually a `framework` + `framework-solve` pair — you write a `solve` Move module that is published and called once.
References: The Move Book (`move-book.com`), Sui docs (`docs.sui.io`), Aptos docs (`aptos.dev`).

## 3. Bitcoin

- State = **UTXOs**; each output carries a locking **script**, each input an unlocking script; the node runs them on a stack.
- Standard forms: P2PKH (`OP_DUP OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIG`), P2SH (hash of a script you reveal later), P2WPKH/P2TR (SegWit, Taproot).
- CTF themes: decode a raw transaction and read its script (`bitcoin-cli decoderawtransaction`, `btcdeb`); a puzzle script solvable without a key
  (`OP_ADD 5 OP_EQUAL`, hash preimage, `OP_CHECKMULTISIG` off-by-one dummy element); **ECDSA nonce reuse** across two inputs ([05 §2](05-keys-and-crypto.md#2-ecdsa-in-four-lines));
  weak keys / brain wallets ([05 §3](05-keys-and-crypto.md#3-weak-key-generation)); data hidden in `OP_RETURN` outputs; transaction malleability; WIF key formats; `wallet.dat` cracking.
- Address from a public key: `Base58Check(0x00 ‖ ripemd160(sha256(pubkey)))`; WIF private key: `Base58Check(0x80 ‖ key [‖ 0x01])`.

## 4. Cairo / Starknet

- Values are **field elements** (`felt252`, arithmetic modulo a 252-bit prime): overflow wraps around the prime, comparisons on felts are
  not ordinary integer comparisons, division is modular inverse. Bounded types (`u256`, `u128`) check overflow.
- Accounts are contracts (account abstraction): signature validation is contract code and can be wrong.
- Bug classes: missing `get_caller_address()` checks, felt arithmetic underflow in balances, storage-variable address collisions,
  L1 ↔ L2 message handlers without sender checks, uninitialised/re-callable initialisers.
- Tools: `scarb build`, `starkli call/invoke`, `sncast`, `snforge test`. Reference: `book.cairo-lang.org`, `docs.starknet.io`.

## 5. Any unfamiliar chain — same routine

1. Find the **win condition** in the challenge server/framework code.
2. Find how **authority** is expressed (signer, capability, owner field) and list every instruction that changes the state you need.
3. For each, write down which checks are *declared* and which are *missing*.
4. Find the local test tooling of that ecosystem and reproduce the challenge locally before touching the remote instance.
5. Search `<chain> <framework> common vulnerabilities` and the challenge's closest known wargame (Ethernaut-equivalents exist for Solana, Sui, Starknet).
