# Blockchain write-ups — 79 challenges indexed by idea

Every row links to a **complete published write-up stored in this folder** (challenge source, reasoning, solve script). The two
right-hand columns are a one-line reminder of the bug and of the exploit, so you can find "the challenge that looked like this one".

New to this: follow [00-START-HERE.md](../00-START-HERE.md), which walks the first twelve in order.

| Group | Idea | Write-ups |
|---|---|---|
| A | [First contact: connect, call, batch](#a-first-contact-connect-call-batch) | 5 |
| B | [Nothing on chain is private](#b-nothing-on-chain-is-private) | 8 |
| C | [Entry points and ownership mistakes](#c-entry-points-and-ownership-mistakes) | 5 |
| D | [Predictable randomness](#d-predictable-randomness) | 4 |
| E | [Integer overflow, underflow and casts](#e-integer-overflow-underflow-and-casts) | 6 |
| F | [delegatecall, proxies and upgrades](#f-delegatecall-proxies-and-upgrades) | 6 |
| G | [Forced ether and denial of service](#g-forced-ether-and-denial-of-service) | 4 |
| H | [Reentrancy](#h-reentrancy) | 4 |
| I | [Trusting a contract you supply](#i-trusting-a-contract-you-supply) | 4 |
| J | [Gates: gas, code size, bit tricks](#j-gates-gas-code-size-bit-tricks) | 2 |
| K | [Token and NFT logic](#k-token-and-nft-logic) | 5 |
| L | [Addresses and bytecode](#l-addresses-and-bytecode) | 4 |
| M | [Writing to arbitrary storage](#m-writing-to-arbitrary-storage) | 4 |
| N | [DEX arithmetic](#n-dex-arithmetic) | 6 |
| O | [Flash loans, snapshots and governance](#o-flash-loans-snapshots-and-governance) | 5 |
| P | [Signatures and keys](#p-signatures-and-keys) | 4 |
| Q | [Not the EVM](#q-not-the-evm) | 3 |

More, not indexed row by row: [multi-ctf-minaminao/README.md](multi-ctf-minaminao/README.md) lists several hundred challenges from
about forty CTFs (Paradigm, SekaiCTF, DiceCTF, corCTF, SECCON, Balsn, …) **grouped by vulnerability class**, each with a solve
in `multi-ctf-minaminao/src/`. Use it when a class below is not enough: open its section for the class, pick a challenge, read the solve.

## A. First contact: connect, call, batch

The "bug" is only that you have never talked to a chain before. Learn the launcher, `cast call`, `cast send`, and that several calls can be packed into one transaction by a tiny contract. Background: [concepts §1–2](../01-cheatsheets/00-concepts.md#1-the-pieces), [cast sheet](../01-cheatsheets/01-foundry-and-cast.md).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 1 | [Recruitment](htb-official/business-ctf-2024/Recruitment%20%5BVery%20Easy%5D/README.md) | HTB Business 2024 · very easy | One function with a list of `require`s: even timestamp, `tx.origin == msg.sender`, magic number, `block.number < 20`, `gasleft() <= 50000`, a string equal to `BOOM`. | Read each condition, send one `cast send` from your own key with the right arguments and `--gas-limit` low enough; retry until the timestamp is even. |
| 2 | [Hello Ethernaut](ethernaut/juancito/README.md#00---hello-ethernaut) | Ethernaut 00 | Nothing is broken: follow the contract's own hints (`info()`, `info1()`, …) to a password stored in a public variable. | Call the getters, then `authenticate(password)`. |
| 3 | [Deploy / Call me / Choose a nickname](capture-the-ether/juancito/README.md#warmup) | Capture the Ether · warmup | Three exercises: deploy, call a function, call another contract with a `bytes32` argument. | `cast send`; encode the nickname with `cast format-bytes32-string`. |
| 4 | [Russian Roulette](htb-official/cyber-apocalypse-2024/Russian%20Roulette%20%5BVery%20Easy%5D/README.md) | HTB Cyber Apocalypse 2024 · very easy | `pullTrigger()` pays out the whole balance (`selfdestruct(msg.sender)`) when `uint256(blockhash(block.number - 1)) % 10 == 7`. | The outcome changes every block and losing costs nothing: call `pullTrigger()` in a loop until the Setup reports solved. |
| 5 | [Eldorion](htb-official/cyber-apocalypse-2025/Eldorion%20%5BVery%20Easy%5D/README.md) | HTB Cyber Apocalypse 2025 · very easy | The boss has 300 health, a hit is capped at 100, and health resets whenever a new block (timestamp) is seen. | Three hits must land in the same block → deploy a contract whose single function calls `attack(100)` three times. |

## B. Nothing on chain is private

`private` only hides a variable from other contracts. Storage slots, constructor arguments, past transactions, events and even the compiler metadata are public. Background: [concepts §3](../01-cheatsheets/00-concepts.md#3-storage), [EVM internals §1](../01-cheatsheets/03-evm-internals.md#1-storage-layout).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 6 | [Vault](ethernaut/juancito/README.md#08---vault) | Ethernaut 08 | `bytes32 private password` guards `unlock()`. | `cast storage $TARGET 1` → pass the value to `unlock`. |
| 7 | [Privacy](ethernaut/juancito/README.md#12---privacy) | Ethernaut 12 | Key is `bytes16(data[2])` of a private array, behind packed small variables. | Work out the layout (slot 5), read it, keep the **first** 16 bytes. |
| 8 | [Enlistment](htb-official/business-ctf-2025/Enlistment/README.md) | HTB Business 2025 · very easy | A private key-like value in storage and a proof hash the contract recomputes. | Read the private slot, compute the same `keccak256` off-chain, submit it. |
| 9 | [CryoPod](htb-official/university-ctf-2024/%5BVery%20Easy%5D%20CryoPod/README.md) | HTB University 2024 · very easy | Users "store secrets" by calling a function; each call emits an event and is a public transaction. | `cast logs --from-block 0 --address $TARGET`, decode the data, find the flag string. |
| 10 | [ForgottenArtifact](htb-official/university-ctf-2024/%5BEasy%5D%20ForgottenArtifact/README.md) | HTB University 2024 · easy | A struct is written with assembly at slot `keccak256(block.number, block.timestamp, msg.sender)` of the deployment transaction. | Fetch the deployment block and sender with `cast block` / `cast tx`, recompute the hash, call `discover(hash)`. |
| 11 | [MetaVault](htb-official/business-ctf-2024/MetaVault%20%5BEasy%5D/README.md) | HTB Business 2024 · easy | The secret is not in storage: it was left in the **source comments**, and the bytecode's CBOR metadata tail points (IPFS hash) at the metadata JSON that embeds the full source. | Decode the metadata tail of `cast code`, fetch the JSON from an IPFS gateway, read the secret, call the emergency function. |
| 12 | [Guess the secret number](capture-the-ether/juancito/README.md#guess-the-secret-number) | Capture the Ether · lotteries | Only the hash of a `uint8` answer is stored. | 256 candidates: brute-force the preimage off-chain. |
| 13 | [Guess the random number](capture-the-ether/juancito/README.md#guess-the-random-number) | Capture the Ether · lotteries | The "random" answer is computed at deployment and kept in storage. | Read slot 0. |

## C. Entry points and ownership mistakes

Before looking for clever bugs, list every function that can change the owner. Background: [vulnerabilities §1](../01-cheatsheets/02-solidity-vulnerabilities.md#1-class-table).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 14 | [Fallback](ethernaut/juancito/README.md#01---fallback) | Ethernaut 01 | `receive()` makes the sender owner if they have any contribution. | `contribute()` 1 wei, send 1 wei with empty calldata, `withdraw()`. |
| 15 | [Fallout](ethernaut/juancito/README.md#02---fallout) | Ethernaut 02 | Old-style constructor misspelled (`Fal1out`) → it is an ordinary public function. | Call it. |
| 16 | [Assume ownership](capture-the-ether/juancito/README.md#assume-ownership) | Capture the Ether · misc | Same typo-constructor bug. | Call the misnamed function, then `authenticate()`. |
| 17 | [Telephone](ethernaut/juancito/README.md#04---telephone) | Ethernaut 04 | `if (tx.origin != msg.sender) owner = _owner`. | Call `changeOwner` through any contract. |
| 18 | [Delegation](ethernaut/juancito/README.md#06---delegation) | Ethernaut 06 | `fallback` does `delegate.delegatecall(msg.data)`; the delegate has `pwn()` that sets `owner` (same slot). | `cast send $TARGET 'pwn()'` — the selector is forwarded and runs on the caller's storage. |

## D. Predictable randomness

Every value a contract can read (`blockhash`, `block.timestamp`, `block.number`) is also readable by an attacker contract in the same transaction. Background: [vulnerabilities §1](../01-cheatsheets/02-solidity-vulnerabilities.md#1-class-table), template `Predict` in [Attack.sol](../04-payloads/contracts/Predict.sol).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 19 | [Coinflip](ethernaut/juancito/README.md#03---coinflip) | Ethernaut 03 | Side = `blockhash(block.number - 1) / FACTOR`. | Attacker contract computes the same value and calls `flip(guess)`; one call per block, ten times. |
| 20 | [Guess the new number](capture-the-ether/juancito/README.md#guess-the-new-number) | Capture the Ether · lotteries | Answer = hash of previous blockhash and `now`, computed at guess time. | Compute it in a contract in the same transaction; forward the ETH prize back. |
| 21 | [Predict the future](capture-the-ether/juancito/README.md#predict-the-future) | Capture the Ether · lotteries | You lock a guess 0–9 first; the answer is derived from a later block. | Lock any digit, then call `settle()` through a contract that reverts unless the current block's answer equals your digit; repeat each block. |
| 22 | [Predict the block hash](capture-the-ether/juancito/README.md#predict-the-block-hash) | Capture the Ether · lotteries | Answer = `blockhash(n)`, but `blockhash` returns 0 for blocks older than 256. | Guess `0x00…00`, wait 257 blocks, settle. |

## E. Integer overflow, underflow and casts

Before 0.8 arithmetic wraps silently; in every version a cast to a smaller or differently signed type truncates, and Yul/assembly is never checked. Background: [concepts §4](../01-cheatsheets/00-concepts.md#4-lifecycle-facts-that-create-bugs), [version table](../01-cheatsheets/02-solidity-vulnerabilities.md#2-version-cheat-sheet).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 23 | [Token](ethernaut/juancito/README.md#05---token) | Ethernaut 05 | `require(balances[msg.sender] - _value >= 0)` on `uint` (0.6). | `transfer(other, 21)` with 20 tokens → balance wraps to 2^256 − 1. |
| 24 | [Token sale](capture-the-ether/juancito/README.md#token-sale) | Capture the Ether · math | `require(msg.value == numTokens * 1 ether)` overflows. | Choose `numTokens = 2^256 / 10^18 + 1` so the product wraps to a tiny value; sell one token back at full price. |
| 25 | [Token whale](capture-the-ether/juancito/README.md#token-whale) | Capture the Ether · math | `transferFrom` checks `from` but the internal `_transfer` debits `msg.sender`. | Approve a second account, have it `transferFrom` your tokens to a third → its own balance underflows; send the fortune back. |
| 26 | [Retirement fund](capture-the-ether/juancito/README.md#retirement-fund) | Capture the Ether · math | `withdrawn = startBalance - address(this).balance` underflows if the balance grows. | Force 1 wei in with `selfdestruct`, then `collectPenalty()`. |
| 27 | [Lucky Faucet](htb-official/cyber-apocalypse-2024/Lucky%20Faucet%20%5BEasy%5D/README.md) | HTB Cyber Apocalypse 2024 · easy | Bounds are `int64` but used as `uint64` (0.7.6): the upper-limit checks pass for negative numbers. | `setBounds(-2, -1)` → cast gives ≈ 2^64 wei per `sendRandomETH()`; call until the faucet is drained below the target. |
| 28 | [EldoriaGate](htb-official/cyber-apocalypse-2025/EldoriaGate%20%5BMedium%5D/README.md) | HTB Cyber Apocalypse 2025 · medium | The kernel is written in Yul: the contribution is stored into a `uint8`-sized role field without range checks. | Recover the 4-byte passphrase from chain data, then call `enter(passphrase)` with `msg.value = 255` so the unchecked Yul arithmetic overflows the roles bitmask into the state the Setup checks. |

## F. delegatecall, proxies and upgrades

Delegatecalled code runs on the **caller's** storage: variables are matched by slot number, not by name, and constructors never ran for the proxy. Background: [concepts §2](../01-cheatsheets/00-concepts.md#2-how-a-call-works), [EVM internals §6](../01-cheatsheets/03-evm-internals.md#6-delegatecall-in-practice).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 29 | [Preservation](ethernaut/juancito/README.md#16---preservation) | Ethernaut 16 | Library `setTime(uint)` writes its slot 0 — which in the caller is the **library address**. | Call `setFirstTime(uint160(myContract))`, then again: now *your* `setTime` runs and writes slot 2 (`owner`). |
| 30 | [Puzzle Wallet](ethernaut/juancito/README.md#24---puzzle-wallet) | Ethernaut 24 | Proxy `pendingAdmin`/`admin` share slots 0/1 with the logic's `owner`/`maxBalance`; `multicall` delegatecalls and reuses `msg.value`. | `proposeNewAdmin(me)` → I am `owner` → whitelist myself → nested `multicall(deposit, multicall(deposit))` credits one payment twice → drain → `setMaxBalance(uint160(me))` overwrites `admin`. |
| 31 | [Motorbike](ethernaut/juancito/README.md#25---motorbike) | Ethernaut 25 | The UUPS **implementation** contract itself was never initialised. | Read the implementation address from the EIP-1967 slot, call its `initialize()`, then `upgradeToAndCall(bomb, selfdestruct)`. (After Cancun the destruct only works in the deployment transaction — see the note in the write-up.) |
| 32 | [Blockout](htb-official/business-ctf-2025/Blockout/README.md) | HTB Business 2025 | A hand-written proxy ignores the success flag of its `delegatecall`; gateways are created then initialised through it. | "Undergassing": call `registerGateway` with a gas limit tuned so the inner `initialize()` runs out of gas (63/64 rule) while the outer call still finishes → uninitialised gateways break the sanity check. |
| 33 | [Stargazer](htb-official/university-ctf-2024/%5BHard%5D%20Stargazer/README.md) | HTB University 2024 · hard | Upgrade authorisation is a signed ticket; replay protection is keyed on the raw signature bytes, and a storage pointer is left uninitialised. | Take the maintainer's signature from the chain, flip `s → n − s` (malleability), get a valid ticket in your name, `upgradeToAndCall` to your own UUPS implementation and rewrite storage. |
| 34 | [Climber](damn-vulnerable-defi/bzpassersby-v3/README.md#12-climber) | Damn Vulnerable DeFi 12 | The timelock **executes the calls first** and only afterwards checks that the operation was scheduled. | One batch: set delay to 0, grant yourself PROPOSER, call back into your contract to schedule this very batch, upgrade the vault to an implementation with `sweep`. |

## G. Forced ether and denial of service

A contract cannot stop `selfdestruct` from sending it ETH, and any step that needs someone else's call to succeed can be blocked by that someone. Background: [vulnerabilities §1](../01-cheatsheets/02-solidity-vulnerabilities.md#1-class-table).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 35 | [Force](ethernaut/juancito/README.md#07---force) | Ethernaut 07 | Target has no payable function; goal: give it a balance. | Deploy a contract with ETH that `selfdestruct(target)`s. |
| 36 | [King](ethernaut/juancito/README.md#09---king) | Ethernaut 09 | New king must first refund the old king with `transfer`. | Become king from a contract without `receive` → the refund always reverts, nobody can dethrone you. |
| 37 | [Denial](ethernaut/juancito/README.md#20---denial) | Ethernaut 20 | `partner.call{value:…}("")` forwards all gas before paying the owner. | Partner contract burns all gas in `receive` (infinite loop / `invalid`) → the owner's `withdraw` always runs out of gas. |
| 38 | [Unstoppable](damn-vulnerable-defi/bzpassersby-v3/README.md#1-unstoppable) | Damn Vulnerable DeFi 1 | Flash-loan vault asserts its internal accounting equals `balanceOf(vault)`. | Transfer one token directly to the vault → the invariant is false forever, loans stop. |

## H. Reentrancy

The target hands control to you (ETH transfer or callback) before it finished updating its own state. Background: [reentrancy checklist](../01-cheatsheets/02-solidity-vulnerabilities.md#4-reentrancy-checklist), templates [Reenter.sol](../04-payloads/contracts/Reenter.sol), [NftReenter.sol](../04-payloads/contracts/NftReenter.sol).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 39 | [Re-entrancy](ethernaut/juancito/README.md#10---re-entrancy) | Ethernaut 10 | `withdraw` does `msg.sender.call{value: amount}` and only then `balances[msg.sender] -= amount`. | Donate from a contract, `withdraw`, and in `receive()` withdraw again while the target still has funds. |
| 40 | [Token bank](capture-the-ether/juancito/README.md#token-bank) | Capture the Ether · misc | ERC-223 token calls `tokenFallback` on the receiver during `transfer`, before the bank reduces the balance. | Move your tokens to a contract, deposit, withdraw; re-enter `withdraw` from `tokenFallback`. |
| 41 | [Spectral](htb-official/business-ctf-2025/Spectral/README.md) | HTB Business 2025 | No checks-effects-interactions, and the only guard is `require(msg.sender == tx.origin)` — which an EOA carrying delegated code (EIP-7702, Pectra) satisfies. | Sign a 7702 authorisation pointing your EOA at an exploit contract, then re-enter `requestPowerDelivery` from the `deliverEnergy` callback until capacity drops below the fail-safe. |
| 42 | [Side entrance](damn-vulnerable-defi/bzpassersby-v3/README.md#4-side-entrance) | Damn Vulnerable DeFi 4 | Repayment is checked only by `balance >= before`; the pool also has `deposit()`. | Inside the flash-loan callback `deposit` the borrowed ETH (loan looks repaid, and you are credited), then `withdraw`. |

## I. Trusting a contract you supply

When the target calls an interface on an address you control, you decide every answer — including a different answer on the second call. Template: [TwoFaced.sol](../04-payloads/contracts/TwoFaced.sol).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 43 | [Elevator](ethernaut/juancito/README.md#11---elevator) | Ethernaut 11 | `isLastFloor()` is called twice on `msg.sender` and expected to be consistent. | Return `false` then `true`. |
| 44 | [Shop](ethernaut/juancito/README.md#21---shop) | Ethernaut 21 | `price()` is `view` and called twice, with `isSold` flipped in between. | Return 100 while `shop.isSold()` is false, 0 afterwards. |
| 45 | [DEX Two](ethernaut/juancito/README.md#23---dex-two) | Ethernaut 23 | `swap` never checks that the tokens are the two official ones. | Mint a worthless token, send 100 to the DEX, swap 100 of it for all of token1; repeat for token2. |
| 46 | [DoubleEntryPoint](ethernaut/juancito/README.md#26---doubleentrypoint) | Ethernaut 26 | A legacy token forwards `transfer` to the new token, so the vault's "cannot sweep the underlying" check is bypassed through the old address. The task is defensive: write the detection bot. | Register a Forta bot that raises an alert when `delegateTransfer` is called with `origSender == vault`. |

## J. Gates: gas, code size, bit tricks

Puzzle-style guards that test whether you understand call context and type conversions. Background: [EVM internals §4](../01-cheatsheets/03-evm-internals.md#4-gas-and-low-level-call-facts), templates [FromConstructor.sol](../04-payloads/contracts/FromConstructor.sol), [GasBrute.sol](../04-payloads/contracts/GasBrute.sol).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 47 | [Gatekeeper One](ethernaut/juancito/README.md#13---gatekeeper-one) | Ethernaut 13 | `msg.sender != tx.origin`, `gasleft() % 8191 == 0`, and three casts of an 8-byte key tied to `tx.origin`. | Call via a contract; key = `bytes8(uint64(uint160(tx.origin))) & 0xFFFFFFFF0000FFFF`; brute-force the forwarded gas in a loop. |
| 48 | [Gatekeeper Two](ethernaut/juancito/README.md#14---gatekeeper-two) | Ethernaut 14 | `extcodesize(caller) == 0` and `keccak(msg.sender) ^ key == max`. | Do the call from a **constructor**; key = `~uint64(bytes8(keccak256(address(this))))`. |

## K. Token and NFT logic

Custom token code is where allowance, approval and transfer rules go wrong. Background: [token traps](../01-cheatsheets/04-defi-and-tokens.md#1-token-standards-and-their-traps).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 49 | [Naught Coin](ethernaut/juancito/README.md#15---naught-coin) | Ethernaut 15 | Time lock is on `transfer` only. | `approve` yourself (or a helper) and move the tokens with `transferFrom`. |
| 50 | [FrontierMarketplace](htb-official/university-ctf-2024/%5BMedium%5D%20FrontierMArketplace/README.md) | HTB University 2024 · medium | Custom ERC-721 does not clear the per-token approval when ownership changes. | Buy an NFT, approve a second address you control, refund/sell it back, then pull it again with the stale approval → you hold both the NFT and the money. |
| 51 | [Free rider](damn-vulnerable-defi/bzpassersby-v3/README.md#10-free-rider) | Damn Vulnerable DeFi 10 | `buyMany` checks `msg.value` against the price of **each** NFT separately, and pays the *new* owner. | Flash-swap 15 WETH, buy all six NFTs for the price of one (and get paid for them), deliver to the buyer, repay. |
| 52 | [Truster](damn-vulnerable-defi/bzpassersby-v3/README.md#3-truster) | Damn Vulnerable DeFi 3 | Flash-loan function performs an arbitrary `target.call(data)` as the pool. | Borrow 0, with `target = token`, `data = approve(me, all)`; afterwards `transferFrom` the pool's balance. |
| 53 | [Naive receiver](damn-vulnerable-defi/bzpassersby-v3/README.md#2-naive-receiver) | Damn Vulnerable DeFi 2 | Anyone can start a flash loan **on behalf of** a receiver that pays a 1 ETH fee each time. | Trigger ten loans for the victim (in one transaction via a contract). |

## L. Addresses and bytecode

Addresses are computable in advance and contracts can be written without a compiler. Background: [EVM internals §3](../01-cheatsheets/03-evm-internals.md#3-addresses), [§5](../01-cheatsheets/03-evm-internals.md#5-bytecode-without-source), tool [evmtool.py](../scripts/evmtool.py).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 54 | [Recovery](ethernaut/juancito/README.md#17---recovery) | Ethernaut 17 | A token contract was created by a factory and its address "lost". | Address = `CREATE(factory, nonce 1)`; compute it, call its `destroy(me)`. |
| 55 | [MagicNumber](ethernaut/juancito/README.md#18---magicnumber) | Ethernaut 18 | Solver must be a contract of at most 10 bytes that returns 42. | Hand-write runtime `602a60005260206000f3` and a 12-byte init code; deploy with `cast send --create`. |
| 56 | [Fuzzy identity](capture-the-ether/juancito/README.md#fuzzy-identity) | Capture the Ether · accounts | Caller must be a contract whose `name()` is `smarx` and whose **address contains `badc0de`**. | Brute-force deployer keys (or CREATE2 salts) until the resulting contract address contains the pattern. |
| 57 | [Wallet mining](damn-vulnerable-defi/bzpassersby-v3/README.md#13-wallet-mining) | Damn Vulnerable DeFi 13 | Tokens were sent to an address where a Safe *will* be deployed; the factory and master copy do not exist yet on this chain. | Replay the original deployment transactions to recreate the factory at the same address, deploy wallets until the nonce produces the funded address; separately take over the uninitialised UUPS authoriser. |

## M. Writing to arbitrary storage

Dynamic arrays and storage pointers can be turned into a write-anything primitive on old compilers. Background: [EVM internals §1](../01-cheatsheets/03-evm-internals.md#1-storage-layout), `evmtool.py array-index`.

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 58 | [AlienCodex](ethernaut/juancito/README.md#19---aliencodex) | Ethernaut 19 | `retract()` underflows the array length (0.5) → the array spans all 2^256 slots. | `makeContact`, `retract`, then `revise(2^256 − keccak256(1), bytes32(me))` overwrites slot 0 (`owner`). |
| 59 | [Mapping](capture-the-ether/juancito/README.md#mapping) | Capture the Ether · math | User-controlled array growth with unchecked index. | Same index arithmetic to hit the `isComplete` slot. |
| 60 | [Donation](capture-the-ether/juancito/README.md#donation) | Capture the Ether · math | Uninitialised `struct` storage pointer (0.4) aliases slots 0 and 1; the price uses a wrong unit. | Call `donate(uint(me))` with the tiny required value → slot 1 (`owner`) becomes your address. |
| 61 | [Fifty years](capture-the-ether/juancito/README.md#fifty-years) | Capture the Ether · math | Combination of the two above plus a timestamp overflow. | Overflow the unlock time to 0, corrupt the queue head, withdraw everything. |

## N. DEX arithmetic

A pool's price is a ratio of two balances; integer division, rounding direction and anything that moves tokens outside a swap all shift it. Background: [AMM arithmetic](../01-cheatsheets/04-defi-and-tokens.md#2-amm-uniswap-v2-style-arithmetic).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 62 | [DEX](ethernaut/juancito/README.md#22---dex) | Ethernaut 22 | Price = `amount * balanceTo / balanceFrom` with integer division, no invariant. | Swap all of token1 → token2 → token1 … each round you get more; the sixth swap drains one side. |
| 63 | [Brokenswap](htb-official/business-ctf-2024/Brokenswap%20%5BMedium%5D/README.md) | HTB Business 2024 · medium | `_moveAmountToFeesPool(token, amount)` was meant to be internal but is `public`. | Swap a little WETH for HTB, call the function to remove almost all HTB from the pool (your HTB is now scarce and priceless), swap back and take the WETH. |
| 64 | [HeliosDEX](htb-official/cyber-apocalypse-2025/HeliosDEX%20%5BEasy%5D/README.md) | HTB Cyber Apocalypse 2025 · easy | Each token pair uses a different OpenZeppelin `Math.Rounding` mode; one of them rounds **up** in the user's favour. | Repeat dust-sized swaps to accumulate rounding gains, then use the one-shot refund to convert the pile back into ETH. |
| 65 | [Puppet](damn-vulnerable-defi/bzpassersby-v3/README.md#8-puppet) | Damn Vulnerable DeFi 8 | Lending pool prices collateral from a Uniswap v1 pool's spot balances. | Dump your tokens into the tiny pool (price collapses), borrow everything for almost no collateral. |
| 66 | [Puppet v2](damn-vulnerable-defi/bzpassersby-v3/README.md#9-puppet-v2) | Damn Vulnerable DeFi 9 | Same with Uniswap v2 reserves. | Swap tokens → WETH to crash the quote, wrap ETH, borrow all. |
| 67 | [Puppet v3](damn-vulnerable-defi/bzpassersby-v3/README.md#14-puppet-v3) | Damn Vulnerable DeFi 14 | A 10-minute TWAP on a shallow Uniswap v3 pool. | Swap, then let time pass inside the allowed window so the average follows the manipulated price. |

## O. Flash loans, snapshots and governance

Borrowed money counts as yours for one transaction — long enough to take a snapshot, win a vote or move a price. Background: [flash loans](../01-cheatsheets/04-defi-and-tokens.md#3-flash-loans), [governance](../01-cheatsheets/04-defi-and-tokens.md#5-governance-timelocks-multisigs-upgrades), template [FlashBorrowers.sol](../04-payloads/contracts/FlashBorrowers.sol).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 68 | [The rewarder](damn-vulnerable-defi/bzpassersby-v3/README.md#5-the-rewarder) | Damn Vulnerable DeFi 5 | Rewards are distributed by the deposit balance at the instant a new round starts. | Wait for the round boundary, flash-loan, deposit (triggers the snapshot), withdraw, repay, keep the rewards. |
| 69 | [Selfie](damn-vulnerable-defi/bzpassersby-v3/README.md#6-selfie) | Damn Vulnerable DeFi 6 | Governance voting power = token snapshot, and the pool lends those same tokens. | Flash-loan, snapshot, queue `emergencyExit(me)`, repay; execute after the delay. |
| 70 | [Caldrin's Day Away](htb-official/cyber-apocalypse-ctf-2026/Caldrin%27s%20Day%20Away/README.md) | HTB Cyber Apocalypse 2026 | A share vault recounts its holdings through an approved order that reads the **live** market value of an asset. | Deposit a little, flash-loan a lot, push the market so the recount overstates the vault, redeem your shares against the inflated total, repay. |
| 71 | [Backdoor](damn-vulnerable-defi/bzpassersby-v3/README.md#11-backdoor) | Damn Vulnerable DeFi 11 | Safe wallets are created through a registry callback; `setup()` accepts an arbitrary `delegatecall` module. | Create the wallets yourself for each beneficiary with a setup payload that approves your contract for the tokens they are about to receive. |
| 72 | [ABI smuggling](damn-vulnerable-defi/bzpassersby-v3/README.md#15-abi-smuggling) | Damn Vulnerable DeFi 15 | Permission check reads the selector at a **fixed calldata offset**, while the real call is decoded through the ABI offset pointer. | Hand-craft calldata: put an allowed selector at the checked position and point the bytes offset to a second blob calling `sweepFunds`. |

## P. Signatures and keys

Either the contract checks a signature badly, or the key itself can be recovered. Background: [signature flaws](../01-cheatsheets/02-solidity-vulnerabilities.md#3-signatures-ecrecover), [keys and crypto](../01-cheatsheets/05-keys-and-crypto.md).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 73 | [NotADemocraticElection](htb-official/business-ctf-2024/NotADemocraticElection%20%5BEasy%5D/README.md) | HTB Business 2024 · easy | Voter identity = `abi.encodePacked(name, surname)`; a rich voter is registered as ("Satoshi", "Nakamoto"). | Register as ("Satosh", "iNakamoto") — same packed bytes — and vote with the other identity's weight. |
| 74 | [Compromised](damn-vulnerable-defi/bzpassersby-v3/README.md#7-compromised) | Damn Vulnerable DeFi 7 | A server response leaks two hex blobs: hex → base64 → two oracle reporters' private keys. | Post a price of ~0 from both, buy an NFT, post a huge price, sell it back to the exchange, restore the price. |
| 75 | [Public Key](capture-the-ether/juancito/README.md#public-key) | Capture the Ether · accounts | Asked for the owner's public key, given only the address. | Take any transaction the owner signed, recover the key from `(r, s, v)` and the signing hash. |
| 76 | [Account Takeover](capture-the-ether/juancito/README.md#account-takeover) | Capture the Ether · accounts | The owner signed two transactions with the **same nonce `k`** (same `r`). | `evmtool.py nonce-reuse r s1 z1 s2 z2` → private key → authenticate as the owner. |

## Q. Not the EVM

Same routine on another platform: find the win condition, then the missing check. Background: [other chains](../01-cheatsheets/06-other-chains.md).

| # | Challenge | From | What is wrong | How it is exploited |
|---|---|---|---|---|
| 77 | [Recovery](htb-official/cyber-apocalypse-2024/Recovery%20%5BEasy%5D/README.md) | HTB Cyber Apocalypse 2024 · easy | An Electrum **seed phrase** is found on a compromised host; funds sit on a Bitcoin regtest network. | Restore the wallet from the seed in Electrum pointed at the challenge server, send the coins to the given address. |
| 78 | [Second Stamp](htb-official/cyber-apocalypse-ctf-2026/Second%20Stamp/README.md) | HTB Cyber Apocalypse 2026 · Sui Move | After a package upgrade the **old version stays callable** and operates on the same shared objects with outdated accounting. | Mix calls to stale and current package versions to refresh accounting inconsistently and drain the buffers below the win thresholds. |
| 79 | [The Far Orchard](htb-official/cyber-apocalypse-ctf-2026/The%20Far%20Orchard/README.md) | HTB Cyber Apocalypse 2026 · zero-knowledge | A Halo2 circuit multiplies a secret by a base point the prover supplies, without constraining it to be the real generator. | Pick a fake base `B' = sk⁻¹ · pk_target` so your own secret reproduces each leaf's public key; forge all eight membership proofs with fresh nullifiers. |
