# Start here — from "never solved one" to solving easy and medium blockchain challenges

This page is the path. Everything it points to is in this folder and works offline.

## 1. The whole idea in ten lines

1. A blockchain is a shared computer. Programs on it are called **contracts**; each lives at an **address** and owns some **storage**.
2. You are an **account**: a private key, and the address derived from it. You change things by sending signed **transactions**.
3. A transaction calls one **function** of one contract, optionally with ETH attached. Contracts can call other contracts.
4. Everything is public: the code, the storage (even variables marked `private`), every past transaction.
5. A CTF challenge gives you: an **RPC URL** (how to reach the chain), a **private key** (your account, with a little ETH),
   and the address of a **Setup** contract.
6. `Setup` deployed the vulnerable contract (usually reachable as `setup.TARGET()`), and has a function **`isSolved()`**.
7. `isSolved()` is the entire goal, written as code. Typical: "the target's balance is 0", "you are the owner", "a flag variable is true".
8. So the job is always: **read `isSolved()` → find which function can make it true → find why you are not supposed to be able
   to call it that way → find the mistake in that restriction.**
9. Most easy challenges need only a few **calls** from your account. Medium ones need you to deploy a small **attacker contract**,
   because some bugs only trigger when the caller is itself a contract (it can react in the middle of a call).
10. When `isSolved()` returns true, you ask the challenge server for the flag.

The longer version, with a glossary: [01-cheatsheets/00-concepts.md](01-cheatsheets/00-concepts.md). Read it once, now. About 15 minutes.

## 2. The loop you will repeat in every challenge

```bash
cd ~/CTF/Blockchain/scripts
eval "$(./htb_chain.py HOST HANDLER_PORT --rpc-port RPC_PORT)"      # fish: … --fish | source
./chain.py info                    # connected? how much ETH do I have?
./chain.py solved                  # false
```

Then, with the challenge's `.sol` files open:

| Step | Question | Where to look |
|---|---|---|
| 1 | What exactly does `isSolved()` check? | `Setup.sol`, last function |
| 2 | Which functions of the target change that value? | search the variable name in the target |
| 3 | What stops me calling them? (`require`, modifiers, `msg.sender` checks) | the function and its modifiers |
| 4 | Which class of mistake is that? | symptom table in [00-methodology.md](01-cheatsheets/00-methodology.md), class table in [02-solidity-vulnerabilities.md](01-cheatsheets/02-solidity-vulnerabilities.md) |
| 5 | Has someone solved the same shape before? | [03-writeups/INDEX.md](03-writeups/INDEX.md) — two columns: "what is wrong", "how it is exploited" |
| 6 | What do I send? | [04-payloads/](04-payloads/README.md): commands, contracts, raw bytes |

## 3. Twelve write-ups, in this order

Read each one completely **with the contract source in front of you**, and do not move on until you can answer the question in
the last column without looking. They are ordered so that each adds exactly one new idea.

| # | Write-up | New idea | You can move on when you can explain… |
|---|---|---|---|
| 1 | [Recruitment](03-writeups/htb-official/business-ctf-2024/Recruitment%20%5BVery%20Easy%5D/README.md) (HTB, very easy) | the launcher, `cast send` with arguments, what `msg.sender`, `tx.origin`, `block.number`, `gasleft()` are | why the same call can fail one second and pass the next |
| 2 | [Vault](03-writeups/ethernaut/juancito/README.md#08---vault) (Ethernaut 08) | reading a `private` variable from storage | what "slot 1" means and why `private` hides nothing |
| 3 | [Enlistment](03-writeups/htb-official/business-ctf-2025/Enlistment/README.md) (HTB, very easy) | storage read + computing a `keccak256` yourself | how you would compute the same hash without the contract |
| 4 | [CryoPod](03-writeups/htb-official/university-ctf-2024/%5BVery%20Easy%5D%20CryoPod/README.md) (HTB, very easy) | events and transaction history are public too | the three places a "secret" can be read from |
| 5 | [Russian Roulette](03-writeups/htb-official/cyber-apocalypse-2024/Russian%20Roulette%20%5BVery%20Easy%5D/README.md) (HTB, very easy) | values that depend on the block; retrying is free | why the result changes between two identical calls |
| 6 | [Fallback](03-writeups/ethernaut/juancito/README.md#01---fallback) (Ethernaut 01) | `receive()`: sending plain ETH runs code | which function runs when calldata is empty |
| 7 | [Telephone](03-writeups/ethernaut/juancito/README.md#04---telephone) (Ethernaut 04) | **your first attacker contract**; `tx.origin` vs `msg.sender` | who is `msg.sender` and who is `tx.origin` when you → A → B |
| 8 | [Eldorion](03-writeups/htb-official/cyber-apocalypse-2025/Eldorion%20%5BVery%20Easy%5D/README.md) (HTB, very easy) | a contract makes several calls in **one** transaction | why three separate `cast send` cannot win but one contract call can |
| 9 | [Coinflip](03-writeups/ethernaut/juancito/README.md#03---coinflip) (Ethernaut 03) | on-chain "randomness" can be computed by the attacker | why a contract can predict what a script cannot |
| 10 | [Token](03-writeups/ethernaut/juancito/README.md#05---token) (Ethernaut 05), then [Lucky Faucet](03-writeups/htb-official/cyber-apocalypse-2024/Lucky%20Faucet%20%5BEasy%5D/README.md) (HTB, easy) | integer underflow before 0.8; signed/unsigned casts in any version | what `pragma` version tells you before reading anything else |
| 11 | [Delegation](03-writeups/ethernaut/juancito/README.md#06---delegation) (Ethernaut 06) | `delegatecall`: someone else's code on **my** storage | whose `owner` variable changes, and why |
| 12 | [Re-entrancy](03-writeups/ethernaut/juancito/README.md#10---re-entrancy) (Ethernaut 10) | the target calls you before it finished its bookkeeping | the order of the three lines in `withdraw` that makes it exploitable, and the order that would fix it |

After these twelve you have met every building block the easy challenges use.

## 4. The next twelve (medium territory)

| # | Write-up | Idea |
|---|---|---|
| 13 | [Privacy](03-writeups/ethernaut/juancito/README.md#12---privacy) | storage packing, casting `bytes32` → `bytes16` |
| 14 | [Force](03-writeups/ethernaut/juancito/README.md#07---force) and [King](03-writeups/ethernaut/juancito/README.md#09---king) | forced ETH; blocking a refund |
| 15 | [Gatekeeper Two](03-writeups/ethernaut/juancito/README.md#14---gatekeeper-two) | calling from a constructor; bit operations |
| 16 | [Preservation](03-writeups/ethernaut/juancito/README.md#16---preservation) | delegatecall storage collision, step by step |
| 17 | [NotADemocraticElection](03-writeups/htb-official/business-ctf-2024/NotADemocraticElection%20%5BEasy%5D/README.md) | `abi.encodePacked` collision |
| 18 | [DEX](03-writeups/ethernaut/juancito/README.md#22---dex) then [Brokenswap](03-writeups/htb-official/business-ctf-2024/Brokenswap%20%5BMedium%5D/README.md) | how a pool sets a price, and how to bend it |
| 19 | [Truster](03-writeups/damn-vulnerable-defi/bzpassersby-v3/README.md#3-truster) and [Side entrance](03-writeups/damn-vulnerable-defi/bzpassersby-v3/README.md#4-side-entrance) | flash loans: what the lender must check and forgets |
| 20 | [FrontierMarketplace](03-writeups/htb-official/university-ctf-2024/%5BMedium%5D%20FrontierMArketplace/README.md) | NFT approvals |
| 21 | [Puppet](03-writeups/damn-vulnerable-defi/bzpassersby-v3/README.md#8-puppet) and [Selfie](03-writeups/damn-vulnerable-defi/bzpassersby-v3/README.md#6-selfie) | price oracle manipulation; governance with borrowed votes |
| 22 | [Puzzle Wallet](03-writeups/ethernaut/juancito/README.md#24---puzzle-wallet) | proxy storage collision + `multicall` and `msg.value` |
| 23 | [Account Takeover](03-writeups/capture-the-ether/juancito/README.md#account-takeover) | private key from a reused signature nonce |
| 24 | [Stargazer](03-writeups/htb-official/university-ctf-2024/%5BHard%5D%20Stargazer/README.md) | signature malleability + upgradeable proxy (a hard one, to see how ideas combine) |

From here use the [index by idea](03-writeups/INDEX.md): when a challenge smells like a class, read every write-up of that group.

## 5. Practise for real (needs internet — do it before the CTF)

Reading is not enough; solve at least the first twelve yourself.

| Where | What | Matches |
|---|---|---|
| <https://ethernaut.openzeppelin.com> | browser wargame, 30+ levels on a test network | the Ethernaut write-ups here, same numbering |
| <https://www.damnvulnerabledefi.xyz> | DeFi challenges run locally with Foundry | the Damn Vulnerable DeFi write-ups here |
| HackTheBox → Challenges → Blockchain | retired CTF challenges with the same launcher as the live events | the `htb-official` write-ups here |
| <https://capturetheether.com> | the classic; its test network is gone, run the contracts locally | the Capture the Ether write-ups here |

Install the tools once, online (see [scripts/README.md](scripts/README.md#what-still-needs-an-install)):
Foundry gives you `forge` (compile, test, deploy), `cast` (call, send, read) and `anvil` (a local chain to rehearse on).
Until then, [scripts/chain.py](scripts/chain.py) covers calls, sends, storage and raw deployments with plain Python.

## 6. During a CTF with no internet and no AI

1. `./htb_chain.py … ` → variables. `./chain.py info`, `./chain.py solved`.
2. Read `Setup.sol` bottom-up, then the target. Note the `pragma` version first.
3. `./chain.py storage $TARGET 0 8`, `./chain.py history` — free information before any thinking.
4. Search these notes: `~/CTF/s -c blockchain <word>` (function name, a `require` message, a keyword such as `delegatecall`, `ecrecover`, `flashLoan`).
5. Open the matching group in [03-writeups/INDEX.md](03-writeups/INDEX.md), then the matching file in [04-payloads/](04-payloads/README.md).
6. Stuck for 20 minutes: go through the "stuck" list at the end of [00-methodology.md](01-cheatsheets/00-methodology.md).
