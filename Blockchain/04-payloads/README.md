# Payloads — pick the class, copy the file

Three kinds of payload live here:

| File | What it holds |
|---|---|
| [contracts/](contracts/) | attacker contracts, one file per vulnerability class |
| [cast-recipes.md](cast-recipes.md) | the command sequence for every class that needs **no** contract (or only a deploy + one call) |
| [raw-payloads.md](raw-payloads.md) | bytes: hand-written bytecode, selectors, calldata layouts, magic constants, RPC cheat calls |

> **Status.** The contracts were written on a machine without a Solidity compiler: brace/paren balance was checked, nothing else.
> Run `forge build` once after installing Foundry and fix whatever it reports. Everything in `raw-payloads.md` marked ✔ was
> recomputed or executed by `../scripts/evmtool.py selftest`.

## Which contract for which situation

| You see in the target | File | Contract | Indexed write-ups |
|---|---|---|---|
| ETH sent (`call{value:}`) before the balance is reduced | [Reenter.sol](contracts/Reenter.sol) | `Reenter` | [group H](../03-writeups/INDEX.md#h-reentrancy) |
| token with a receive hook (ERC-223 / ERC-777) | [Reenter.sol](contracts/Reenter.sol) | `ReenterTokenHook` | group H |
| `_safeMint` / `safeTransferFrom` before bookkeeping | [NftReenter.sol](contracts/NftReenter.sol) | `NftReenter` | minaminao § Reentrancy |
| `address(this).balance` used in a check, no payable function | [ForceSend.sol](contracts/ForceSend.sol) | `ForceSend` | [group G](../03-writeups/INDEX.md#g-forced-ether-and-denial-of-service) |
| `blockhash`, `block.timestamp`, `block.number` as randomness | [Predict.sol](contracts/Predict.sol) | `PredictCoinFlip`, `PredictGuess`, `SettleOnlyIfWin` | [group D](../03-writeups/INDEX.md#d-predictable-randomness) |
| `extcodesize(msg.sender) == 0`, `msg.sender != tx.origin` | [FromConstructor.sol](contracts/FromConstructor.sol) | `FromConstructor`, `GateKeyOne` | [group J](../03-writeups/INDEX.md#j-gates-gas-code-size-bit-tricks) |
| `gasleft() % N`, or a call that must run out of gas at the right depth | [GasBrute.sol](contracts/GasBrute.sol) | `GasBrute` | group J, Blockout |
| `delegatecall` to an address or library you can influence | [DelegateOverwrite.sol](contracts/DelegateOverwrite.sol) | `DelegateOverwrite`, `DelegateSstore` | [group F](../03-writeups/INDEX.md#f-delegatecall-proxies-and-upgrades) |
| uninitialised implementation, `upgradeTo*` you can reach | [ProxyTakeover.sol](contracts/ProxyTakeover.sol) | `EvilImplementation` | group F |
| someone must be paid / called before others can progress | [Dos.sol](contracts/Dos.sol) | `RefuseEther`, `GasBurner`, `ReturnBomb` | group G |
| target calls an interface on `msg.sender` or on an address argument | [TwoFaced.sol](contracts/TwoFaced.sol) | `TwoFacedBuilding`, `TwoFacedBuyer`, `YesMan` | [group I](../03-writeups/INDEX.md#i-trusting-a-contract-you-supply) |
| DEX / vault accepts any token address | [FakeToken.sol](contracts/FakeToken.sol) | `FakeToken` | group I (DEX Two) |
| a flash loan is offered, or you need capital for one transaction | [FlashBorrowers.sol](contracts/FlashBorrowers.sol) | `Erc3156Borrower`, `UniV2FlashSwap`, `AaveBorrower`, `BalancerBorrower`, `DepositInsteadOfRepay` | [group O](../03-writeups/INDEX.md#o-flash-loans-snapshots-and-governance) |
| several calls must share one block / one timestamp / be atomic | [Multicall.sol](contracts/Multicall.sol) | `Multicall` | [group A](../03-writeups/INDEX.md#a-first-contact-connect-call-batch) (Eldorion) |
| you must deploy at a predicted or pattern-matching address | [Create2Factory.sol](contracts/Create2Factory.sol) | `Create2Factory`, `NonceBurner` | [group L](../03-writeups/INDEX.md#l-addresses-and-bytecode) |
| signature reused, `ecrecover` unchecked, replay keyed on signature bytes | [SignatureTools.sol](contracts/SignatureTools.sol) | `SigHelper` | [group P](../03-writeups/INDEX.md#p-signatures-and-keys), Stargazer |
| common interfaces (ERC-20/721, WETH, Uniswap v2, ERC-3156) | [Interfaces.sol](contracts/Interfaces.sol) | — | — |

## Using one

```bash
forge init solve --no-git && cd solve
cp ~/CTF/Blockchain/04-payloads/contracts/Reenter.sol src/
# edit the interface at the top of the file so the function names match the target
forge build
forge create src/Reenter.sol:Reenter --rpc-url $RPC --private-key $PK --broadcast --constructor-args $TARGET
cast send <deployed address> 'pwn()' --value 0.1ether --rpc-url $RPC --private-key $PK
cast call $SETUP 'isSolved()(bool)' --rpc-url $RPC
```

`--constructor-args` must be the **last** flag of `forge create`: everything after it is taken as an argument.

More patterns, each a full vulnerable-contract + exploit pair: [02-reference/DeFiVulnLabs](../02-reference/DeFiVulnLabs/) (about fifty classes).
