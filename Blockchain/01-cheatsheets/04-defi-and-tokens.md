# DeFi and tokens — flash loans, AMMs, oracles, vaults, governance

> **What is going on.** DeFi challenges are accounting bugs. Each protocol keeps numbers that are supposed to stay consistent
> (reserves and price, shares and assets, votes and balances), and trusts some number it reads from elsewhere. You win by making
> one of those numbers briefly wrong — usually with borrowed money, inside a single transaction, from an attacker contract.
> Background: [00-concepts.md §6](00-concepts.md#6-defi-in-five-lines-for-the-harder-challenges).

## 1. Token standards and their traps

| Standard | Interface core | Traps |
|---|---|---|
| **ERC-20** | `balanceOf`, `transfer`, `approve`, `transferFrom`, `allowance` | some tokens return nothing (USDT) or `false` instead of reverting → unchecked return; **fee-on-transfer** (received < sent); **rebasing** (balances change by themselves); `approve` race; `transferFrom` that does not decrease allowance / does not check it when `from == msg.sender`; 6 vs 18 decimals; `transfer` to self doubling balances in buggy implementations; blacklist/pausable tokens → DoS |
| **ERC-777 / ERC-1363 / ERC-677** | ERC-20 + **hooks** called on send/receive | reentrancy into contracts written for plain ERC-20 |
| **ERC-721 (NFT)** | `ownerOf`, `safeTransferFrom`, `approve`, `setApprovalForAll` | `safeTransferFrom` / `_safeMint` call `onERC721Received` on the receiver → reentrancy before state is final; approval not cleared on transfer in custom code |
| **ERC-1155** | multi-token, batch transfers | `onERC1155Received` hooks; array length mismatches |
| **ERC-4626 (vault)** | `deposit`/`mint`/`withdraw`/`redeem`, shares vs assets | **inflation / donation attack**: be first, deposit 1 wei, send assets directly to the vault → share price explodes → the next depositor's shares round down to 0 and you redeem their assets; rounding direction mistakes |
| **ERC-2612 (permit)** | `permit(owner, spender, value, deadline, v, r, s)` | signature replay / front-run; tokens *without* permit but with a non-reverting `fallback` (WETH) → "phantom permit": the call succeeds and the protocol assumes approval |
| **WETH** | `deposit()` payable, `withdraw(uint)` | `withdraw` sends ETH → callback point |

Custom token in a challenge → read its `_transfer`/`_update`, `transferFrom`, `burn`, `mint` line by line: the bug is usually a
missing allowance check, an unchecked subtraction (< 0.8), or a public `mint`/`burn`.

## 2. AMM (Uniswap v2 style) arithmetic

Pool holds reserves `x` (token0) and `y` (token1), invariant `x · y = k`, 0.3 % fee.

```
amountOut = amountIn · 997 · reserveOut / (reserveIn · 1000 + amountIn · 997)
spot price of token0 in token1 = y / x          (what naive oracles read)
```

- A swap of size comparable to the reserves moves the price enormously; swapping back restores it (minus fees). That is "price manipulation".
- `getReserves()` values are cached; `balanceOf(pair)` is live → sending tokens directly to the pair then calling `sync()` or `skim(to)` changes reserves without a swap.
- **Flash swap**: `pair.swap(amount0Out, amount1Out, to, data)` with non-empty `data` sends the tokens first, calls
  `uniswapV2Call(address sender, uint amount0, uint amount1, bytes data)` on `to`, and only then checks the invariant.
  Repay `amount · 1000 / 997 + 1` of the same token (or the equivalent of the other).
- Router helpers: `swapExactTokensForTokens(amountIn, minOut, path, to, deadline)`, `addLiquidity`, `removeLiquidity`. `approve` the router first.
- Custom DEX in a challenge (Ethernaut *Dex*, *DexTwo*): price = `balanceOf(to) / balanceOf(from)` with integer division → swapping
  back and forth drains one side; no token whitelist → swap in a worthless token you minted.

## 3. Flash loans

| Provider style | Call | Callback you implement |
|---|---|---|
| ERC-3156 | `lender.flashLoan(receiver, token, amount, data)` | `onFlashLoan(address initiator, address token, uint256 amount, uint256 fee, bytes data) returns (bytes32)` — must return `keccak256("ERC3156FlashBorrower.onFlashLoan")` and **approve** `amount + fee` to the lender |
| Uniswap v2 | `pair.swap(a0, a1, to, data)` | `uniswapV2Call(sender, amount0, amount1, data)` — transfer back |
| Aave v3 | `pool.flashLoanSimple(receiver, asset, amount, params, 0)` | `executeOperation(asset, amount, premium, initiator, params) returns (bool)` — approve `amount + premium` |
| Balancer v2 | `vault.flashLoan(recipient, tokens[], amounts[], data)` | `receiveFlashLoan(tokens, amounts, feeAmounts, data)` — transfer back |
| Custom pool (most CTFs) | read its code | whatever function it calls on `msg.sender` / the `receiver` argument |

Flash-loan **bugs in the lender itself** (Damn Vulnerable DeFi patterns):

| Pattern | Bug |
|---|---|
| Lender checks `balanceBefore == poolBalance` with an internal counter | donate one token directly → the pool is bricked (DoS win condition) |
| Anyone can start a loan **on behalf of** a receiver that pays a fee | drain the receiver through fees |
| Lender lets the borrower make it execute an **arbitrary call** | make the pool `approve(you, max)` on its own token, then `transferFrom` after the loan |
| Repayment is checked by `balance >=` only, and the pool also has `deposit()` | deposit the borrowed funds back as *your* deposit → loan "repaid", then withdraw |
| Reward / snapshot / governance reads balances **now** | borrow, take the snapshot or vote, repay |
| `msg.value` used inside a loop or multicall | pay once, counted N times |

## 4. Oracles and lending

- **Spot-price oracle** (reads a pool's reserves or `balanceOf`): flash-loan or just swap big → collateral looks worthless / priceless → borrow everything or liquidate cheaply → swap back.
- **TWAP** resists one transaction but not several blocks on a dev chain with tiny liquidity.
- **Off-chain signed price / trusted reporters**: leaked reporter private keys (look at challenge files, HTTP responses, hex blobs → keys → addresses), median of few sources.
- **Chainlink-style** feeds: missing staleness check, wrong decimals, min/max clamp.
- Lending checks to attack: collateral value computation, health factor rounding, borrowing against a token you can inflate, self-liquidation, interest accrual on zero supply, first-depositor share inflation (same as ERC-4626).

## 5. Governance, timelocks, multisigs, upgrades

- **Voting power from current balance** → flash-loan the governance token, propose/queue an action (`drainAllFunds(you)`), repay, execute after the delay (`evm_increaseTime` on dev nodes, or the challenge lets time pass).
- **Timelock that executes first and checks "was it scheduled" after** → the batch you execute schedules itself (and grants you the proposer role, sets delay to 0).
- **Wallet factories / Safe setup with a delegatecall hook** → during creation make the new wallet approve you.
- **UUPS / transparent proxies**: unprotected `upgradeTo`, uninitialised implementation, `_authorizeUpgrade` without `onlyOwner`, storage layout change between versions.
- **Merkle airdrops**: leaf = `keccak(index, account, amount)` without domain separation → a 64-byte internal node passes as a leaf; claimed-bitmap keyed wrongly → claim twice; proofs accepted for multiple token types.

## 6. Writing the exploit

```solidity
contract Attack {
    IPool pool; IERC20 token; address owner = msg.sender;
    constructor(IPool p, IERC20 t) { pool = p; token = t; }
    function pwn() external {
        pool.flashLoan(address(this), address(token), token.balanceOf(address(pool)), "");   // 1. borrow
        token.transfer(owner, token.balanceOf(address(this)));                               // 4. profit to the player
    }
    function onFlashLoan(address, address, uint256 amount, uint256 fee, bytes calldata) external returns (bytes32) {
        // 2. use the money: manipulate a price, take a snapshot, vote, deposit…
        token.approve(address(pool), amount + fee);                                          // 3. repay
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}
```

Checklist: do everything in **one transaction** (the win condition is often checked for the *player* address → send proceeds back) ·
approve before any `transferFrom`-based step · mind decimals (`1e18` vs `1e6`) · `type(uint256).max` for approvals ·
make callbacks check `msg.sender` only if you care · test on a fork with `-vvvv` and read the token balance deltas in the trace.

More depth: [DEX / LP attacks](../02-reference/web3-notes/12-dex-lp-attacks.md) · [bug classes](../02-reference/web3-notes/02-bug-classes.md) ·
[Foundry PoC notes](../02-reference/web3-notes/04-poc-and-foundry.md). Practice set: Damn Vulnerable DeFi (every row of §3 is one of its levels).
