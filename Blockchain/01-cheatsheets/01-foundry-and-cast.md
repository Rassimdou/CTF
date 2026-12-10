# Foundry and cast — talking to the chain

> **What is going on.** Everything you do is one of two JSON-RPC requests: `eth_call` (run a function, read the result, free,
> changes nothing) or `eth_sendRawTransaction` (a signed transaction that changes state). `cast` is the curl of the chain:
> `cast call` = read, `cast send` = write. `forge` compiles and deploys your own contracts; `anvil` is a local chain for
> rehearsing. Background: [00-concepts.md §1–2](00-concepts.md#1-the-pieces).

Variables: see [00-methodology.md](00-methodology.md). To avoid repeating flags: `export ETH_RPC_URL=$RPC` (cast and forge read it).
Foundry is **not installed on this box**; commands are from memory of recent Foundry — `cast <cmd> --help` settles any flag.

## 1. Read

```bash
cast chain-id;  cast block-number;  cast gas-price
cast balance $ME --ether;  cast balance $TARGET
cast nonce $ME
cast code $TARGET                                   # 0x = no contract there (EOA, or destroyed)
cast call $SETUP 'isSolved()(bool)'
cast call $TARGET 'owner()(address)'
cast call $TARGET 'balanceOf(address)(uint256)' $ME
cast call $TARGET 'getUser(uint256)((address,uint256,bool))' 1        # struct return = tuple
cast call $TARGET 'secret()' --from $ME             # raw bytes back when no return type is given
cast call $TARGET 'withdraw(uint256)' 1 --from $ME --trace            # dry-run a state-changing function and see the trace
cast estimate $TARGET 'withdraw(uint256)' 1 --from $ME                # reverts here = would revert on chain
```

## 2. Storage and history (nothing is private)

```bash
cast storage $TARGET 0                              # raw 32-byte slot
for i in $(seq 0 15); do echo "$i $(cast storage $TARGET $i)"; done
cast storage $TARGET                                # whole layout, when source/artifacts are available in the project
cast index address $ME 3                            # slot of mapping(address=>…) declared at slot 3, for key $ME
cast index uint256 7 3                              # same for a uint key
cast keccak $(cast abi-encode 'f(uint256)' 2)       # start of the data of a dynamic array declared at slot 2
cast storage $TARGET 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc     # EIP-1967 implementation slot
cast to-ascii 0x70617373776f7264…;  cast to-dec 0x2a;  cast parse-bytes32-string 0x…      # decode what you read
forge inspect src/Target.sol:Target storage-layout  # slot/offset of every variable from the source

cast block latest;  cast block 1 --full             # transactions inside a block
cast tx <hash>;  cast receipt <hash>;  cast run <hash>        # input data · logs/status · full execution trace
cast logs --from-block 0 --address $TARGET          # every event the target emitted
cast logs --from-block 0 'Transfer(address,address,uint256)'
cast 4byte 0xa9059cbb;  cast 4byte-decode <calldata>;  cast abi-decode 'f()(uint256,address)' <returndata>
```

Deployment transaction of the target = constructor arguments in clear: find it in the first blocks (`cast block N --full`).

## 3. Write

```bash
cast send $TARGET 'setOwner(address)' $ME --private-key $PK
cast send $TARGET 'deposit()' --value 1ether --private-key $PK
cast send $TARGET --value 0.1ether --private-key $PK                       # plain ETH → receive()/fallback()
cast send $TARGET 0xdeadbeef --private-key $PK                             # raw calldata → fallback()
cast send $TARGET 'guess(uint8)' 42 --gas-limit 300000 --private-key $PK   # fixed gas when estimation fails
cast send $TARGET 'f(bytes32,uint256[],(address,uint256))' 0x00…01 '[1,2,3]' '(0xabc…,5)' --private-key $PK
cast send --legacy …                                                        # chains without EIP-1559 ("unsupported feature" errors)
cast send --create <bytecode> --private-key $PK                             # deploy raw bytecode
cast calldata 'transfer(address,uint256)' $ME 1ether                        # build calldata without sending
cast mktx … | cast publish                                                  # sign now, send later
```

Encoding helpers: `cast sig 'transfer(address,uint256)'` → `0xa9059cbb` · `cast sig-event 'Transfer(address,address,uint256)'` ·
`cast abi-encode 'f(address,uint256)' $ME 5` · `cast to-wei 1.5 ether` · `cast from-wei <n>` · `cast to-uint256 5` ·
`cast to-bytes32 0x41` · `cast format-bytes32-string hello` · `cast max-uint` · `cast keccak 'text'` ·
`cast concat-hex 0xaa 0xbb` · `cast to-check-sum-address 0x…`.

Keys: `cast wallet address --private-key $PK` · `cast wallet new` · `cast wallet sign --private-key $PK 'msg'` ·
`cast wallet private-key "<mnemonic words>" 0` (derive account index 0) · `cast wallet vanity --starts-with dead`.

Addresses: `cast compute-address $ME --nonce 5` (CREATE) · `cast create2 --deployer $D --salt 0x… --init-code-hash 0x…`.

## 4. Deploy an attacker contract

```bash
forge init solve && cd solve                 # src/ test/ script/ foundry.toml
cp ../challenge/*.sol src/                   # so you can import the target's interface and test locally
forge build
forge create src/Reenter.sol:Reenter --rpc-url $RPC --private-key $PK --broadcast \
      --constructor-args $TARGET          # keep --constructor-args LAST: everything after it is an argument
cast send <attack address> 'pwn()' --value 0.1ether --rpc-url $RPC --private-key $PK
```

One-shot script (deploy + several calls in order; re-runnable after an instance reset):

```solidity
// script/Solve.s.sol          forge script script/Solve.s.sol --rpc-url $RPC --private-key $PK --broadcast -vvvv
pragma solidity ^0.8.20;
import "forge-std/Script.sol";
import "../src/Setup.sol";
contract Solve is Script {
    function run() external {
        Setup setup = Setup(vm.envAddress("SETUP"));
        Target target = setup.TARGET();
        vm.startBroadcast();                       // every call below becomes a real transaction from $PK
        Attack a = new Attack{value: 1 ether}(address(target));
        a.pwn();
        vm.stopBroadcast();
        require(setup.isSolved(), "not solved");
    }
}
```

Each external call inside `startBroadcast` is its **own transaction**. Steps that must be atomic (same transaction, same block
values, a callback) have to live inside the attacker contract.
Compiler version mismatch: set `solc = "0.6.12"` (or `auto_detect_solc = true`) in `foundry.toml`; old targets + new attacker →
talk to the target through a hand-written `interface` instead of importing its source.

## 5. Rehearse locally

```bash
anvil                                             # fresh local chain, 10 funded keys printed
anvil --fork-url $RPC                             # copy of the CTF instance: break it freely, then replay on the real one
anvil --fork-url $RPC --fork-block-number 5
```

```solidity
// test/Solve.t.sol            forge test -vvvv            (or against the instance: --fork-url $RPC)
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "../src/Setup.sol";
contract SolveTest is Test {
    Setup setup; address player = makeAddr("player");
    function setUp() public { setup = new Setup{value: 10 ether}(); vm.deal(player, 1 ether); }
    function test_solve() public {
        vm.startPrank(player, player);            // msg.sender and tx.origin
        // … exploit …
        vm.stopPrank();
        assertTrue(setup.isSolved());
    }
}
```

Cheatcodes worth knowing (tests only — they do not exist on the real instance): `vm.prank(a)` / `vm.startPrank(a, origin)` ·
`vm.deal(a, wei)` · `vm.warp(ts)` · `vm.roll(blockNo)` · `vm.load(addr, slot)` / `vm.store(addr, slot, val)` ·
`vm.expectRevert()` · `vm.sign(pk, digest)` · `vm.addr(pk)` · `vm.etch(addr, code)` · `vm.createSelectFork(url)` ·
`console.log(...)` (`import "forge-std/console.sol"`). `-vvvv` prints the full call trace; that trace is the debugger.

`chisel` = Solidity REPL: test an expression, an `abi.encode`, a keccak, an overflow in seconds.

## 6. When the instance is an unprotected dev node

Many CTF backends are plain `anvil`/`hardhat`. If the RPC proxy does not filter methods, node-admin calls work and skip the puzzle:

```bash
cast rpc anvil_setBalance $ME 0x56BC75E2D63100000                     # give yourself 100 ETH
cast rpc anvil_setStorageAt $TARGET 0x0 0x000…<your address>          # write any slot (e.g. owner)
cast rpc anvil_impersonateAccount <owner>;  cast send $TARGET 'f()' --from <owner> --unlocked
cast rpc evm_increaseTime 86400;  cast rpc evm_mine                   # time locks
cast rpc anvil_setCode <addr> 0x…                                     # replace a contract's code
cast rpc eth_accounts                                                 # unlocked accounts on the node
```

Usually blocked (the launcher whitelists `eth_*`), but it takes ten seconds to try. `hardhat_*` equivalents exist for Hardhat nodes.

## 7. Without Foundry

**Python (web3.py)** — template: [scripts/solve_web3.py](../scripts/solve_web3.py).

```python
from web3 import Web3
w3 = Web3(Web3.HTTPProvider(RPC)); acct = w3.eth.account.from_key(PK)
c = w3.eth.contract(address=TARGET, abi=[{"name":"owner","type":"function","inputs":[],"outputs":[{"type":"address"}],"stateMutability":"view"}])
print(c.functions.owner().call(), w3.eth.get_storage_at(TARGET, 0).hex())
tx = c.functions.setOwner(acct.address).build_transaction({"from": acct.address, "nonce": w3.eth.get_transaction_count(acct.address)})
w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)
```

**Raw JSON-RPC with curl** (reads only; no signing needed):

```bash
curl -s $RPC -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["'$TARGET'","0x0","latest"]}'
curl -s $RPC -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"'$SETUP'","data":"0x64d98f6e"},"latest"]}'      # isSolved()
```

Selectors, slots and addresses offline: [scripts/evmtool.py](../scripts/evmtool.py). Remix (`remix.ethereum.org`) can compile, and send
through an injected wallet pointed at the challenge RPC, when nothing can be installed.
