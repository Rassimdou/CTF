# Blockchain scripts

| File | For | Needs | Tested |
|---|---|---|---|
| [htb_chain.py](htb_chain.py) | talk to the instance handler (`nc` menu): prints `export PK=… SETUP=… TARGET=… RPC=…` (or fish `set -x` with `--fish`), fetches the flag, restarts | Python only | **yes**, against a fake handler in both output styles found in the official write-ups (2024 table, 2025 `RPC URL: …/rpc/<uuid>`). Not against a real HTB instance |
| [chain.py](chain.py) | **the chain client that works on this machine today**: `info`, `solved`, `call`, `send`, `deploy` (raw bytecode), `storage`, `code`, `logs`, `history`, `rpc` | Python + pycryptodome | **partly** — signing reproduces the EIP-155 reference transaction (`chain.py selftest`); whole flow run against a fake JSON-RPC server and the signed transaction recovered to the right sender. **Never sent to a real node** |
| [evmtool.py](evmtool.py) | offline calculator: selectors, topics, storage slots, CREATE / CREATE2, key → address, `ecrecover`, malleability, nonce reuse, selectors in bytecode, **ABI encoder** (`calldata`, `abi-encode`), **init-code wrapper**, EIP-1167 | Python + pycryptodome | **yes** — `python3 evmtool.py selftest`: EIP-1014 / EIP-55 vectors, anvil key, the three worked examples of the Solidity ABI spec, init code executed in a mini interpreter |
| [Exploit.t.sol](Exploit.t.sol) | Foundry **test** template: rehearse locally or on a fork with full traces; cheatcode list | Foundry | **no** — not compiled |
| [Solve.s.sol](Solve.s.sol) | Foundry **script**: read Setup, dump storage, deploy the attacker, run it for real | Foundry | **no** — not compiled |
| [solve_web3.py](solve_web3.py) | same flow with web3.py: `send()`, `deploy()` from a Foundry artifact, `storage()`, raw calls | `pip install web3` | **no** — syntax only |
| [solve_ethers.mjs](solve_ethers.mjs) | same flow with ethers v6 | `npm i ethers` | **no** — `node --check` only |

Attacker contracts are in [../04-payloads/contracts/](../04-payloads/README.md).

## The first two minutes of a challenge

```bash
eval "$(./htb_chain.py HOST HANDLER_PORT --rpc-port RPC_PORT)"      # fish: ./htb_chain.py … --fish | source
./chain.py info                 # am I connected, how much ETH do I have
./chain.py solved               # false
./chain.py storage $TARGET 0 8  # first eight slots
./chain.py code $TARGET         # bytecode, plus the selectors found in it
./chain.py history              # every transaction so far (deployment arguments, other users' calls)
```

Solve with calls only (no compiler needed):

```bash
./chain.py send $TARGET 'unlock(bytes32)' 0x…                       # function call
./chain.py send $TARGET 'setBounds(int64,int64)' -2 -1
./chain.py send $TARGET --value 1wei                                 # plain ETH -> receive()
./chain.py send $TARGET 'application(uint16,string)' 1337 BOOM --gas 60000     # --gas also forces a tx that fails simulation
./chain.py deploy 0x600a600c600039600a6000f3602a60005260206000f3     # raw bytecode
./chain.py deploy 0x73${TARGET#0x}ff --value 1wei                    # force 1 wei into $TARGET
./htb_chain.py HOST HANDLER_PORT flag
```

Offline calculations:

```bash
./evmtool.py selector 'transfer(address,uint256)'          # 0xa9059cbb
./evmtool.py calldata 'approve(address,uint256)' 0x… 115792089237316195423570985008687907853269984665640564039457584007913129639935
./evmtool.py slot-map 0xYourAddress 3                      # slot of balances[you] when the mapping is at slot 3
./evmtool.py array-index 5 1                               # index that makes array(slot 5)[i] overwrite slot 1
./evmtool.py create 0xDeployer 0                           # where the deployer's first contract lives
./evmtool.py nonce-reuse <r> <s1> <z1> <s2> <z2>           # two signatures with the same r -> private key
./evmtool.py initcode 0x<runtime>                          # make hand-written runtime deployable
```

## What still needs an install

An attacker **contract written in Solidity** needs a compiler. Nothing here installs one:

```bash
curl -L https://foundry.paradigm.xyz | bash
```

then run `foundryup` in a new shell (on this machine the installer already put `foundryup` in `~/.config/.foundry/bin/`;
the download of `forge`/`cast`/`anvil` was not completed). Then, once, online: `forge init` a project so `forge-std` is cached,
and `forge build` the files of `04-payloads/contracts/` to shake out compile errors.
