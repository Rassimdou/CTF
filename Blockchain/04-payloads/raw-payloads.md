# Raw payloads — bytes you can paste

✔ = recomputed or executed by `python3 ../scripts/evmtool.py selftest` (or by the commands shown) on this machine.
Everything else is from the specifications; check it against the target before relying on it.

## 1. Hand-written contracts (deploy with `cast send --create <init code>`)

| Purpose | Runtime | Init code (deploy this) | |
|---|---|---|---|
| return 42 for any call (MagicNumber, 10 bytes) | `602a60005260206000f3` | `0x600a600c600039600a6000f3602a60005260206000f3` | ✔ |
| return 1 / `true` for any call (fake oracle, fake `isValid…`) | `600160005260206000f3` | `0x600a600c600039600a6000f3600160005260206000f3` | ✔ |
| always revert (refuse ETH, break a refund loop) | `60006000fd` | `0x6005600c60003960056000f360006000fd` | ✔ |
| burn all forwarded gas (`INVALID`) | `fe` | `0x6001600c60003960016000f3fe` | ✔ |
| force ETH into `<addr>` (no runtime: destructs in the constructor) | — | `0x73<40 hex of addr>ff` sent with `--value` | |
| EIP-1167 clone of `<impl>` | `363d3d373d3d3d363d73<impl>5af43d82803e903d91602b57fd5bf3` | `0x3d602d80600a3d3981f3` + runtime | ✔ |

Wrap **any** runtime up to 255 bytes: `python3 ../scripts/evmtool.py initcode 0x<runtime>`.
The wrapper is `60 LL 60 0c 60 00 39 60 LL 60 00 f3` (push length, push 12, push 0, `CODECOPY`, push length, push 0, `RETURN`).

How the 42-returner reads: `60 2a` push 42 · `60 00` push 0 · `52` MSTORE (memory[0..32] = 42) · `60 20` push 32 · `60 00` push 0 ·
`f3` RETURN memory[0..32].

Recognise on sight:

| Bytes at an address | Meaning |
|---|---|
| `0x` | no code: an EOA, a destroyed contract, or a contract still inside its constructor |
| `0xef0100` + 20 bytes | EIP-7702: an EOA delegating to that address (`msg.sender == tx.origin` can now be a "contract") |
| `363d3d37…5af4…` (45 bytes) | EIP-1167 minimal proxy; the implementation is bytes 10–30 |
| starts `6080604052` | ordinary Solidity contract |
| ends `…a264697066735822<34 bytes>64736f6c6343<3 bytes>0033` | CBOR metadata: IPFS hash of the metadata JSON, then the solc version (MetaVault) |

## 2. Selectors and topics ✔

```
0x64d98f6e isSolved()                          0x8da5cb5b owner()
0xa9059cbb transfer(address,uint256)           0x23b872dd transferFrom(address,address,uint256)
0x095ea7b3 approve(address,uint256)            0x70a08231 balanceOf(address)
0xdd62ed3e allowance(address,address)          0x18160ddd totalSupply()
0x06fdde03 name()   0x95d89b41 symbol()        0x313ce567 decimals()
0x6352211e ownerOf(uint256)                    0x42842e0e safeTransferFrom(address,address,uint256)
0xa22cb465 setApprovalForAll(address,bool)     0x01ffc9a7 supportsInterface(bytes4)
0xd0e30db0 deposit()                           0x2e1a7d4d withdraw(uint256)        0x3ccfd60b withdraw()
0x8129fc1c initialize()                        0x3659cfe6 upgradeTo(address)
0x4f1ef286 upgradeToAndCall(address,bytes)     0x52d1902d proxiableUUID()
0xac9650d8 multicall(bytes[])                  0xb61d27f6 execute(address,uint256,bytes)
0x1cff79cd execute(address,bytes)              0xd505accf permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
0x022c0d9f swap(uint256,uint256,address,bytes) 0x0902f1ac getReserves()
0x5cffe9de flashLoan(address,address,uint256,bytes)
0x08c379a0 Error(string)                       0x4e487b71 Panic(uint256)
```

Callbacks your contract must expose, and what they must return:

| Selector | Function | Must return |
|---|---|---|
| `0x150b7a02` | `onERC721Received(address,address,uint256,bytes)` | its own selector |
| `0xf23a6e61` | `onERC1155Received(address,address,uint256,uint256,bytes)` | its own selector |
| `0x1626ba7e` | `isValidSignature(bytes32,bytes)` (ERC-1271) | `0x1626ba7e` |
| `0x23e30c8b` | `onFlashLoan(address,address,uint256,uint256,bytes)` (ERC-3156) | `0x439148f0bbc682ca079e46d6e2c2f0c1e3b820f1a291b069d8882abf8cf18dd9` |
| `0x10d1e85c` | `uniswapV2Call(address,uint256,uint256,bytes)` | nothing |
| `0x1b11d0ff` | `executeOperation(address,uint256,uint256,address,bytes)` (Aave v3 simple) | `true` |
| `0xf04f2707` | `receiveFlashLoan(address[],uint256[],uint256[],bytes)` (Balancer v2) | nothing |
| `0xc0ee0b8a` | `tokenFallback(address,uint256,bytes)` (ERC-223) | nothing |
| `0x0023de29` | `tokensReceived(address,address,address,uint256,bytes,bytes)` (ERC-777) | nothing |

Event topics:

```
Transfer(address,address,uint256)       0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
Approval(address,address,uint256)       0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925
OwnershipTransferred(address,address)   0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0
Upgraded(address)                       0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b
```

Anything else: `python3 ../scripts/evmtool.py selector 'name(types)'` / `topic 'Event(types)'`.

## 3. Proxy storage slots ✔

```
implementation  0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc   keccak("eip1967.proxy.implementation") - 1
admin           0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103   keccak("eip1967.proxy.admin") - 1
beacon          0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50   keccak("eip1967.proxy.beacon") - 1
```

ERC-7201 namespaced storage (OpenZeppelin v5, seen in Stargazer): `keccak256(abi.encode(uint256(keccak256("<namespace id>")) - 1)) & ~bytes32(uint256(0xff))`.

## 4. Calldata by hand

Layout of every call: 4-byte selector, then one 32-byte word per argument. Static values sit in their word; a dynamic value
(`bytes`, `string`, `T[]`) puts an **offset** in its word (counted from the start of the arguments) and its real content —
length word, then data padded to 32 bytes — after all the words.

```
python3 ../scripts/evmtool.py calldata 'sam(bytes,bool,uint256[])' dave true '[1,2,3]'

a5643bf2                                                           selector
0000000000000000000000000000000000000000000000000000000000000060   offset of `bytes`   (3 words = 0x60)
0000000000000000000000000000000000000000000000000000000000000001   true
00000000000000000000000000000000000000000000000000000000000000a0   offset of the array
0000000000000000000000000000000000000000000000000000000000000004   length of "dave"
6461766500000000000000000000000000000000000000000000000000000000   "dave", left-aligned
0000000000000000000000000000000000000000000000000000000000000003   array length
…0001 …0002 …0003
```
✔ (this is the worked example of the Solidity ABI specification, reproduced by the self-test)

Alignment rule that causes most mistakes: numbers, addresses and `bool` are **right**-aligned (zeros on the left);
`bytesN`, `bytes` and `string` are **left**-aligned (zeros on the right). Negative `intN` are sign-extended with `ff`.

### Offset games ("ABI smuggling")

The decoder follows the offset word wherever it points; nothing requires it to be the canonical value. A guard that reads
"the selector of the inner call" at a **fixed position** can therefore be fed a decoy:

```
execute(address target, bytes actionData)          guard reads 4 bytes at calldata position 4 + 32*3 = 100

1cff79cd                      selector of execute
<target, 32 bytes>
0000…0080                     offset of actionData: 0x80 instead of the normal 0x40
0000…0000                     filler word
d9caed12 000…                 position 100: the selector the guard ALLOWS (decoy), padded to 32 bytes
0000…0044                     real length of actionData (4 + 2*32)
85fb709d <arg1> <arg2>        real inner call: sweepFunds(address,address)
```

Full worked solve: [ABI smuggling](../03-writeups/damn-vulnerable-defi/bzpassersby-v3/README.md#15-abi-smuggling).

### `msg.value` reused in a batch

A `multicall(bytes[])` built on `delegatecall` keeps the same `msg.value` for every inner call. If it only forbids calling
`deposit()` twice at the top level, nest it: `multicall([deposit(), multicall([deposit()])])` — one payment, credited twice.

```
python3 ../scripts/evmtool.py calldata 'multicall(bytes[])' '[0xd0e30db0,0xd0e30db0]'     # the unguarded variant
```

### `abi.encodePacked` collisions ✔

Packed encoding has no lengths, so adjacent dynamic values can trade bytes:
`encodePacked("Satoshi","Nakamoto") == encodePacked("Satosh","iNakamoto")` — same hash, same "identity".
Also `encodePacked(uint8(1), uint8(2)) == encodePacked(uint16(0x0102))`, and an `address[]` packed next to another array.

## 5. Signature facts

```
n  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141        secp256k1 group order
malleated signature: (r, n - s, v flipped 27 <-> 28)                           same signer, different bytes
ecrecover(hash, v, r, s) returns address(0) for an invalid signature           -> passes `== owner` when owner is unset
personal_sign digest: keccak256("\x19Ethereum Signed Message:\n32" ++ hash)
EIP-712 digest:       keccak256("\x19\x01" ++ domainSeparator ++ structHash)
65-byte layout: r (32) ++ s (32) ++ v (1);  compact EIP-2098: r (32) ++ yParity<<255 | s (32)
```

Replay checklist: is there a nonce? a chain id? the contract's own address? a deadline? Is the *signature* or the *message*
marked as used? (If the signature bytes: malleate. If nothing: replay as is.)

## 6. Well-known keys and addresses

| What | Value |
|---|---|
| anvil / hardhat account 0 key ✔ | `0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80` → `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266` |
| anvil / hardhat mnemonic | `test test test test test test test test test test test junk` |
| private key `1` | address `0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf` (check: `evmtool.py addr 0x1`) |
| precompiles | `0x01` ecrecover · `0x02` sha256 · `0x03` ripemd160 · `0x04` identity · `0x05` modexp · `0x06–0x08` bn254 add/mul/pairing · `0x09` blake2f · `0x0a` KZG point evaluation |
| Foundry cheatcode address | `0x7109709ECfa91a80626fF3989D68f67F5b1DD12D` |
| CREATE2 deterministic deployer | `0x4e59b44847b379578588920cA78FbF26c0B4956C` |

## 7. JSON-RPC without any tool

```bash
rpc() { curl -s -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" $RPC; echo; }
rpc eth_chainId '[]'
rpc eth_getBalance "[\"$ME\",\"latest\"]"
rpc eth_getStorageAt "[\"$TARGET\",\"0x0\",\"latest\"]"
rpc eth_getCode "[\"$TARGET\",\"latest\"]"
rpc eth_call "[{\"to\":\"$SETUP\",\"data\":\"0x64d98f6e\"},\"latest\"]"          # isSolved()
rpc eth_getLogs "[{\"fromBlock\":\"0x0\",\"address\":\"$TARGET\"}]"
rpc eth_getBlockByNumber '["0x1",true]'                                          # full transactions of block 1
```

Sending a transaction needs a signature: use [solve_web3.py](../scripts/solve_web3.py), `cast`, or ethers ([solve_ethers.mjs](../scripts/solve_ethers.mjs)).
