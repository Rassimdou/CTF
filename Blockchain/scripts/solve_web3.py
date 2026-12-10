#!/usr/bin/env python3
"""web3.py solve skeleton: read state, send transactions, deploy an attacker contract.

  pip install web3            (NOT installed on this machine -> this file was syntax-checked only, never run)
  RPC=http://HOST:PORT PK=0x... SETUP=0x... python3 solve_web3.py

Written for web3.py v7 (snake_case: raw_transaction). On v6 use signed.rawTransaction.
"""
import json
import os
import sys

from web3 import Web3

RPC, PK, SETUP = os.environ["RPC"], os.environ["PK"], os.environ["SETUP"]
w3 = Web3(Web3.HTTPProvider(RPC))
acct = w3.eth.account.from_key(PK)
ME = acct.address
print("chain", w3.eth.chain_id, "block", w3.eth.block_number, "me", ME, "balance", w3.from_wei(w3.eth.get_balance(ME), "ether"))


def abi_fn(name, inputs=(), outputs=(), mutability="nonpayable"):
    """Minimal ABI entry: abi_fn('balanceOf', ['address'], ['uint256'], 'view')."""
    return {"type": "function", "name": name, "stateMutability": mutability,
            "inputs": [{"name": f"a{i}", "type": t} for i, t in enumerate(inputs)],
            "outputs": [{"name": "", "type": t} for t in outputs]}


def send(tx_or_fn, value=0, gas=None):
    """Sign and send a contract function call or a raw tx dict; wait for the receipt."""
    base = {"from": ME, "nonce": w3.eth.get_transaction_count(ME), "value": value, "chainId": w3.eth.chain_id}
    if gas:
        base["gas"] = gas
    tx = tx_or_fn.build_transaction(base) if hasattr(tx_or_fn, "build_transaction") else {**base, **tx_or_fn}
    if "gas" not in tx:
        tx["gas"] = w3.eth.estimate_gas(tx)
    if "gasPrice" not in tx and "maxFeePerGas" not in tx:
        tx["gasPrice"] = w3.eth.gas_price
    signed = acct.sign_transaction(tx)
    rcpt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(signed.raw_transaction))
    print("tx", rcpt.transactionHash.hex(), "status", rcpt.status, "gas", rcpt.gasUsed)
    if rcpt.status != 1:
        sys.exit("transaction reverted")
    return rcpt


def deploy(artifact_path, *args, value=0):
    """Deploy from a Foundry artifact: out/Reenter.sol/Reenter.json (run `forge build` first)."""
    art = json.load(open(artifact_path))
    factory = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]["object"])
    rcpt = send(factory.constructor(*args), value=value)
    print("deployed at", rcpt.contractAddress)
    return w3.eth.contract(address=rcpt.contractAddress, abi=art["abi"])


def storage(addr, n=8):
    for i in range(n):
        print(i, w3.eth.get_storage_at(addr, i).hex())


def raw_call(addr, signature, *encoded_args_hex):
    """eth_call with a hand-built selector: raw_call(t, 'owner()')."""
    data = Web3.keccak(text=signature)[:4].hex() + "".join(encoded_args_hex)
    return w3.eth.call({"to": addr, "data": "0x" + data.removeprefix("0x")})


# ------------------------------------------------------------------ challenge-specific part
setup = w3.eth.contract(address=Web3.to_checksum_address(SETUP), abi=[
    abi_fn("TARGET", [], ["address"], "view"),          # rename to the real getter
    abi_fn("isSolved", [], ["bool"], "view"),
])
TARGET = setup.functions.TARGET().call()
print("target", TARGET, "balance", w3.eth.get_balance(TARGET))
storage(TARGET)

target = w3.eth.contract(address=TARGET, abi=[
    abi_fn("owner", [], ["address"], "view"),
    abi_fn("setOwner", ["address"]),
    abi_fn("deposit", [], [], "payable"),
])

# 1. direct calls
# send(target.functions.setOwner(ME))
# send(target.functions.deposit(), value=w3.to_wei(0.1, "ether"))
# send({"to": TARGET, "data": "0xdeadbeef"})                       # raw calldata -> fallback()

# 2. attacker contract
# atk = deploy("out/Reenter.sol/Reenter.json", TARGET)
# send(atk.functions.pwn(), value=w3.to_wei(0.1, "ether"))

print("solved:", setup.functions.isSolved().call())
