#!/usr/bin/env python3
"""Talk to an EVM chain with nothing but Python + pycryptodome (no Foundry, no web3).

Environment: RPC (or ETH_RPC_URL), PK (private key), SETUP (optional).   ./htb_chain.py prints them.

  chain.py info                                   chain id, block, my address, balance, nonce
  chain.py solved                                 call isSolved() on $SETUP
  chain.py call <to> 'balanceOf(address)' <arg>…  eth_call; prints the raw return and each 32-byte word decoded
  chain.py send <to> 'transfer(address,uint256)' <arg>… [--value 1ether] [--gas 60000]
  chain.py send <to> --data 0x…  [--value …]      raw calldata; `chain.py send <to> --value 1wei` = plain ETH transfer
  chain.py deploy 0x<init code> [--value …]       contract creation from raw bytecode (see evmtool.py initcode)
  chain.py storage <addr> <slot> [count]          eth_getStorageAt, `count` consecutive slots
  chain.py balance <addr> | code <addr> | nonce <addr>
  chain.py logs <addr>                            every log of the address since block 0
  chain.py tx <hash> | receipt <hash> | block <number|latest>
  chain.py history                                every transaction of every block (small CTF chains only)
  chain.py rpc <method> '[json params]'           anything else, e.g.  chain.py rpc anvil_setBalance '["0x…","0x56BC75E2D63100000"]'
  chain.py selftest                               offline: signing checked against the EIP-155 example

Values: 1ether, 0.5ether, 3gwei, 100wei or a plain number of wei.  Arguments: as for `evmtool.py calldata`.
Transactions are legacy (type 0, EIP-155), signed locally with a deterministic RFC 6979 nonce.
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evmtool as E                                                     # noqa: E402


# ---------------------------------------------------------------- RLP + signing
def rlp(x) -> bytes:
    if isinstance(x, (list, tuple)):
        body = b"".join(rlp(i) for i in x)
        if len(body) < 56:
            return bytes([0xC0 + len(body)]) + body
        ln = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(ln)]) + ln + body
    if isinstance(x, int):
        x = b"" if x == 0 else x.to_bytes((x.bit_length() + 7) // 8, "big")
    return E._rlp_bytes(x)


def rfc6979_k(z: int, d: int) -> int:
    hz, xd = (z % E.N).to_bytes(32, "big"), d.to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + xd + hz, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + xd + hz, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < E.N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_tx(priv: int, nonce, gas_price, gas, to, value, data: bytes, chain_id):
    """Returns (raw transaction bytes, signing hash, r, s, v)."""
    to_b = E.hexbytes(to) if to else b""
    z = int.from_bytes(E.keccak(rlp([nonce, gas_price, gas, to_b, value, data, chain_id, 0, 0])), "big")
    r, s, v = E.sign(z, priv, rfc6979_k(z, priv))
    if s > E.N // 2:                                                    # EIP-2: nodes reject high s
        s, v = E.N - s, 55 - v
    v_out = (v - 27) + 35 + 2 * chain_id
    return rlp([nonce, gas_price, gas, to_b, value, data, v_out, r, s]), z, r, s, v


# ---------------------------------------------------------------- JSON-RPC
def rpc(method, params=None):
    url = os.environ.get("RPC") or os.environ.get("ETH_RPC_URL")
    if not url:
        sys.exit("set RPC (or ETH_RPC_URL) first")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        out = json.load(resp)
    if out.get("error"):
        raise RuntimeError(f"{method}: {out['error'].get('message')} {out['error'].get('data', '')}".strip())
    return out.get("result")


def my_key() -> int:
    pk = os.environ.get("PK") or os.environ.get("PRIVATE_KEY")
    if not pk:
        sys.exit("set PK (private key) first")
    return int(pk, 16)


def parse_value(v: str) -> int:
    v = v.strip().lower()
    for unit, mul in (("ether", 10**18), ("eth", 10**18), ("gwei", 10**9), ("wei", 1)):
        if v.endswith(unit):
            num = v[:-len(unit)]
            if "." in num:
                whole, frac = num.split(".")
                return int(whole or 0) * mul + int(frac.ljust(len(str(mul)) - 1, "0")[:len(str(mul)) - 1] or 0)
            return int(num) * mul
    return int(v, 0)


def fmt_eth(wei: int) -> str:
    return f"{wei} wei ({wei / 10**18:.6f} ether)"


def show_return(raw: str):
    print(raw)
    data = E.hexbytes(raw)
    if len(data) >= 4 and data[:4] == bytes.fromhex("08c379a0") and len(data) >= 68:
        n = int.from_bytes(data[36:68], "big")
        print("revert reason:", data[68:68 + n].decode(errors="replace"))
        return
    if data and len(data) % 32 == 0:
        for i in range(0, len(data), 32):
            d = E.decode_word("0x" + data[i:i + 32].hex())
            extra = " ".join(f"{k}={v}" for k, v in d.items() if v is not None and k != "hex")
            print(f"  [{i // 32}] {extra}")


def pop_opt(args, name, default=None):
    if name in args:
        i = args.index(name)
        if i + 1 >= len(args):
            sys.exit(f"{name} needs a value")
        val = args[i + 1]
        del args[i:i + 2]
        return val
    return default


def build_data(args) -> bytes:
    raw = pop_opt(args, "--data")
    if raw is not None:
        return E.hexbytes(raw)
    if not args:
        return b""
    return E.hexbytes(E.calldata(args[0].split(")")[0] + ")", args[1:]))


def transact(to, data: bytes, value: int, gas=None):
    priv = my_key()
    me = E.addr_of(priv)
    chain_id = int(rpc("eth_chainId"), 16)
    nonce = int(rpc("eth_getTransactionCount", [me, "pending"]), 16)
    gas_price = int(rpc("eth_gasPrice"), 16) * 11 // 10 + 1
    call = {"from": me, "data": "0x" + data.hex(), "value": hex(value)}
    if to:
        call["to"] = to
    if gas is None:
        try:
            gas = int(rpc("eth_estimateGas", [call]), 16) * 13 // 10 + 10000
        except RuntimeError as e:
            print(f"[!] simulation fails ({e}). Not sent. Force it with --gas <limit>.")
            return None
    raw, *_ = sign_tx(priv, nonce, gas_price, gas, to, value, data, chain_id)
    txh = rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
    print("tx", txh)
    for _ in range(120):
        rc = rpc("eth_getTransactionReceipt", [txh])
        if rc:
            ok = int(rc["status"], 16) == 1
            print("status", "SUCCESS" if ok else "REVERTED", "| gas used", int(rc["gasUsed"], 16), "| block", int(rc["blockNumber"], 16))
            if rc.get("contractAddress"):
                print("deployed at", E.checksum(rc["contractAddress"]))
            for lg in rc.get("logs", []):
                print("  log", lg["address"], " ".join(lg["topics"]), lg["data"])
            return rc
        time.sleep(0.5)
    print("no receipt after 60 s (still pending?)")
    return None


# ---------------------------------------------------------------- commands
def selftest():
    # EIP-155 worked example
    priv = int("46" * 32, 16)
    raw, z, r, s, v = sign_tx(priv, 9, 20 * 10**9, 21000, "0x" + "35" * 20, 10**18, b"", 1)
    assert "%064x" % z == "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53", "signing hash"
    assert r == 18515461264373351373200002665853028612451056578545711640558177340181847433846, "r"
    assert s == 46948507304638947509940763649030358759909902576025900602547168820602576006531, "s"
    assert raw.hex().startswith("f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080" + "25")
    assert E.recover(z, r, s, v) == E.addr_of(priv)
    assert rlp([b"cat", b"dog"]).hex() == "c88363617483646f67" and rlp(1024).hex() == "820400" and rlp(0) == b"\x80"
    assert parse_value("1ether") == 10**18 and parse_value("0.5ether") == 5 * 10**17 and parse_value("3gwei") == 3 * 10**9
    assert parse_value("100wei") == 100 and parse_value("0x10") == 16
    print("selftest OK")


def main(a):
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    c, r = a[0], list(a[1:])
    if c == "selftest":
        selftest()
    elif c == "info":
        me = E.addr_of(my_key())
        print("chain id", int(rpc("eth_chainId"), 16), "| block", int(rpc("eth_blockNumber"), 16))
        print("me      ", me)
        print("balance ", fmt_eth(int(rpc("eth_getBalance", [me, "latest"]), 16)))
        print("nonce   ", int(rpc("eth_getTransactionCount", [me, "latest"]), 16))
    elif c == "solved":
        setup = (r[0] if r else os.environ.get("SETUP")) or sys.exit("set SETUP or pass the address")
        out = rpc("eth_call", [{"to": setup, "data": "0x64d98f6e"}, "latest"])
        print("isSolved():", bool(int(out, 16)) if out and out != "0x" else out)
    elif c == "call":
        value = parse_value(pop_opt(r, "--value", "0"))
        frm = pop_opt(r, "--from")
        to = r.pop(0)
        call = {"to": to, "data": "0x" + build_data(r).hex(), "value": hex(value)}
        if frm or os.environ.get("PK"):
            call["from"] = frm or E.addr_of(my_key())
        try:
            show_return(rpc("eth_call", [call, "latest"]))
        except RuntimeError as e:
            print("reverted:", e)
            return 1
    elif c == "send":
        value = parse_value(pop_opt(r, "--value", "0"))
        gas = pop_opt(r, "--gas")
        to = r.pop(0)
        rc = transact(to, build_data(r), value, int(gas) if gas else None)
        return 0 if rc and int(rc["status"], 16) == 1 else 1
    elif c == "deploy":
        value = parse_value(pop_opt(r, "--value", "0"))
        gas = pop_opt(r, "--gas")
        rc = transact(None, E.hexbytes(r[0]), value, int(gas) if gas else None)
        return 0 if rc and int(rc["status"], 16) == 1 else 1
    elif c == "storage":
        start, count = E.to_int(r[1]), int(r[2]) if len(r) > 2 else 1
        for i in range(count):
            word = rpc("eth_getStorageAt", [r[0], hex(start + i), "latest"])
            d = E.decode_word(word)
            print(f"slot {start + i if start < 1 << 32 else hex(start + i)}: {word}" + (f"   ascii={d['ascii']!r}" if d.get("ascii") else ""))
    elif c == "balance":
        print(fmt_eth(int(rpc("eth_getBalance", [r[0], "latest"]), 16)))
    elif c == "nonce":
        print(int(rpc("eth_getTransactionCount", [r[0], "latest"]), 16))
    elif c == "code":
        code = rpc("eth_getCode", [r[0], "latest"])
        print(code)
        print(f"# {len(E.hexbytes(code))} bytes; selectors:", " ".join("0x" + s for s in E.selectors_in(E.hexbytes(code))), file=sys.stderr)
    elif c == "logs":
        for lg in rpc("eth_getLogs", [{"fromBlock": "0x0", "toBlock": "latest", "address": r[0]}]):
            print("block", int(lg["blockNumber"], 16), "tx", lg["transactionHash"])
            for t in lg["topics"]:
                print("   topic", t)
            print("   data ", lg["data"])
    elif c == "tx":
        print(json.dumps(rpc("eth_getTransactionByHash", [r[0]]), indent=2))
    elif c == "receipt":
        print(json.dumps(rpc("eth_getTransactionReceipt", [r[0]]), indent=2))
    elif c == "block":
        n = r[0] if r else "latest"
        print(json.dumps(rpc("eth_getBlockByNumber", [n if n == "latest" else hex(int(n, 0)), True]), indent=2))
    elif c == "history":
        for n in range(int(rpc("eth_blockNumber"), 16) + 1):
            blk = rpc("eth_getBlockByNumber", [hex(n), True])
            for t in blk["transactions"]:
                print(f"block {n} ts {int(blk['timestamp'], 16)} {t['hash']}\n   from {t['from']} to {t.get('to')} value {int(t['value'], 16)}\n   input {t['input'][:202]}{'…' if len(t['input']) > 202 else ''}")
    elif c == "rpc":
        print(json.dumps(rpc(r[0], json.loads(r[1]) if len(r) > 1 else []), indent=2))
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
