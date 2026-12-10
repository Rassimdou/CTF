#!/usr/bin/env python3
"""Offline EVM calculator. Needs only pycryptodome (keccak). No RPC, no web3.

  evmtool.py keccak <text|0xhex>                 keccak256 of a string or of hex bytes
  evmtool.py selector 'transfer(address,uint256)'   4-byte function selector
  evmtool.py topic 'Transfer(address,address,uint256)'   32-byte event topic
  evmtool.py slot-map <key> <slot> [type]        storage slot of mapping[key]; type: address|uint|bytes32|string (default: guess)
  evmtool.py slot-array <slot> <index> [size]    slot of element <index> of a dynamic array (size = slots per element)
  evmtool.py array-index <slot> <target_slot>    index that makes array[index] land on <target_slot> (arbitrary write)
  evmtool.py create <deployer> <nonce>           address of a CREATE deployment
  evmtool.py create2 <deployer> <salt> <init_code_hex | 0xhash --hash>   address of a CREATE2 deployment
  evmtool.py addr <private_key>                  address (and public key) of a private key
  evmtool.py checksum <address>                  EIP-55 checksummed form
  evmtool.py eth-msg-hash <0x32-byte-hash>       hash signed by personal_sign / toEthSignedMessageHash
  evmtool.py recover <z> <r> <s> <v>             signer address of a signature (ecrecover)
  evmtool.py malleate <r> <s> <v>                the second valid signature for the same message
  evmtool.py nonce-reuse <r> <s1> <z1> <s2> <z2> private key from two signatures sharing r
  evmtool.py selectors-in <file|0xhex>           selectors found in runtime bytecode (PUSH4 … EQ)
  evmtool.py decode <0xhex>                      show a 32-byte word as int, address, ascii
  evmtool.py calldata 'f(address,uint256[],bytes)' <arg>...   ABI-encode a call (cast calldata without Foundry); arrays as [1,2,3]
  evmtool.py abi-encode 'address,uint256' <arg>...            same without the selector (constructor args)
  evmtool.py initcode <runtime_hex>              wrap runtime bytecode into deployable init code
  evmtool.py minimal-proxy <implementation>      EIP-1167 clone: runtime and init code
  evmtool.py selftest
"""
import re
import sys

from Crypto.Hash import keccak as _keccak

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def keccak(b: bytes) -> bytes:
    return _keccak.new(digest_bits=256, data=b).digest()


def to_int(x) -> int:
    if isinstance(x, int):
        return x
    x = x.strip()
    return int(x, 16) if x.lower().startswith("0x") else int(x)


def hexbytes(x: str) -> bytes:
    x = x.strip()
    x = x[2:] if x.lower().startswith("0x") else x
    return bytes.fromhex(x)


def pad32(n: int) -> bytes:
    return (n % (1 << 256)).to_bytes(32, "big")


def h(b: bytes) -> str:
    return "0x" + b.hex()


# ---------------------------------------------------------------- encoding helpers
def selector(sig: str) -> str:
    return h(keccak(sig.replace(" ", "").encode())[:4])


def topic(sig: str) -> str:
    return h(keccak(sig.replace(" ", "").encode()))


def slot_map(key: str, slot, typ: str = "") -> str:
    """keccak(pad32(key) ‖ pad32(slot)); string/bytes keys are not padded."""
    slot = to_int(slot)
    if not typ:
        typ = "hex" if key.lower().startswith("0x") else ("uint" if key.lstrip("-").isdigit() else "string")
    if typ == "string":
        kb = key.encode()
    elif typ == "bytes":
        kb = hexbytes(key)
    elif typ == "bytes32":
        kb = hexbytes(key).ljust(32, b"\0")
    else:                                   # address, uint, hex
        kb = pad32(to_int(key))
    return h(keccak(kb + pad32(slot)))


def slot_array(slot, index, size=1) -> str:
    base = int.from_bytes(keccak(pad32(to_int(slot))), "big")
    return h(pad32(base + to_int(index) * to_int(size)))


def array_index(slot, target) -> str:
    base = int.from_bytes(keccak(pad32(to_int(slot))), "big")
    return hex((to_int(target) - base) % (1 << 256))


def _rlp_bytes(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    if len(b) < 56:
        return bytes([0x80 + len(b)]) + b
    ln = len(b).to_bytes((len(b).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(ln)]) + ln + b


def create(deployer: str, nonce) -> str:
    nonce = to_int(nonce)
    nb = b"" if nonce == 0 else nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
    body = _rlp_bytes(hexbytes(deployer)) + _rlp_bytes(nb)
    return checksum(h(keccak(bytes([0xC0 + len(body)]) + body)[12:]))


def create2(deployer: str, salt: str, init: str, is_hash: bool = False) -> str:
    code_hash = hexbytes(init) if is_hash else keccak(hexbytes(init))
    return checksum(h(keccak(b"\xff" + hexbytes(deployer) + pad32(to_int(salt)) + code_hash)[12:]))


def checksum(addr: str) -> str:
    a = addr.lower().replace("0x", "").rjust(40, "0")
    d = keccak(a.encode()).hex()
    return "0x" + "".join(c.upper() if int(d[i], 16) >= 8 else c for i, c in enumerate(a))


# ---------------------------------------------------------------- secp256k1
def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def _mul(k, pt=G):
    r = None
    k %= N
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def pub_to_addr(pt) -> str:
    return checksum(h(keccak(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:]))


def addr_of(priv) -> str:
    return pub_to_addr(_mul(to_int(priv)))


def sign(z, d, k):
    """Deterministic helper for tests: returns (r, s, v) with v in {27, 28}. Not for real keys."""
    z, d, k = to_int(z), to_int(d), to_int(k)
    R = _mul(k)
    r = R[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    return r, s, 27 + (R[1] & 1)


def recover(z, r, s, v) -> str:
    z, r, s, v = to_int(z), to_int(r), to_int(s), to_int(v)
    v = v - 27 if v >= 27 else v
    y = pow((pow(r, 3, P) + 7) % P, (P + 1) // 4, P)
    if y & 1 != v & 1:
        y = P - y
    ri = pow(r, -1, N)
    q = _add(_mul(s * ri % N, (r, y)), _mul(-z * ri % N))
    return pub_to_addr(q)


def malleate(r, s, v):
    r, s, v = to_int(r), to_int(s), to_int(v)
    return r, N - s, (v ^ 1) if v < 27 else 27 + ((v - 27) ^ 1)


def nonce_reuse(r, s1, z1, s2, z2):
    """Two signatures with the same r (same k). Returns candidate private keys (sign ambiguity of s)."""
    r, s1, z1, s2, z2 = map(to_int, (r, s1, z1, s2, z2))
    out = []
    for a, b in ((s1, s2), (s1, N - s2), (N - s1, s2), (N - s1, N - s2)):
        if (a - b) % N == 0:
            continue
        k = (z1 - z2) * pow(a - b, -1, N) % N
        d = (a * k - z1) * pow(r, -1, N) % N
        if d and (_mul(k)[0] % N) == r and d not in out:
            out.append(d)
    return out


def eth_msg_hash(hash32: str) -> str:
    return h(keccak(b"\x19Ethereum Signed Message:\n32" + hexbytes(hash32).rjust(32, b"\0")))


# ---------------------------------------------------------------- bytecode
def selectors_in(code: bytes):
    """Walk the opcodes (skipping PUSH data) and report PUSH4 x immediately followed by EQ, or DUP/EQ variants."""
    found, i = [], 0
    while i < len(code):
        op = code[i]
        if 0x60 <= op <= 0x7F:
            n = op - 0x5F
            nxt = code[i + 5:i + 7]                 # "PUSH4 sel EQ" (new solc) or "PUSH4 sel DUP2 EQ" (old solc)
            if op == 0x63 and (nxt[:1] == b"\x14" or nxt == b"\x81\x14"):
                sel = code[i + 1:i + 5].hex()
                if sel not in found:
                    found.append(sel)
            i += 1 + n
        else:
            i += 1
    return found


def decode_word(x: str):
    b = hexbytes(x).rjust(32, b"\0")[-32:]
    n = int.from_bytes(b, "big")
    txt = b.strip(b"\0")
    return {
        "uint": n,
        "int": n - (1 << 256) if n >> 255 else n,
        "address": checksum(h(b[12:])),
        "ascii": txt.decode("ascii", "replace") if txt and all(32 <= c < 127 for c in txt) else None,
    }


# ---------------------------------------------------------------- self-test
# ---------------------------------------------------------------- ABI encoding (no tuples)
def _split_top(x: str):
    out, depth, cur = [], 0, ""
    for ch in x:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += ch in "[("
        depth -= ch in "])"
        cur += ch
    if cur.strip() or out:
        out.append(cur)
    return [o.strip() for o in out]


def _arr(t: str):
    m = re.fullmatch(r"(.+)\[(\d*)\]", t)
    return (m.group(1), int(m.group(2)) if m.group(2) else None) if m else None


def _is_dyn(t: str) -> bool:
    if t in ("bytes", "string"):
        return True
    a_ = _arr(t)
    return bool(a_) and (a_[1] is None or _is_dyn(a_[0]))


def _enc(t: str, v) -> bytes:
    a_ = _arr(t)
    if a_:
        items = _split_top(v.strip()[1:-1]) if isinstance(v, str) else list(v)
        if a_[1] is not None and len(items) != a_[1]:
            raise ValueError(f"{t} needs {a_[1]} items")
        body = abi_encode([a_[0]] * len(items), items)
        return body if a_[1] is not None else pad32(len(items)) + body
    if t in ("bytes", "string"):
        raw = hexbytes(v) if t == "bytes" and re.fullmatch(r"0x([0-9a-fA-F]{2})*", v) else v.encode()
        return pad32(len(raw)) + raw + b"\x00" * (-len(raw) % 32)
    if t == "address":
        return pad32(to_int(v))
    if t == "bool":
        return pad32(1 if str(v).lower() in ("1", "true") else 0)
    if t.startswith("uint"):
        return pad32(to_int(v))
    if t.startswith("int"):
        return pad32(int(str(v), 0) % (1 << 256))          # two's complement
    if re.fullmatch(r"bytes\d+", t):
        raw = hexbytes(v) if str(v).startswith("0x") else str(v).encode()
        if len(raw) > int(t[5:]):
            raise ValueError(f"value too long for {t}")
        return raw + b"\x00" * (32 - len(raw))                # fixed bytes are LEFT-aligned
    raise ValueError("unsupported type " + t)


def abi_encode(types, values) -> bytes:
    if len(types) != len(values):
        raise ValueError(f"expected {len(types)} arguments, got {len(values)}")
    encs = [_enc(t, v) for t, v in zip(types, values)]
    head_len = sum(32 if _is_dyn(t) else len(e) for t, e in zip(types, encs))
    head, tail = b"", b""
    for t, e in zip(types, encs):
        if _is_dyn(t):
            head += pad32(head_len + len(tail))
            tail += e
        else:
            head += e
    return head + tail


def calldata(sig: str, args) -> str:
    types = _split_top(sig[sig.index("(") + 1:sig.rindex(")")])
    return selector(sig) + abi_encode(types, list(args)).hex()


# ---------------------------------------------------------------- raw bytecode helpers
def initcode(runtime: str) -> str:
    """PUSH len, PUSH 12, PUSH 0, CODECOPY, PUSH len, PUSH 0, RETURN, then the runtime itself."""
    rt = hexbytes(runtime)
    if len(rt) > 255:
        raise ValueError("runtime longer than 255 bytes: use a compiler")
    n = "%02x" % len(rt)
    return "0x60" + n + "600c600039" + "60" + n + "6000f3" + rt.hex()


def minimal_proxy(impl: str):
    a_ = "%040x" % to_int(impl)
    rt = "363d3d373d3d3d363d73" + a_ + "5af43d82803e903d91602b57fd5bf3"
    return "0x" + rt, "0x3d602d80600a3d3981f3" + rt


def _run_init(code: bytes) -> bytes:
    """Tiny interpreter: just enough opcodes to execute init code and return what it deploys."""
    st, mem, pc = [], bytearray(4096), 0
    while pc < len(code):
        op = code[pc]
        pc += 1
        if op == 0x5F or op == 0x3D:                          # PUSH0, RETURNDATASIZE (0 here)
            st.append(0)
        elif 0x60 <= op <= 0x7F:
            n = op - 0x5F
            st.append(int.from_bytes(code[pc:pc + n], "big"))
            pc += n
        elif 0x80 <= op <= 0x8F:
            st.append(st[-(op - 0x7F)])
        elif op == 0x52:
            o, v = st.pop(), st.pop()
            mem[o:o + 32] = pad32(v)
        elif op == 0x53:
            o, v = st.pop(), st.pop()
            mem[o] = v & 0xFF
        elif op == 0x39:
            d, o, n = st.pop(), st.pop(), st.pop()
            mem[d:d + n] = code[o:o + n].ljust(n, b"\x00")
        elif op == 0xF3:
            o, n = st.pop(), st.pop()
            return bytes(mem[o:o + n])
        else:
            raise ValueError("opcode 0x%02x not supported by the mini interpreter" % op)
    return b""




def selftest():
    assert selector("transfer(address,uint256)") == "0xa9059cbb"
    assert selector("isSolved()") == "0x64d98f6e"
    assert topic("Transfer(address,address,uint256)").startswith("0xddf252ad1be2c89b")
    assert slot_array(0, 0) == "0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
    assert slot_map("0x0000000000000000000000000000000000000001", 0) == \
        "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d"
    # array[index] wraps onto slot 1
    idx = to_int(array_index(5, 1))
    assert (int.from_bytes(keccak(pad32(5)), "big") + idx) % (1 << 256) == 1
    assert create("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", 0).lower() == "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"
    assert create("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", 1).lower() == "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8"
    # EIP-1014 example vectors
    assert create2("0x" + "00" * 20, "0x0", "0x00") == "0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38"
    assert create2("0xdeadbeef00000000000000000000000000000000", "0x0", "0x00") == \
        "0xB928f69Bb1D91Cd65274e3c79d8986362984fDA3"
    # anvil / hardhat default account 0
    d0 = 0xAC0974BEC39A17E36BA4A6B4D238FF944BACB478CBED5EFCAE784D7BF4F2FF80
    assert addr_of(d0) == "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    assert checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed") == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"   # EIP-55 vector
    # sign / recover / malleability / nonce reuse
    z1, z2, k = int.from_bytes(keccak(b"one"), "big"), int.from_bytes(keccak(b"two"), "big"), 0x1234567890ABCDEF
    r, s1, v1 = sign(z1, d0, k)
    r2, s2, _ = sign(z2, d0, k)
    assert r == r2 and recover(z1, r, s1, v1) == addr_of(d0)
    assert recover(z1, *malleate(r, s1, v1)) == addr_of(d0)
    assert d0 in nonce_reuse(r, s1, z1, s2, z2)
    assert d0 in nonce_reuse(r, N - s1, z1, s2, z2)          # one signature given in its other (low/high s) form
    # selector scan: DUP1 PUSH4 a9059cbb EQ PUSH2 0010 JUMPI, plus a PUSH32 that contains 63…14 as data
    code = bytes.fromhex("8063a9059cbb1461001057" + "7f" + "63deadbeef14" + "00" * 26)
    assert selectors_in(code) == ["a9059cbb"]
    assert decode_word("0x" + "00" * 12 + "f39fd6e51aad88f6f4ce6ab8827279cfffb92266")["address"] == addr_of(d0)
    # ABI encoding: the three worked examples of the Solidity ABI specification
    assert calldata("baz(uint32,bool)", ["69", "true"]) == "0xcdcd77c0" + pad32(69).hex() + pad32(1).hex()
    w = lambda *xs: "".join(pad32(x).hex() if isinstance(x, int) else x for x in xs)
    assert calldata("sam(bytes,bool,uint256[])", ["dave", "true", "[1,2,3]"]) == \
        "0xa5643bf2" + w(0x60, 1, 0xA0, 4, b"dave".hex().ljust(64, "0"), 3, 1, 2, 3)
    assert calldata("f(uint256,uint32[],bytes10,bytes)", ["0x123", "[0x456,0x789]", "1234567890", "Hello, world!"]) == \
        "0x8be65246" + w(0x123, 0x80, b"1234567890".hex().ljust(64, "0"), 0xE0, 2, 0x456, 0x789, 13,
                         b"Hello, world!".hex().ljust(64, "0"))
    assert calldata("transfer(address,uint256)", ["0x" + "11" * 20, "5"]) == \
        "0xa9059cbb" + "00" * 12 + "11" * 20 + pad32(5).hex()
    assert _enc("int64", "-2") == b"\xff" * 31 + b"\xfe"
    # raw bytecode: the wrappers really deploy what they claim
    assert initcode("0x602a60005260206000f3") == "0x600a600c600039600a6000f3602a60005260206000f3"
    for rt in ("602a60005260206000f3", "fe", "60006000fd", "600160005260206000f3"):
        assert _run_init(hexbytes(initcode("0x" + rt))).hex() == rt
    assert _run_init(hexbytes("0x602a60005260206000f3")) == pad32(42)            # the 10-byte solver returns 42
    prt, pinit = minimal_proxy("0xbebebebebebebebebebebebebebebebebebebebe")
    assert len(hexbytes(prt)) == 45 and _run_init(hexbytes(pinit)) == hexbytes(prt)
    assert _run_init(hexbytes("0x60fe60005360016000f3")) == b"\xfe"
    print("selftest OK")


def main(a):
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    c, r = a[0], a[1:]
    if c == "keccak":
        print(h(keccak(hexbytes(r[0]) if re.fullmatch(r"0x([0-9a-fA-F]{2})*", r[0]) else r[0].encode())))
    elif c == "selector":
        print(selector(r[0]))
    elif c == "topic":
        print(topic(r[0]))
    elif c == "slot-map":
        print(slot_map(r[0], r[1], r[2] if len(r) > 2 else ""))
    elif c == "slot-array":
        print(slot_array(r[0], r[1], r[2] if len(r) > 2 else 1))
    elif c == "array-index":
        print(array_index(r[0], r[1]))
    elif c == "create":
        print(create(r[0], r[1]))
    elif c == "create2":
        print(create2(r[0], r[1], r[2], "--hash" in r))
    elif c == "addr":
        pt = _mul(to_int(r[0] if r[0].startswith("0x") else "0x" + r[0]))
        print(pub_to_addr(pt))
        print("pubkey 0x04%064x%064x" % pt)
    elif c == "checksum":
        print(checksum(r[0]))
    elif c == "eth-msg-hash":
        print(eth_msg_hash(r[0]))
    elif c == "recover":
        print(recover(*r[:4]))
    elif c == "malleate":
        rr, ss, vv = malleate(*r[:3])
        print("r 0x%064x\ns 0x%064x\nv %d" % (rr, ss, vv))
    elif c == "nonce-reuse":
        keys = nonce_reuse(*r[:5])
        for d in keys:
            print("private key 0x%064x  address %s" % (d, addr_of(d)))
        if not keys:
            print("no key found: are the two r values really equal, and z the exact signed hashes?")
            return 1
    elif c == "selectors-in":
        try:
            data = open(r[0]).read().strip()
        except OSError:
            data = r[0]
        for s in selectors_in(hexbytes(data)):
            print("0x" + s)
    elif c == "decode":
        for k_, v_ in decode_word(r[0]).items():
            if v_ is not None:
                print(f"{k_:8} {v_}")
    elif c == "calldata":
        print(calldata(r[0], r[1:]))
    elif c == "abi-encode":
        print("0x" + abi_encode(_split_top(r[0]), r[1:]).hex())
    elif c == "initcode":
        print(initcode(r[0]))
    elif c == "minimal-proxy":
        rt_, init_ = minimal_proxy(r[0])
        print("runtime ", rt_)
        print("initcode", init_)
    elif c == "selftest":
        selftest()
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
