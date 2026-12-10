# Crypto that shows up in web challenges

Scripts: [../../../scripts/](../../../scripts/README.md) — `hash_ext.py`, `padding_oracle.py`, `jwt_forge.py`, `flask_session.py`.
Deeper maths: [crypto writeups](../../../02-writeups/other/crypto/writeups/). JWT/OAuth detail: [auth-jwt-oauth.md](auth-jwt-oauth.md).

## 0. Identify the blob first

| Looks like | It is | Go to |
|---|---|---|
| `eyJ…​.eyJ…​.sig` | JWT | §6 |
| `eyJ…​.Zxxxxx.sig` or `.eJw…​.Zxxxxx.sig` (3 parts, middle short) | Flask session (`.` prefix = zlib) | `flask_session.py` |
| `gAAAAA…` | Fernet (AES-CBC + HMAC, needs the key) | find the key |
| base64 → length multiple of 16 (or 8) bytes | block cipher: test ECB/CBC | §2–§4 |
| base64 → same length as the plaintext you control | stream / CTR / XOR | §5 |
| 32 / 40 / 64 hex chars next to your data | `md5`/`sha1`/`sha256(secret‖data)` | §1 |
| `rO0AB` · `AAEAAAD/` · `gASV`/`KGRw` · `a:2:{` `O:4:` · `YToy` | Java · .NET · pickle · PHP serialize · PHP serialize b64 | [deserialization.md](deserialization.md) |
| `$2y$10$…` · `$argon2id$` · `pbkdf2_sha256$` | bcrypt · argon2 · Django | crack or §7 |

First experiments (5 minutes): change one byte at the end → error message? Change one in the middle → what breaks?
Send the same input twice → same output (deterministic, no IV)? Send `A`×64 → repeated 16-byte blocks (ECB)?

## 1. Hash length extension — `sig = H(secret ‖ data)`

Works on md5, sha1, sha256, sha512 (not HMAC, not sha3, not `H(data ‖ secret)`).

```bash
python3 scripts/hash_ext.py sha256 <sig> 8-32 'user=guest' '&admin=1'
```

- You get: new sig + `data ‖ padding ‖ append`. Send the `url` form; the padding contains `%80` and NUL bytes.
- Unknown secret length → the script prints every length in the range; try them all.
- The app must tolerate the junk padding in the middle: parsers that take the **last** `key=value` win (`&admin=1` appended).
- `H(data ‖ secret)` → not extendable; look for a collision instead (md5: `fastcoll`).

## 2. ECB

**Detect:** long run of one char → identical ciphertext blocks.

**Cut and paste:** blocks are independent. Align the text so a block boundary falls where you want, then reorder/duplicate blocks.

```
email=AAAAAAAAAA | admin\x0b\x0b…(pad)  | &uid=10&role=     | user\x0c…
                   ^ craft this block     ^ make this end a block
final = [email…][&uid=10&role=][admin+pad]
```

**Byte-at-a-time decrypt** (oracle encrypts `your_input ‖ secret`):

```python
def ecb_decrypt(enc, bs=16):          # enc(bytes) -> ciphertext
    known = b""
    while True:
        padlen = bs - 1 - (len(known) % bs)
        prefix = b"A" * padlen
        blk = (len(known) // bs + 1) * bs
        target = enc(prefix)[:blk]
        for b in range(256):
            if enc(prefix + known + bytes([b]))[:blk] == target:
                known += bytes([b]); break
        else:
            return known          # ends with one stray \x01 (the pad byte): strip it
```

Random prefix in front of your input → first pad it to a block boundary (find the count that makes two of your blocks equal).

## 3. CBC bit flipping

`P[i] = D(C[i]) XOR C[i-1]` → flipping a byte in `C[i-1]` flips the same byte in `P[i]` (and destroys block `i-1`).

```python
ct = bytearray(ct)
for j, (old, new) in enumerate(zip(b"role=user ", b"role=admin")):
    ct[offset_in_prev_block + j] ^= old ^ new
```

- Target in the **first** plaintext block and you control the IV → flip the IV, nothing gets destroyed.
- Otherwise put a sacrificial block of padding before the target and accept that one garbage block.
- IV reused as key / IV returned in errors → recover the key: send `C1 ‖ 0 ‖ C1`, key = `P1 XOR P3`.

## 4. Padding oracle (CBC + PKCS#7 + a visible padding error)

Tell: different response for "bad padding" vs "bad data" (500 vs 403, `PaddingException`, `Invalid padding`, timing).

```python
from padding_oracle import decrypt, encrypt      # scripts/padding_oracle.py
pt = decrypt(oracle, iv + ct, block=16, workers=8)
forged = encrypt(oracle, b'{"admin":true}', 16)
```

~128 requests per byte on average. You can **forge** arbitrary plaintext too, with no key.

## 5. Stream ciphers, CTR, XOR

- Same key + same nonce twice → `C1 XOR C2 = P1 XOR P2`. One known plaintext gives the keystream: `KS = C XOR P`.
- No integrity → flip bits directly: `C[j] ^= old ^ new` (no garbage block, unlike CBC).
- Repeating-key XOR: key length by Hamming distance / known prefix (`CTF{`, `{"user`), then per-column frequency.
- AES-GCM nonce reuse → authentication key recovery ("forbidden attack"). Rare; search that name.

## 6. JWT quick list

```bash
python3 scripts/jwt_forge.py decode  $T
python3 scripts/jwt_forge.py none    $T '{"role":"admin"}'
python3 scripts/jwt_forge.py crack   $T -w ~/SecLists/Passwords/Leaked-Databases/rockyou.txt
python3 scripts/jwt_forge.py confuse $T '{"role":"admin"}' -p public.pem
python3 scripts/jwt_forge.py sign    $T '{"role":"admin"}' -k '' --header '{"kid":"../../../dev/null"}'
```

| Attack | Condition |
|---|---|
| `alg: none` (+ case variants), empty signature | library accepts unsigned tokens |
| Weak HS256 secret | `hashcat -m 16500 jwt.txt wordlist` |
| RS256 → HS256 confusion | verify(token, publicKey) without pinning `algorithms`; public key from `/jwks.json`, `/.well-known/`, TLS cert |
| `kid` path traversal | key read from a file: `../../dev/null` → empty key; or a file with known content |
| `kid` SQL injection | `x' UNION SELECT 'k'-- -` → sign with `k` |
| `jku` / `x5u` | server fetches the key set from your URL (host a JWKS; filter bypass via open redirect / `@`) |
| embedded `jwk` header | server trusts the key inside the token |
| signature not verified at all | app calls `decode()` instead of `verify()` → change the payload, keep any sig |
| ECDSA `r=s=0` | Java 15–18 (CVE-2022-21449) |
| Claims | `exp` not checked, `sub`/`role` trusted, `iss`/`aud` not pinned, token from another app/environment accepted |

Recover an RSA public key from two tokens when none is published: search `rsa_sign2n` / `jwt-key-recovery`.

## 7. Hashes and passwords

| Trick | Detail |
|---|---|
| PHP magic hashes (`==`) | `md5("240610708")`, `md5("QNKCDZO")` → `0e…` digits only → equal as numbers. sha1: `aaroZmOk`, `10932435112` |
| Arrays in PHP < 8 | `md5([])`, `sha1([])`, `strcmp([], "x")` → `NULL` → `a[]=1&b[]=2` passes `md5($a) == md5($b)` and `===` |
| Raw md5 → SQLi | `md5("ffifdyop", true)` starts with `'or'6` → `WHERE pass='<raw>'` is true |
| md5 collision (two different inputs, same hash) | `fastcoll` — when the check is `a != b && md5(a) === md5(b)` on strings |
| sha1 collision | SHAttered PDFs (two known files) |
| bcrypt truncates at 72 bytes | `bcrypt(long_prefix ‖ secret)` ignores the tail; some bindings also stop at a NUL byte |
| Hash without separator | `H(user ‖ role)`: `("ab","c")` = `("a","bc")` |
| CRC32 / Adler as a "MAC" | linear → forge |
| CBC-MAC with variable length | `tag(m1)` + crafted second message → forge |

hashcat modes: md5 `0` · sha1 `100` · sha256 `1400` · sha512 `1700` · bcrypt `3200` · JWT `16500` · NTLM `1000` · `md5($salt.$pass)` `20` · `sha256($salt.$pass)` `1420`.

## 8. Predictable "random"

| Source | Break it |
|---|---|
| PHP `mt_rand()` / `rand()` (same since 7.1) | one or a few outputs → seed with **php_mt_seed** (32-bit seed) |
| PHP `uniqid()` | microsecond timestamp in hex → brute a small window around the server `Date` |
| Python `random` | 624 consecutive 32-bit outputs → full state (`randcrack`); `random.seed(int(time.time()))` → brute the second |
| JS `Math.random()` | xorshift128+: a handful of outputs → predict (search `v8 randomness predictor`) |
| Java `java.util.Random` | 48-bit LCG: two `nextInt()` outputs → seed |
| `srand(time())` / seeded with PID | brute the seed |
| UUIDv1 | timestamp + MAC: neighbours are guessable ("sandwich attack": request one before and one after) |
| MongoDB ObjectId | timestamp(4) + random(5, per process) + counter(3) → guess the next |
| Reset tokens = `md5(time())`, `md5(email)`, base64(user:timestamp) | recompute it |

Safe (don't waste time): `secrets`, `os.urandom`, `random_bytes`, `crypto.randomBytes`, `SecureRandom`, UUIDv4.

## 9. Quick shell

```bash
echo -n 'data' | openssl dgst -sha256 -hmac 'key'
echo 'b64' | base64 -d | xxd | head
openssl enc -aes-128-cbc -d -K <hexkey> -iv <hexiv> -in ct.bin
openssl rsa -pubin -in pub.pem -text -noout          # modulus size; small n → factor it
openssl x509 -in cert.pem -pubkey -noout > pub.pem    # public key for JWT confusion
```
