# Crypto Protocol / Implementation Bugs

Scope: non-standard primitives, parser/format mistakes, broken key exchange, custom signatures, and protocol state machines where the implementation—not the underlying primitive—is the weakness.

### 1. Simple ECDSA — nullcon HackIM CTF Berlin 2025
- **Idea:** the implementation drops the `r*d` term from ECDSA signing, making signatures forgeable.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40402

### 2. Too Secure — CyBRICS CTF 2020
- **Idea:** an incorrectly specified commitment construction admits a second opening for the same commitment.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23942

### 3. Interlock — justCTF 2024 teaser
- **Idea:** exploit a custom key-exchange protocol’s MitM assumptions and timing boundary to interpose fresh keys.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39245

### 4. NSA basement — Crypto CTF 2019
- **Idea:** reverse the actual PyCryptodome implementation and exploit an incorrect assumption about RSA/OAEP parameters.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16424

### 5. Secret Server — HITCON CTF 2017 Quals
- **Idea:** non-standard PKCS#7 unpadding turns AES-CBC into a bit-flipping/forgery oracle.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/7975

### 6. Da Vinci — SEC-T CTF
- **Idea:** custom coprocessor register semantics and non-standard hash IV/padding handling reveal the actual key derivation.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/7513

### 7. Mersenne Mayhem — L3akCTF 2025
- **Idea:** algebraically simplify a custom modular “cryptosystem” and recover its hidden relation instead of attacking a standard primitive.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40344

### 8. revengery — Insomni’hack 2025
- **Idea:** misuse of ECDSA public-key recovery accepts attacker-controlled hash/signature inputs.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40253

### 9. Clouds — picoCTF 2021
- **Idea:** a custom round function built from bit reversal, XOR, and odd multiplication is invertible block by block.
- **Difficulty:** high
- **Link:** https://github.com/gov-ind/ctf-writeups/blob/main/2021/picoctf/clouds/clouds.md

### 10. Be careful with signatures — Ledger Donjon CTF 2020
- **Idea:** cryptographic signing APIs are fed predictable nonces from an unsuitable PRNG, breaking the intended one-time signature security.
- **Difficulty:** high
- **Link:** https://github.com/klassiker/ctf-writeups/blob/master/2020/ledger-donjon/secret-rng.md

### 11. Group Project — UIUCTF 2023
- **Idea:** choose a degenerate DH exponent that collapses the shared secret to a known value before AES encryption.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37372

### 12. Custom Cipher — TBTL CTF 2023
- **Idea:** audit a Feistel-like construction with attacker-controlled key tampering and an LCG-backed key schedule.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37083

### 13. Free Proxy — TUCTF 2023
- **Idea:** insert a man-in-the-middle into a custom RSA/AES handshake and re-encrypt traffic so both endpoints continue normally.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38312

### 14. Insights — Crypto CTF 2023
- **Idea:** recover a private RSA exponent because the key generator deterministically derives `d` from a public-size expression.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37439
