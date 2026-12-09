# ECC / ECDSA / DSA

Scope: elliptic-curve and DSA-family failures: reused/related nonces, biased randomness, invalid-curve behavior, small subgroups, and signature-verification mistakes.

### 1. ECDSA Implementation — Tenable CTF 2021
- **Idea:** reused ECDSA nonce lets two signatures reveal the private key.
- **Difficulty:** medium
- **Link:** https://github.com/CTF-STeam/ctf-writeups/tree/master/2021/TenableCTF#ecdsa-implementation-crypto---225-pts

### 2. speedy-signatures — redpwnCTF 2020
- **Idea:** signatures use nonces within a small distance; enumerate the bounded difference and solve the resulting equations.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21895

### 3. Disastrous Security Apparatus — CSAW CTF Final 2018
- **Idea:** Python PRNG leakage exposes DSA signing nonces, enabling private-key recovery and forgery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/12495

### 4. Public Key Infrastructure — CONFidence CTF Teaser 2017
- **Idea:** a home-grown DSA-like verifier permits degenerate values and deterministic nonce construction, allowing a forged admin signature.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/6172

### 5. Simple ECDSA — recent CTF
- **Idea:** an incorrectly optimized ECDSA equation removes a required security relation, permitting signature forgery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40402

### 6. Verifier2 — Midnight Sun CTF 2020 Quals
- **Idea:** timestamp-derived signing randomness makes the ECDSA nonce predictable enough to recover the key.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/19432

### 7. Curved — VolgaCTF 2017 Quals
- **Idea:** solve a weak elliptic-curve/discrete-log construction instead of a secure standard curve.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/6115

### 8. real_ec — Pwn2Win CTF 2019
- **Idea:** the scalar is drawn from a small space; precomputation and meet-in-the-middle recover the hidden values.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/18005

### 9. RSA CTF Challenge — Google CTF 2017 Quals
- **Idea:** low-exponent signature forgery illustrates the same verification-padding failure pattern in RSA signatures.
- **Difficulty:** high
- **Link:** https://karabut.com/google-ctf-2017-quals-rsa-ctf-challenge-writeup.html

### 10. revengery — Insomni'hack 2025
- **Idea:** abuse unchecked ECDSA public-key recovery inputs to force a chosen signer address.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40253

### 11. Memory Safe ECDSA — TBTL CTF 2023
- **Idea:** audit custom Rust ECDSA signing and verification for mismatched scalar/hash handling and forge the target signature.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37086

### 12. Baby crypto revisited — LINE CTF 2022
- **Idea:** recover the ECDSA private key from many signatures with known nonce high bits using a Hidden Number Problem lattice attack.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32659

### 13. CurveCrypto — zer0pts CTF 2022
- **Idea:** exploit a short-pad relation in an elliptic-curve encryption construction and recover the hidden message with small roots.
- **Difficulty:** high
- **Link:** https://sebven.com/ctf/overview-2022.html
