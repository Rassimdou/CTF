# ZK / Commitments / Secret Sharing

Scope: commitment collisions, zero-knowledge-style transcript flaws, Shamir/Paillier combinations, and secret-sharing misuse.

### 1. Too Secure — CyBRICS CTF 2020
- **Idea:** construct a second opening for a commitment because the scheme’s group/encoding assumptions are weak.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23942

### 2. ZKPoD — ImaginaryCTF 2021
- **Idea:** combine a chosen-ciphertext/signing oracle with a DSA/RSA-like proof protocol to recover the hidden exponent.
- **Difficulty:** high
- **Link:** https://wrecktheline.com/writeups/imaginary-2021/#zkpod

### 3. Circle of Trust — ångstromCTF 2021
- **Idea:** solve the algebraic system implied by a flawed trust/secret-sharing construction.
- **Difficulty:** high
- **Link:** https://github.com/Polymero/ctf-writeups/tree/main/2021/angstromCTF%202021-04/Circle%20of%20Trust

### 4. dirty laundry — zer0pts CTF 2020
- **Idea:** recover Shamir shares by exploiting a reused PRNG, then interpolate the secret after reconstructing the field.
- **Difficulty:** high
- **Link:** https://github.com/S3v3ru5/CTF-writeups/blob/master/zer0pts/dirty%20laundry/solve.sage

### 5. dirty laundry — zer0pts CTF 2020 (alternate writeup)
- **Idea:** derive the unknown Shamir prime from vanishing high-degree interpolation coefficients.
- **Difficulty:** high
- **Link:** https://hackmd.io/@hakatashi/BkG7zhfSU#dirty-laundary-Crypto-636pts

### 6. Melek — Crypto CTF 2024
- **Idea:** interpolate a polynomial whose constant term is an exponentiated secret, then undo the exponent modulo a prime field.
- **Difficulty:** medium
- **Link:** https://github.com/ksaweryr/ctf-writeups/blob/master/2024/cryptoctf/Melek/README.md

### 7. Space Pirates — HTB University CTF 2021 Quals
- **Idea:** a single share plus a predictable coefficient chain exposes the PRNG seed and the AES key.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31433

### 8. RSASSS — b01lers CTF
- **Idea:** combine RSA roots-of-unity candidates with Shamir secret sharing to reconstruct the final secret.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26956

### 9. Space Pirates — HTB University CTF 2021 (alternate analysis)
- **Idea:** use the disclosed coefficient and one share to reverse a predictable Shamir coefficient chain.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31444

### 10. dirty laundry — zer0pts CTF 2020 (CTFtime analysis)
- **Idea:** combine Paillier’s homomorphism with Shamir interpolation to remove per-share noise.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/18638
