# Number Theory / Mathematical Tricks

Scope: modular arithmetic, CRT, Rabin, multiplicative groups, algebraic reconstruction, and number-theoretic implementation mistakes that do not fit one public-key family.

### 1. Help Rabin — Pragyan CTF 2019
- **Idea:** consecutive Rabin primes make Fermat-style factoring trivial; use the four square-root candidates to recover the plaintext.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/13748

### 2. rabit — PlaidCTF 2016
- **Idea:** a Rabin LSB/parity oracle plus multiplicativity enables binary-search plaintext recovery.
- **Difficulty:** high
- **Link:** https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2016/PCTF/crypto/rabit

### 3. RSA? — 0CTF 2016 Quals
- **Idea:** use modular roots over each prime factor and CRT to solve a non-standard multiprime RSA instance.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/2869

### 4. dirty laundry — zer0pts CTF 2020
- **Idea:** combine Paillier homomorphism, Shamir interpolation, and modular arithmetic to strip noise from shares.
- **Difficulty:** high
- **Link:** https://github.com/S3v3ru5/CTF-writeups/blob/master/zer0pts/dirty%20laundry/solve.sage

### 5. Melek — Crypto CTF 2024
- **Idea:** interpolate a secret-sharing polynomial, then invert an exponent modulo `p-1` and solve the remaining square-root ambiguity.
- **Difficulty:** medium
- **Link:** https://github.com/ksaweryr/ctf-writeups/blob/master/2024/cryptoctf/Melek/README.md

### 6. Beginner’s Crypto — TSG CTF 2020
- **Idea:** recover a shifted integer from its residue modulo a power of ten by splitting the problem over `2^k` and `5^k`.
- **Difficulty:** medium
- **Link:** https://hackmd.io/@hakatashi/HJJoxeAyD

### 7. Space Pirates — HTB University CTF 2021 Quals
- **Idea:** exploit a weak Shamir polynomial/PRNG relationship to recover an AES key from a single share and coefficient.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31433

### 8. RSA — Srdnlen CTF 2023
- **Idea:** reconstruct three unknown factors from their elementary symmetric sums using a cubic polynomial.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38113

### 9. GenGol — Crypto CTF 2019
- **Idea:** detect structured prime generation and a small private exponent, then apply number-theoretic recovery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22997

### 10. RSA Bummer — BITSCTF 2025
- **Idea:** use an exposed factor and modular-root/Rabin-style reasoning when the chosen exponent is not invertible.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40042

### 11. TPSD — Crypto CTF 2023
- **Idea:** construct parameterized integer solutions to a cubic Diophantine equation while meeting primality and size constraints.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37433

### 12. Insights — Crypto CTF 2023
- **Idea:** exploit a private exponent deterministically derived from `n` instead of generated independently modulo `phi(n)`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37439

### 13. Counting — nullcon HackIM CTF Goa 2023
- **Idea:** combine a one-bit message relation with Franklin–Reiter polynomial gcd reasoning.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37773

### 14. Easy?? ECDLP — TSG CTF 2024
- **Idea:** use p-adic lifting/Smart’s attack on a specially chosen elliptic-curve group with smooth auxiliary order.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39716
