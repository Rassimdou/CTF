# RSA: Factoring / Weak Keys

Scope: challenges where the decisive failure is recoverable RSA factors or private-key material, including close primes, leaked `phi`, multiprime structure, and shared factors.

### 1. Poor RSA — AlexCTF 2017
- **Idea:** factor an unusually small RSA modulus and reconstruct the private key.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/5390

### 2. Mind your Ps and Qs — picoCTF 2021
- **Idea:** the modulus is small enough for an online factor database; derive `d` and decrypt.
- **Difficulty:** medium
- **Link:** https://github.com/Kasimir123/CTFWriteUps/tree/main/2021-03-picoCTF/Mind-your-Ps-and-Qs

### 3. Mind your Ps and Qs — picoCTF 2021 (alternate team writeup)
- **Idea:** factor the weak modulus, compute `phi(n)`, invert `e`, and recover the plaintext.
- **Difficulty:** medium
- **Link:** https://github.com/xnomas/PicoCTF-2021-Writeups/blob/main/Mind_Your_Ps_and_Qs/README.md

### 4. Sexy RSA — ABCTF 2016
- **Idea:** Fermat factorization succeeds because `p` and `q` are too close.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/3621

### 5. MPRSA — CTFZone 2017
- **Idea:** exploit structured/multiprime RSA and weak prime relationships to factor the modulus.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/6982

### 6. RSA Pop Quiz — CSAW Quals 2021
- **Idea:** one subchallenge is solved by close-prime/Fermat factoring, alongside other RSA key-leak variants.
- **Difficulty:** high
- **Link:** https://github.com/apoirrier/CTFs-writeups/blob/master/CSAWQual2021/crypto/RSAPopQuiz.md

### 7. RSA School 8th Grade — BlueHens CTF 2023
- **Idea:** textbook Fermat factoring of a modulus generated from close primes.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38103

### 8. RSA School 7th Grade — BlueHens CTF 2023
- **Idea:** use the same close-prime condition, with a larger search gap, to recover `p` and `q`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38102

### 9. FAUST rsamail — FAUST CTF 2023
- **Idea:** combine Fermat factorization with RSA broadcast/CRT artifacts in an email-encryption challenge.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37974

### 10. Big RSA — TeamItaly CTF 2023
- **Idea:** recover a multiple of `phi(n)` from a leak, then split `n` with a GCD-based factoring method.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37964

### 11. RSA — Srdnlen CTF 2023
- **Idea:** solve a cubic whose roots are the three RSA factors, then compute the private exponent.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38113

### 12. RSA Bummer — BITSCTF 2025
- **Idea:** recover a leaked factor of the encryption modulus and handle the resulting non-standard RSA/Rabin edge case.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40042

### 13. Hard Copy — Square CTF 2022
- **Idea:** use SMT assistance to recover factors from a deliberately constrained RSA construction.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/35996

### 14. Bad keys — HackTM CTF Quals 2020
- **Idea:** exploit predictable/weak prime generation to factor the generated RSA keys.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/18177

### 15. City RSA — P.W.N. CTF
- **Idea:** derive a factor from the challenge’s algebraic leakage, then use the private key to forge the required signature.
- **Difficulty:** high
- **Link:** https://github.com/ldruschk/ctf-writeups/blob/master/2018_pwnctf_cityrsa.md

### 16. RSA Outro — NahamCon CTF 2023
- **Idea:** `p=2q+1` and a leaked `phi` reduce factor recovery to a quadratic equation.
- **Difficulty:** high
- **Link:** https://github.com/CyberHeroRS/writeups/blob/main/NahamConCTF/2023/Crypto/rsaoutro.md

### 17. RSA Outro — NahamCon CTF 2023 (alternate blog)
- **Idea:** solve the same safe-prime relationship with Z3, reconstruct `n`, and decrypt using the leaked private exponent.
- **Difficulty:** high
- **Link:** https://meashiri.github.io/ctf-writeups/posts/202306-nahamcon/#rsa-outro

### 18. Help Rabin — Pragyan CTF 2019
- **Idea:** consecutive primes in a Rabin modulus allow near-square factoring before modular square-root recovery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/13748

### 19. RSA? — 0CTF 2016 Quals
- **Idea:** factor a multiprime modulus, then enumerate modular cube roots for each factor and recombine candidates.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/2869
