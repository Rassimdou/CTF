# Diffie-Hellman / Discrete Log

Scope: weak finite-field or custom-group key exchange, small-subgroup and small-parameter attacks, Pohlig–Hellman/BSGS, and protocol design mistakes.

### 1. DarkPearAI — RITSEC CTF 2018
- **Idea:** a small DH modulus makes both private exponents recoverable with discrete logarithms.
- **Difficulty:** medium
- **Link:** https://github.com/Prodicode/ctf-writeups/blob/master/RITSEC%20CTF%202018/crypto/DarkPearAi.md

### 2. DarkPearAI — RITSEC CTF 2018 (alternate solution)
- **Idea:** use Sage’s discrete-log/Pohlig–Hellman machinery on the weak group and derive the shared secret.
- **Difficulty:** medium
- **Link:** https://github.com/aadityapurani/My-CTF-Solutions/blob/master/ritsec-2018/DarkpearAI/dh-solve.sage

### 3. Diffie-Hellman 2 — Qiwi-Infosec CTF 2016
- **Idea:** public DH values contain small exponents, so brute-force discrete log recovers the shared key.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/4987

### 4. Backtalk — WPICTF 2019
- **Idea:** sniff a custom DH/ElGamal exchange and solve the small discrete logarithm to decrypt captured traffic.
- **Difficulty:** medium
- **Link:** https://github.com/miszcz2137/ctf-writeups/blob/master/WPICTF2019/Crypto/Backtalk.md

### 5. DarkPearAI — RITSEC CTF 2018 (CTFtime writeup)
- **Idea:** recognize the wire values as `g^a` and `g^b` and compute the shared secret after DLP recovery.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/12218

### 6. steps — corCTF 2024
- **Idea:** a non-standard pair-valued DH operation is algebraically reversible, exposing the secret before hashing it into the key.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39357

### 7. Bit Flip 1 — Dragon CTF 2020
- **Idea:** attacker-controlled seed material and a timing/bit-flip side channel reveal the DH-derived symmetric key.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25057

### 8. DLPoly — InCTF 2020
- **Idea:** solve a deliberately small polynomial-ring discrete logarithm rather than a hard generic DLP.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23951

### 9. Sunset — UTCTF 2022
- **Idea:** replace exponentiation with a convolution group whose algebra exposes the DH-like shared secret.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32536

### 10. Encrypted Shell — picoCTF 2017
- **Idea:** recover the DH shared secret from weak exchange parameters and use it to decrypt the shell traffic.
- **Difficulty:** medium
- **Link:** https://hgarrereyn.gitbooks.io/th3g3ntl3man-ctf-writeups/content/2017/picoCTF_2017/

### 11. RoHaLd — Crypto CTF 2021
- **Idea:** recover a malformed elliptic curve and solve the resulting discrete logarithm after reconstructing parameters.
- **Difficulty:** high
- **Link:** https://blog.cryptohack.org/cryptoctf2021-hard#rohald

### 12. diffie-hellman — picoCTF 2022
- **Idea:** exploit undersized DH parameters and compute the shared secret from a tractable discrete logarithm.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/32985

### 13. MITM — darkCON CTF 2021
- **Idea:** perform the intended man-in-the-middle exchange, then brute-force the roughly 32-bit exponents.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/26073

### 14. Improve the quality — Securinets CTF Quals 2018
- **Idea:** reconstruct a custom ECC curve parameter from a point and solve multiple small elliptic-curve discrete logs.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/9349

### 15. Clever Thinking — UofTCTF 2024
- **Idea:** identify a singular/special elliptic curve where Smart’s attack recovers the discrete logarithm and shared secret.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38441

### 16. NSA Backdoor — picoCTF 2022
- **Idea:** exploit a deliberately backdoored DH group and combine recovered residues with CRT.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33248
