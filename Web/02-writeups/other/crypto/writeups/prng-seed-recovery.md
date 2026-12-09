# PRNG / Seed Recovery

Scope: time/seed brute force, LCG recovery, MT19937 state prediction, xorshift/PCG weaknesses, and PRNG misuse in key/nonce generation.

### 1. CR5: Bring weakness — AlexCTF
- **Idea:** recover parameters of a Marsaglia/LCG-style generator from outputs and predict future values.
- **Difficulty:** high
- **Link:** https://www.rogdham.net/2017/02/06/alexctf-2017-write-ups.en

### 2. rand 2 — 0CTF 2016 Quals
- **Idea:** brute-force the 32-bit `rand()` seed from observed outputs and hash checks.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/2844

### 3. Limited 1 — WolvCTF 2024
- **Idea:** each byte uses a time-derived seed from a tiny 256-value cycle; enumerate candidates and filter printable plaintext.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38946

### 4. Ice Cream Generator — AmateursCTF 2023
- **Idea:** recover an LCG’s state/parameters from generated outputs and reconstruct the flag.
- **Difficulty:** high
- **Link:** https://flocto.github.io/writeups/2023/deadsecctf/lcg-writeup/

### 5. aron — Crypto CTF 2019
- **Idea:** analyze a custom PRF and its algebraic recurrence rather than treating the outputs as random.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16119

### 6. PW API — P.W.N. CTF
- **Idea:** reverse Java’s LCG through meet-in-the-middle despite the output being reduced modulo 62.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/12021

### 7. Secret RNG — Ledger Donjon CTF 2020
- **Idea:** predict a Go PRNG used for one-time signatures and forge the next signature.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25017

### 8. fastrology — PlaidCTF 2023
- **Idea:** reconstruct xorshift128+ state with linear algebra and predict outputs.
- **Difficulty:** high
- **Link:** https://imp.ress.me/blog/2023-04-17/plaidctf-2023#fastrology

### 9. Still old school — MeePwn CTF Quals 2018
- **Idea:** recover AES-related material from Mersenne Twister outputs using state/seed analysis.
- **Difficulty:** high
- **Link:** http://blog.redrocket.club/2018/07/18/meepwn-quals-2018-StillOldSchool/

### 10. decrypt to me — ISITDTU CTF 2019 Quals
- **Idea:** exploit a custom PRNG’s predictability to reproduce the keystream and decrypt the ciphertext.
- **Difficulty:** high
- **Link:** https://jsur.in/post/2019-07-01-isitdtu-2019-quals-ctf-writeups/

### 11. BBBB — DiceCTF 2023
- **Idea:** use LCG-controlled RSA exponents as a predictable pseudo-random source before applying the broadcast recovery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36141
