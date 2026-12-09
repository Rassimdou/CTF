# RSA: Low Exponents / Textbook RSA

Scope: direct small-`e` attacks, integer roots, and small multiples of `n`; broadcast and oracle variants are indexed separately.

### 1. RSA - 2 — DeconstruCT.F 2021
- **Idea:** `e=3`, no effective padding, so recover the plaintext with an integer cube root.
- **Difficulty:** medium
- **Link:** https://c12yptonic.github.io/ctf-writeups/ctfs/deconstructf21#rsa-2-

### 2. Mini RSA — picoCTF 2021
- **Idea:** try small values of `k` until `c + k*n` is a perfect cube when `m^3` barely exceeds `n`.
- **Difficulty:** medium
- **Link:** https://github.com/JeffersonDing/CTF/tree/master/pico_CTF_2021/crypto/mini_rsa

### 3. WALL-E — ångstromCTF 2019
- **Idea:** exploit `e=3` together with predictable null-byte padding and modular division before taking a cube root.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/14931

### 4. RSA School 5th Grade — BlueHens CTF 2023
- **Idea:** textbook RSA with an unpadded short message and `e=3`; direct cube root recovers the message.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38100

### 5. daring — hxp CTF 2018
- **Idea:** remove right-side null padding homomorphically, then search `c+k*n` for a perfect cube.
- **Difficulty:** high
- **Link:** https://github.com/p4-team/ctf/tree/master/2018-12-08-hxp/crypto_daring

### 6. daring — hxp CTF 2018 (alternate writeup)
- **Idea:** the same low-exponent construction analyzed through flag length, modular inverse of the padding factor, and root search.
- **Difficulty:** high
- **Link:** https://github.com/ashutosh1206/Crypto-CTF-Writeups/tree/master/2018/hxp-CTF/daring

### 7. RSA? — 0CTF 2016 Quals
- **Idea:** `e=3` with multiprime RSA; compute modular cube roots per prime and recombine with CRT.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/2869

### 8. Tung Tung Tung Sahur 100 — Grey Cat The Flag 2025
- **Idea:** reverse a custom doubling/reduction layer around `m^3`, then apply the integer cube root.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/40268

### 9. Common Modulus 2 — CODE BLUE CTF 2017
- **Idea:** after the common-modulus step, the remaining unpadded small-exponent ciphertext is solved with a root.
- **Difficulty:** high
- **Link:** https://theromanxpl0it.github.io/ctf_codeblue2017/common2/

### 10. dyrpto — PlaidCTF 2020
- **Idea:** exploit an RSA encryption using a very small public exponent and insufficient padding.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21175

### 11. Clear the Mind — b01lers CTF Bootcamp 2020
- **Idea:** unpadded RSA with `e=3`; recover the message by exact integer cube root.
- **Difficulty:** medium
- **Link:** https://bigpick.github.io/TodayILearned/articles/2020-10/b01lersbootcamp#clear-the-mind

### 12. Lowe — CSAW CTF Qualification 2018
- **Idea:** recognize a low-exponent plain-RSA ciphertext and test the cube root, then account for a small number of modular wraps.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11328

### 13. RSA Party — New Year CTF 2024
- **Idea:** `e=3` and a short message make direct cube-root recovery possible in one RSA task.
- **Difficulty:** medium
- **Link:** https://jihunhwang.github.io/New_Year_CTF_2024_writeup/

### 14. Easy RSA — DarkCTF
- **Idea:** the modulus is omitted because `m^e < n`; recover the short plaintext with an exact `e`-th root.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/23919

### 15. RSA CTF Challenge — Google CTF 2017 Quals
- **Idea:** use a low public exponent to forge an RSA signature via the Bleichenbacher/low-exponent construction.
- **Difficulty:** high
- **Link:** https://karabut.com/google-ctf-2017-quals-rsa-ctf-challenge-writeup.html

### 16. Sophie Wilson — Cyber Heroines CTF 2023
- **Idea:** use an exact fifth root because the public exponent is small and the plaintext never wraps modulo `n`.
- **Difficulty:** medium
- **Link:** https://github.com/D13David/ctf-writeups/blob/main/cyberheroines23/crypto/sophie_wilson/README.md

### 17. RSASSS — b01lers CTF
- **Idea:** low `e` exposes one plaintext directly; roots of unity generate related candidates before the secret-sharing stage.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26956

### 18. RSAEncrypter — BCACTF 5.0
- **Idea:** collect three low-`e` encryptions and combine them with CRT before taking the cube root.
- **Difficulty:** high
- **Link:** https://github.com/juke-33/Write-ups/tree/main/BCACTF%205.0/crypto/RSAEncrypter

### 19. rsaha — HITCON 2014
- **Idea:** use the algebra of textbook RSA and a small exponent to recover the plaintext without factoring a strong modulus.
- **Difficulty:** high
- **Link:** https://cdepillabout.github.io/ctf/2014/hitcon/rsaha/writeup.html

### 20. Baby rebellion — HTB University CTF 2020 Quals
- **Idea:** recover a repeated RSA-encrypted AES key with a low-exponent broadcast attack and CRT/root extraction.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26247

### 21. Noisy RSA — SharkyCTF
- **Idea:** recover a shared noisy term from several `e=3` ciphertext equations, then reverse the custom encryption for each flag character.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20552

### 22. war(sa)mup — zer0pts CTF 2021
- **Idea:** exploit two related RSA plaintexts (`m` and `m//2`) with Franklin–Reiter instead of factoring `n`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26265

### 23. Counting — nullcon HackIM CTF Goa 2023
- **Idea:** use Franklin–Reiter on RSA messages that differ by a small counter/token bit and brute-force the changed bit.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37773

### 24. Mini RSA — picoCTF 2021
- **Idea:** when `e=3` causes only a small number of modular wraps, test `c+k*n` and take exact cube roots.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/27358
