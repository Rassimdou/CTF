# Hashes / MACs / Length Extension

Scope: hash collisions, length extension, broken MAC composition, nonce/key reuse, and weak password-hash constructions.

### 1. Collision Course — Affinity CTF 2020
- **Idea:** generate two distinct files with the same MD5 while preserving a required marker.
- **Difficulty:** high
- **Link:** https://github.com/valecor95/Crypto_CTF_writeups/blob/master/AffinityCTF2020/Collisions_Course/collisions_course.md

### 2. Baby MD5 — ASIS CTF Finals 2020
- **Idea:** solve partial hash-collision proof-of-work and collision targets by exploiting a tiny requested digest prefix.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/25360

### 3. vhash - fixed — BSides San Francisco CTF
- **Idea:** a secret-prefix hash used as an HMAC is vulnerable to Merkle–Damgård length extension.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5706

### 4. chaos — Zh3r0 CTF V2
- **Idea:** analyze a custom hash with weak/transparent compression structure and construct a collision.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/28647

### 5. Duality — justCTF 2024 teaser
- **Idea:** collide an intermediary HMAC key through a weak nonce-based polynomial construction around HMAC.
- **Difficulty:** high
- **Link:** https://github.com/TeamAustria/writeups/blob/main/2024-justctf/duality.md

### 6. Hashchains — picoCTF 2017
- **Idea:** exploit the challenge’s chain construction and its weak composition of hash outputs.
- **Difficulty:** medium
- **Link:** https://hgarrereyn.gitbooks.io/th3g3ntl3man-ctf-writeups/content/2017/picoCTF_2017/

### 7. The Onion — CTF@CIT 2026
- **Idea:** peel nested encodings until identifying and cracking an NTLM/MD4 password hash.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/40728

### 8. Perfect Secrecy — CSAW CTF Quals 2020
- **Idea:** recover plaintext relationships from reused one-time-pad keys by XORing ciphertexts.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/23364

### 9. Too Many Times — BYUCTF 2022
- **Idea:** solve a many-time pad where several messages reuse the same alphabetic keystream.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/34118

### 10. Collide — S.H.E.L.L. CTF 2021
- **Idea:** exploit PHP array coercion to produce distinct inputs that hash to the same effective value.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/28719

### 11. one time bad — ångstromCTF 2020
- **Idea:** recover a time-seeded pseudo-random OTP from known samples rather than break the XOR algebra.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/18932

### 12. Eternal Game — TAMUctf 2020
- **Idea:** forge a secret-prefix SHA-512 score proof with a Merkle–Damgård length-extension attack.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/22046

### 13. Three Time Pad — UIUCTF 2023
- **Idea:** use one known plaintext plus repeated OTP keystream to decrypt the other messages.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37373

### 14. Unbreakable encryption — MetaCTF CyberGames 2021
- **Idea:** identify a repeated one-time-pad/XOR key from multiple encrypted messages.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/31631
