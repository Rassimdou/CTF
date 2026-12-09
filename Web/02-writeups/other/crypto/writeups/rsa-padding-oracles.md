# RSA: Padding / Oracle Attacks

Scope: adaptive decryption/signature oracles and padding-format failures, including CBC PKCS#7 oracles and RSA/PKCS#1-style variants.

### 1. Magic Padding Oracle — picoCTF 2018
- **Idea:** use PKCS#7 validity responses to decrypt and forge an admin JSON cookie.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/11620

### 2. Neo — CSAW CTF Quals 2016
- **Idea:** AES-CBC padding errors reveal intermediate plaintext bytes block by block.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/4140

### 3. Oracle — VolgaCTF 2017 Quals
- **Idea:** query a CBC decryption oracle, recover the plaintext, then repair the missing-IV relationship.
- **Difficulty:** high
- **Link:** https://github.com/ymgve/ctf-writeups/tree/master/volgactf2017quals/crypto250-oracle

### 4. delphi-status — BSides San Francisco CTF
- **Idea:** encrypted command tokens and a decryption error expose a CBC padding oracle.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5728

### 5. MarkIsFaillingDownDrunk — Nuit du Hack CTF Quals 2017
- **Idea:** manipulate the previous CBC block to recover and forge the encrypted URL payload.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/6178

### 6. decryption execution service — nullcon HackIM CTF Berlin 2025
- **Idea:** distinguish invalid padding from later parser errors, then decrypt/forge arbitrary JSON commands.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40409

### 7. Lost Mind — CSAW CTF Final 2018
- **Idea:** exploit a byte-revealing RSA decryption oracle and known flag structure despite query limitations.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/12490

### 8. rsa_padding — N1CTF 2018
- **Idea:** insufficient RSA padding and related messages lead to a Franklin–Reiter/Coppersmith recovery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/9151

### 9. Blind — VolgaCTF 2019 Qualifier
- **Idea:** a raw RSA signature oracle can be queried on allowed values and combined with multiplicativity to forge the blocked message.
- **Difficulty:** high
- **Link:** https://github.com/b4ckspace/ctfwriteups/tree/master/2019.03%20VolgaCTF%20Qualifiers/blind

### 10. RSA1 — CONFidence CTF 2015
- **Idea:** exploit low-exponent RSA with short randomized padding and related-message algebra.
- **Difficulty:** high
- **Link:** http://mslc.ctf.su/wp/confidence-ctf-2015-rsa1-crypto-400/
