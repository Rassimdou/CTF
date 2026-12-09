# AES / Block Modes / Padding

Scope: ECB structure leaks, CBC bit flipping/padding, CTR/stream nonce reuse, weak keys, and homemade mode constructions.

### 1. AES-ABC — picoCTF 2019
- **Idea:** reverse an “addition chaining” layer to expose the underlying ECB-encrypted image.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/16860

### 2. AES-ABC — picoCTF 2019 (alternate blog)
- **Idea:** undo the sequential block additions and exploit ECB’s repeated-block leakage.
- **Difficulty:** medium
- **Link:** https://www.willsroot.io/2019/10/some-picoctf-2019-crypto-and-web-writeups.html

### 3. Random ECB — UTCTF 2020
- **Idea:** use chosen prefixes and stable per-connection ECB encryption to recover the appended flag byte by byte.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/18675

### 4. Extremely Cool Book — PatriotCTF
- **Idea:** align attacker-controlled input against an ECB-encrypted secret and defeat the padding boundary.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/33617

### 5. 16-bit-AES — SunshineCTF 2019
- **Idea:** brute-force a catastrophically short repeated AES key and answer a chosen-plaintext challenge.
- **Difficulty:** medium
- **Link:** https://github.com/D1r3Wolf/CTF-writeups/tree/master/Sunshine-2019/16-bit-AES

### 6. decrypt the message — Kaspersky Industrial CTF Quals 2017
- **Idea:** exploit AES-CBC bit flipping and parser/error leakage in an encrypted cookie.
- **Difficulty:** high
- **Link:** https://github.com/p4-team/ctf/tree/master/2017-10-06-klctf/decrypt_message

### 7. Comically Bad Crypto — PatriotCTF
- **Idea:** combine CBC padding leakage with bit flipping to forge an administrative cookie.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33613

### 8. Delphi — UTCTF 2021
- **Idea:** rapidly exploit an AES-CBC authorization-token oracle under a strict query/time budget.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/26408

### 9. mom can we have AES — UIUCTF 2022
- **Idea:** choose an insecure AES mode during a custom handshake and use ECB structure to recover the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34776

### 10. vhash - fixed — BSides San Francisco CTF
- **Idea:** use a hash/MAC construction flaw to alter encrypted cookie data; the challenge also exercises block-cipher oracle reasoning.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/5706

### 11. Break Me! — DownUnderCTF 2021
- **Idea:** use an AES-ECB chosen-prefix oracle to recover an appended secret one byte at a time.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/30615

### 12. DogeStore — Google CTF 2018 Quals
- **Idea:** exploit a fixed AES-CTR nonce and malleability to alter structured serialized data.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10375

### 13. PseudoRandom — Tenable CTF 2023
- **Idea:** reconstruct an AES-CBC key from a timestamp-seeded Python PRNG and the disclosed encryption time.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37735

### 14. Cheeky — BlackHat MEA CTF Quals 2024
- **Idea:** exploit deterministic time/length-derived CTR nonces while editing an encrypted database record.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39411

### 15. des ofb — Boston Key Party CTF 2016
- **Idea:** recover a weak DES-OFB key and decrypt a stream whose IV and mode are exposed by the source.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/2811
