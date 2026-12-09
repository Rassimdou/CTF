# Classical Ciphers / Encodings

Scope: substitution, Caesar/ROT, Vigenère and related polyalphabetic systems, transposition/grilles, and deliberately mixed encoding layers.

### 1. greek cipher — LA CTF 2023
- **Idea:** identify a monoalphabetic substitution using Greek glyphs and recover the plaintext from flag-format anchors.
- **Difficulty:** medium
- **Link:** https://github.com/kalyancheerla/writeups/tree/main/2023/lactf/greek_cipher

### 2. Case64AR — San Diego CTF 2021
- **Idea:** apply Caesar shifts over the Base64 alphabet, then decode the resulting Base64.
- **Difficulty:** medium
- **Link:** https://github.com/wnfldchen/ctf/blob/main/sdctf21/case64ar.md

### 3. ArbCrypt — SunshineCTF 2019
- **Idea:** peel a mixed ROT/Polybius/Vigenère/XOR puzzle by identifying each layer from its alphabet and formatting.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/14244

### 4. cracking-the-cipher — BCACTF I
- **Idea:** recognize a Caesar shift from contextual clues and brute-force all rotations.
- **Difficulty:** medium
- **Link:** https://github.com/shawnduong/ctf-writeups/blob/master/2019-BCA/crypto/cracking-the-cipher.md

### 5. Reading Between the Lines — Really Awesome CTF 2020
- **Idea:** infer Vigenère from ciphertext structure and known URL/plaintext fragments, then recover the repeating key.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/21235

### 6. Visionary — SunshineCTF 2018
- **Idea:** reconstruct a Vigenère lookup table from a supplied TSV and decrypt the message.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/9555

### 7. Vinegar Factory — ångstromCTF 2022
- **Idea:** solve a service that generates many Vigenère instances, using known flag syntax and automated key recovery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33668

### 8. Classical Conundrum — TBTL CTF 2023
- **Idea:** identify and invert a grille/classical transposition construction from a known layout.
- **Difficulty:** high
- **Link:** https://github.com/blockhousetech/TBTL-CTF/tree/master/2023/Crypto/classical_conundrum/solution

### 9. Crackthekey — peaCTF 2019
- **Idea:** use Vigenère cryptanalysis and a key-recovery script rather than trying Caesar shifts independently.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/17876

### 10. Tracking — DawgCTF 2020
- **Idea:** brute-force/cryptanalyze a repeating-key Vigenère ciphertext using formatting and known plaintext.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/19970

### 11. Transfer — CSAW CTF Quals 2015
- **Idea:** identify which of ROT13, Base64, and Caesar was applied from a trailing selector and reverse the chosen layer.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/1675

### 12. Classic Crypto — Tenable CTF 2021
- **Idea:** recover a Vigenère key from the known flag prefix and decrypt the long ciphertext.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/26186

### 13. Sailing Thru Decryption — BCACTF 2.0
- **Idea:** decode signal flags and binary first, then identify and solve the resulting Vigenère layer.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/30776

### 14. Weird RSA — FwordCTF 2020
- **Idea:** recognize per-character RSA as a substitution cipher and finish with frequency analysis.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23234

### 15. Gotta Decrypt em All — CSAW CTF Quals 2021
- **Idea:** chain Morse, decimal ASCII, Base64, low-exponent RSA, and a final Caesar transformation.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/30555

### 16. Transmitter — 24h@CTF 2022
- **Idea:** extract Morse payloads from public blockchain transaction logs, then decode hexadecimal text.
- **Difficulty:** medium
- **Link:** https://francesco-scar.github.io/CTF-writeups/24h@CTF/2022-02-05/Transmitter/
