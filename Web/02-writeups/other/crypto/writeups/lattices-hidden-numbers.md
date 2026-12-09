# Lattices / Hidden Numbers

Scope: LLL/BKZ, Coppersmith small roots, hidden-number/biased-nonce recovery, truncated LCGs, and lattice attacks on structured RSA or related cryptosystems.

### 1. Really Suspicious Acronym — CONFidence CTF 2019 Teaser
- **Idea:** recover a missing RSA modulus from a plaintext/ciphertext relation and factor it with Coppersmith.
- **Difficulty:** high
- **Link:** https://amritabi0s.wordpress.com/2019/03/18/confidence-teaser-ctf-crypto-writeups/

### 2. Still Broken Box — CSAW CTF Quals 2016
- **Idea:** use partial RSA key information and Coppersmith to recover the missing key bits.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/4142

### 3. dyrpto — PlaidCTF 2020
- **Idea:** Coppersmith’s short-pad attack followed by Franklin–Reiter related-message recovery.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21175

### 4. Malleable Metal — CrewCTF 2022
- **Idea:** exploit an RSA construction whose malleability leaves a small polynomial root recoverable with Coppersmith.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33372

### 5. Waiting List — HTB University CTF 2021 Quals
- **Idea:** recover a secret from leaked low bits using a lattice basis built for partial-key exposure.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31588

### 6. learning-without-errors — DiceCTF 2022
- **Idea:** turn noisy homomorphic/CKKS observations into a lattice problem and recover the hidden values.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32265

### 7. Double Message — Defenit CTF 2020
- **Idea:** solve related RSA messages using Franklin–Reiter/Coppersmith polynomial relations.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21154

### 8. Fractorization — Google CTF 2019 Finals
- **Idea:** exploit a predictable modulus pattern and use Coppersmith to recover structured RSA factors.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/17095

### 9. randompad — RaRCTF 2021
- **Idea:** recover an RSA plaintext from a partially predictable Mersenne-Twister pad with small-root techniques.
- **Difficulty:** high
- **Link:** https://juliapoo.github.io/ctf/2021/08/13/randompad-writeup.html

### 10. Baby crypto revisited — LINE CTF 2022
- **Idea:** solve a hidden-number/biased-signature instance with LLL after deriving linear nonce relations.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32659

### 11. Omni Crypto — Pwn2Win CTF 2020
- **Idea:** use Coppersmith small roots against a structured RSA instance.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/20849
