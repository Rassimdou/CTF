# Where the write-ups come from

Nothing in the collection folders was written for this repo: they are copies of public repositories, fetched 2026-12-10.
Only banner images were removed. My own additions are [INDEX.md](INDEX.md), this file and [fetch.sh](fetch.sh).

| Folder | Source | Commit | Licence | In git? |
|---|---|---|---|---|
| `ethernaut/juancito/` | <https://github.com/juancito-dev/the-ethernaut-solutions> | `468b47d` (2024-07-02) | MIT (`LICENSE.md` kept) | yes |
| `capture-the-ether/juancito/` | <https://github.com/juancito-dev/capture-the-ether-solutions> | `84f9f3a` (2023-10-09) | MIT (`LICENSE.md` kept) | yes |
| `damn-vulnerable-defi/juancito-v2/` | <https://github.com/juancito-dev/damn-vulnerable-defi-solutions> | `1f18f00` (2022-10-05) | MIT (`LICENSE.md` kept) | yes |
| `damn-vulnerable-defi/bzpassersby-v3/` | <https://github.com/bzpassersby/Damn-Vulnerable-Defi-V3-Solutions> | `73213ce` (2023-03-03) | MIT (`LICENSE` kept) | yes |
| `htb-official/business-ctf-2024/` | <https://github.com/hackthebox/business-ctf-2024> · `blockchain/` | `b5a5470` | **none stated** | **no** (gitignored) |
| `htb-official/business-ctf-2025/` | <https://github.com/hackthebox/business-ctf-2025> · `blockchain/` | `2fe1005` | **none stated** | **no** |
| `htb-official/cyber-apocalypse-2024/` | <https://github.com/hackthebox/cyber-apocalypse-2024> · `blockchain/` | `4e59eec` | **none stated** | **no** |
| `htb-official/cyber-apocalypse-2025/` | <https://github.com/hackthebox/cyber-apocalypse-2025> · `blockchain/` | `843bdcc` | **none stated** | **no** |
| `htb-official/cyber-apocalypse-ctf-2026/` | <https://github.com/hackthebox/cyber-apocalypse-ctf-2026> · `blockchain/` | `9f0a351` | **none stated** | **no** |
| `htb-official/university-ctf-2024/` | <https://github.com/hackthebox/university-ctf-2024> · `blockchain/` | `5a7095d` | **none stated** | **no** |
| `multi-ctf-minaminao/` | <https://github.com/minaminao/ctf-blockchain> | `35072dd` (2025-10-10) | **none stated** | **no** |
| `../02-reference/DeFiVulnLabs/` | <https://github.com/SunWeb3Sec/DeFiVulnLabs> | `f61f6ee` (2025-04-24) | **none stated** | **no** |

## Why three collections are gitignored

A public repository without a licence can be read and cloned, but its author has not granted the right to redistribute it.
Those three collections are therefore kept **on this disk only** (root `.gitignore`), and the rest of the repo links into them.

- On another machine: run [fetch.sh](fetch.sh) once, online, to download them again into the same places.
- If you decide that a private repository of your own is fine: delete the three `Blockchain/…` lines from the root `.gitignore`.
