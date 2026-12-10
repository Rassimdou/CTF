#!/usr/bin/env bash
# Re-download the three collections that are not stored in git (see SOURCES.md). Needs git and internet. ~15 MB.
# Not run on the machine that wrote it after the original manual download: `bash -n` checked only.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

for ev in business-ctf-2024 business-ctf-2025 cyber-apocalypse-2024 cyber-apocalypse-2025 cyber-apocalypse-ctf-2026 university-ctf-2024; do
  git clone --depth 1 --filter=blob:none --sparse "https://github.com/hackthebox/$ev.git" "$tmp/$ev"
  git -C "$tmp/$ev" sparse-checkout set blockchain
  mkdir -p "$here/htb-official/$ev"
  cp -rn "$tmp/$ev/blockchain/." "$here/htb-official/$ev/"
done

git clone --depth 1 https://github.com/minaminao/ctf-blockchain.git "$tmp/minaminao"
mkdir -p "$here/multi-ctf-minaminao"
cp -rn "$tmp/minaminao/README.md" "$tmp/minaminao/foundry.toml" "$tmp/minaminao/remappings.txt" "$tmp/minaminao/src" "$here/multi-ctf-minaminao/"

git clone --depth 1 https://github.com/SunWeb3Sec/DeFiVulnLabs.git "$tmp/dvl"
mkdir -p "$here/../02-reference/DeFiVulnLabs"
cp -rn "$tmp/dvl/README.md" "$tmp/dvl/foundry.toml" "$tmp/dvl/src" "$here/../02-reference/DeFiVulnLabs/"

echo "done. Check a few links of INDEX.md."
