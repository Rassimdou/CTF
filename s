#!/usr/bin/env bash
# Search the whole CTF repo. Works from any directory.
#
#   ./s kerberoast                full-text, case-insensitive, 1 line of context
#   ./s -l "php://filter"         only the file names that match
#   ./s -f privesc                find FILES whose path contains the word
#   ./s -c ad shadow credentials  limit to a category (web, ad, machines, blockchain) or a collection
#                                 inside one (name contains: cheat, write, ports, patt, course, ref, past, scripts, private, books)
#
# Multiple words = all on the same line, in any order.
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
mode=grep; scope="$ROOT"
while [ $# -gt 0 ]; do
  case "$1" in
    -l) mode=list; shift ;;
    -f) mode=files; shift ;;
    -c) want="${2,,}"; shift 2
        [ "$want" = patt ] && want=payloads
        scope=""
        for d in "$ROOT"/*/; do                      # exact category name first
          n="$(basename "$d")"; [ "${n,,}" = "$want" ] && scope="$d"
        done
        if [ -z "$scope" ]; then
          for d in "$ROOT"/*/ "$ROOT"/*/*/; do       # then any category or collection containing the word
            n="$(basename "$d")"; n="${n,,}"
            if [[ -z "$scope" && "$n" == *"$want"* ]]; then scope="$d"; fi
          done
        fi
        [ -n "$scope" ] || { echo "no category or collection matching '$want'" >&2; exit 2; } ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { sed -n '2,11p' "$0"; exit 1; }

RG=(rg --no-messages -i -g '!*.json' -g '!package-lock.json' -g '!.git' -g '!**/Web/INDEX.md')

if [ "$mode" = files ]; then
  "${RG[@]}" --files "$scope" | sed "s|^$ROOT/||" | grep -i -- "$1" | sort
  exit 0
fi

first="$1"; shift
if [ "$mode" = list ]; then
  files=$("${RG[@]}" -l -F -- "$first" "$scope" || true)
  for w in "$@"; do
    [ -n "$files" ] || break
    files=$(printf '%s\n' "$files" | xargs -d '\n' "${RG[@]}" -l -F -- "$w" || true)
  done
  printf '%s\n' "$files" | sed "s|^$ROOT/||" | sort
  exit 0
fi

if [ $# -eq 0 ]; then
  "${RG[@]}" -n -C1 --heading -F -- "$first" "$scope" | sed "s|^$ROOT/||"
else
  out=$("${RG[@]}" -n -H --no-heading -F -- "$first" "$scope" || true)
  for w in "$@"; do out=$(printf '%s\n' "$out" | grep -i -F -- "$w" || true); done
  printf '%s\n' "$out" | sed "s|^$ROOT/||"
fi
