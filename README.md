# CTF

Notes, cheatsheets and past solves, one folder per category.

| Category | Start here |
|---|---|
| Web | [Web/README.md](Web/README.md) · stuck? [Web/01-cheatsheets/00-STUCK.md](Web/01-cheatsheets/00-STUCK.md) · everything by class: [Web/INDEX.md](Web/INDEX.md) |
| Active Directory | [AD/README.md](AD/README.md) · concepts: [AD/01-cheatsheets/00-concepts.md](AD/01-cheatsheets/00-concepts.md) · route by access level: [AD/01-cheatsheets/00-methodology.md](AD/01-cheatsheets/00-methodology.md) |
| Machines (boot2root) | [Machines/README.md](Machines/README.md) · concepts: [Machines/01-cheatsheets/00-concepts.md](Machines/01-cheatsheets/00-concepts.md) · stuck? [Machines/01-cheatsheets/00-methodology.md](Machines/01-cheatsheets/00-methodology.md) |
| Blockchain | **start: [Blockchain/00-START-HERE.md](Blockchain/00-START-HERE.md)** · [README](Blockchain/README.md) · [79 write-ups by idea](Blockchain/03-writeups/INDEX.md) · [payloads](Blockchain/04-payloads/README.md) · [scripts](Blockchain/scripts/README.md) |

```bash
./s kerberoast                  # full-text search across every category
./s -c ad shadow credentials    # one category: web, ad, machines, blockchain (or a collection name: cheat, write, patt, ref, scripts…)
./s -l no_root_squash           # file names only        ./s -f privesc   # files whose path contains the word
```
