# Machines (boot2root, HTB-style)

**New to machines?** Read [01-cheatsheets/00-concepts.md](01-cheatsheets/00-concepts.md) once: ports and shells, the Linux and Windows permission models, why each privilege escalation works, and an ordered reading list. Every sheet also opens with a short *What is going on* paragraph.

Then open [01-cheatsheets/00-methodology.md](01-cheatsheets/00-methodology.md): the loop, and the stuck list.

```bash
../s -c machines no_root_squash     # search this folder        ../s SeImpersonate   # search the whole repo
```

| # | Sheet | Use it when |
|---|---|---|
| — | [Concepts and resources](01-cheatsheets/00-concepts.md) | you want to understand what the commands do; glossary; where to read more |
| 00 | [Methodology and stuck list](01-cheatsheets/00-methodology.md) | start; no foothold; shell but no root |
| 01 | [Recon and per-service enumeration](01-cheatsheets/01-recon-and-services.md) | nmap, then one row per port (FTP, SMB, SNMP, NFS, Redis, databases, …), HTTP checklist |
| 02 | [Shells and file transfer](01-cheatsheets/02-shells-and-transfers.md) | reverse shells, msfvenom, service console → shell, TTY upgrade, moving files |
| 03 | [Linux privilege escalation](01-cheatsheets/03-linux-privesc.md) | sudo, SUID, capabilities, cron, groups, NFS, containers, kernel CVEs |
| 04 | [Windows privilege escalation](01-cheatsheets/04-windows-privesc.md) | token privileges, services, stored creds, AlwaysInstallElevated, UAC, kernel CVEs |
| 05 | [Pivoting](01-cheatsheets/05-pivoting.md) | SSH forwards, chisel, ligolo-ng, proxychains, socat, netsh |
| 06 | [Passwords and cracking](01-cheatsheets/06-passwords-and-cracking.md) | hydra, hash identification, hashcat modes, default credentials |

Web foothold → [Web/README.md](../Web/README.md). Domain-joined Windows → [AD/README.md](../AD/README.md).

## Reference (copied from other folders on this machine)

| Path | What |
|---|---|
| [02-reference/codex-skills/](02-reference/codex-skills/) | 10 write-ups: Linux and Windows privilege escalation, capabilities, token impersonation, DLL hijacking, Docker escape and daemon, Kubernetes RBAC, nmap, certutil |
| [02-reference/strix-nmap.md](02-reference/strix-nmap.md) | nmap usage notes |

## Honest status

- Written from memory on 2026-12-09. Checked on this machine: nmap script names, hashcat mode numbers and rule paths, msfvenom payload names, `xfreerdp3` flags, hydra service names, the bash/python reverse-shell syntax.
- Not checked: commands for tools that are not installed (list at the bottom of 00), and every CVE version range — confirm with one search.
- Missing and worth fetching before a CTF: linPEAS/winPEAS, pspy, chisel, ligolo-ng, a static `nc.exe`, GodPotato/PrintSpoofer, `john`. `rockyou.txt` must be extracted (06 §1).
