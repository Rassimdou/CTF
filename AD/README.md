# Active Directory

**New to AD?** Read [01-cheatsheets/00-concepts.md](01-cheatsheets/00-concepts.md) once: how NTLM and Kerberos work, why each attack works, and an ordered reading list. Every sheet also opens with a short *What is going on* paragraph.

Then open [01-cheatsheets/00-methodology.md](01-cheatsheets/00-methodology.md): it routes by access level (no creds → one user → local admin → domain admin).

```bash
../s -c ad shadow credentials      # search this folder        ../s kerberoast   # search the whole repo
```

| # | Sheet | Use it when |
|---|---|---|
| — | [Concepts and resources](01-cheatsheets/00-concepts.md) | you want to understand what the commands do; glossary; where to read more |
| 00 | [Methodology and stuck list](01-cheatsheets/00-methodology.md) | start, and every time you get a new credential |
| 01 | [Enumeration](01-cheatsheets/01-enumeration.md) | null sessions, users, shares, BloodHound, LDAP queries |
| 02 | [Kerberos and credentials](01-cheatsheets/02-kerberos-and-credentials.md) | AS-REP roast, kerberoast, spraying, cracking table, relay and coercion, old-DC CVEs |
| 03 | [ACL abuse and delegation](01-cheatsheets/03-acl-and-delegation.md) | a BloodHound edge → the command; RBCD, constrained, unconstrained; privileged groups |
| 04 | [ADCS](01-cheatsheets/04-adcs.md) | `certipy find -vulnerable` → ESC1–ESC16 |
| 05 | [Lateral movement and dumping](01-cheatsheets/05-lateral-movement-and-dumping.md) | shells with creds, SAM/LSA/LSASS/NTDS, forged tickets, MSSQL, trusts |

## By symptom

| You have | Go to |
|---|---|
| Only an IP | 01 §1–3 → 02 §1, §4 |
| A username list | 02 §1 (AS-REP) → 02 §4 (spray) |
| One domain user | 00 §1B: BloodHound, kerberoast, `certipy find`, shares, LDAP descriptions |
| `GenericAll` / `GenericWrite` / `WriteDACL` / `WriteOwner` / `ForceChangePassword` | 03 §1–2 |
| Write on a computer object, or MachineAccountQuota > 0 | 03 §3 (RBCD) |
| An account with delegation set | 03 §4–5 |
| A CA in the domain | 04 |
| A NetNTLMv2 hash, or a way to make a host connect to you | 02 §3, §5 |
| MSSQL access | 05 §6, 01 §7 |
| Local admin on a host | 05 §2–4 |
| `SeImpersonate`, `SeBackup`, service misconfig on the host | [Machines/04-windows-privesc.md](../Machines/01-cheatsheets/04-windows-privesc.md) |
| Domain admin of a child domain | 05 §7 |
| A second subnet | [Machines/05-pivoting.md](../Machines/01-cheatsheets/05-pivoting.md) |
| Clock skew / Kerberos errors | 00 §0 |

## Reference (copied from other folders on this machine)

| Path | What |
|---|---|
| [02-reference/claude-red/](02-reference/claude-red/offensive-active-directory/SKILL.md) | long-form offensive AD notes (MIT, SnailSploit) |
| [02-reference/strix-active_directory.md](02-reference/strix-active_directory.md) | compact AD testing notes |
| [02-reference/codex-skills/](02-reference/codex-skills/) | 18 single-technique write-ups: kerberoasting, AS-REP, DCSync, golden ticket, pass-the-hash, NTLM relay, ESC1, ZeroLogon, psexec/WMI, IPv6 takeover, full attack chain |

## Honest status

- Written from memory on 2026-12-09. **No AD tool is installed on this machine** (no impacket, NetExec, certipy, bloodyAD, BloodHound, evil-winrm, kerbrute, Responder), so no command here was executed. Tool flags change between versions: `<tool> -h` settles it.
- Checked: every hashcat mode number (hashcat 7.1.2), rule-file path, `xfreerdp3` flags.
- If the CTF has AD, install the tools the evening before; the list is at the bottom of 00.
