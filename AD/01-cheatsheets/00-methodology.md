# Active Directory — methodology and "what next"

> **What is going on.** AD is a loop: a credential gives access to a host or to a permission in the directory, which yields the next credential, until one of them is Domain Admin. What you hold right now (nothing → one user → local admin → domain admin) decides which attacks exist, so this page routes by access level. New to AD: read [00-concepts.md](00-concepts.md) first (30 minutes); the reading list is in its [§8](00-concepts.md#8-resources--ordered).

Variables used in every sheet: `$DC` = DC IP · `$DOM` = `corp.local` · `$U` `$P` = user / password · `$H` = NT hash · `$T` = target host.

```bash
export DC=10.10.10.10 DOM=corp.local U=jdoe P='Passw0rd!'
```

## 0. Before anything (most "it doesn't work" comes from here)

```bash
echo "$DC dc01.$DOM $DOM dc01" | sudo tee -a /etc/hosts      # Kerberos needs names, not IPs
sudo ntpdate -u $DC                                          # clock skew > 5 min → KRB_AP_ERR_SKEW
# no root / can't change the clock:
faketime "$(ntpdate -q $DC | awk '{print $1" "$2}')" <command>
export KRB5CCNAME=$PWD/user.ccache                           # use a ticket: add -k -no-pass to impacket tools
```

- Get the real names first: `nxc smb $DC` prints hostname + domain; `nmap -p 389 --script ldap-rootdse $DC`.
- Kerberos auth = `-k` and the **FQDN** as target (`dc01.corp.local`), never the IP.
- "STATUS_ACCOUNT_RESTRICTION" / NTLM disabled → use Kerberos (`-k`). "KDC_ERR_ETYPE_NOSUPP" → RC4 disabled, use AES keys.

## 1. Decision flow by access level

### A. No credentials

| Try | Command sheet |
|---|---|
| Port scan, names, SMB signing, null/guest sessions | [01-enumeration.md](01-enumeration.md) §1–2 |
| Usernames: RID cycling, LDAP anonymous, kerbrute with a name list, website/staff pages, metadata | 01 §3 |
| AS-REP roast the user list | [02-kerberos-and-credentials.md](02-kerberos-and-credentials.md) §1 |
| Password spray (`Season+Year!`, `Company123`, username = password) | 02 §4 |
| Anonymous shares: scripts, backups, `Groups.xml`, `.kdbx`, configs | 01 §4 |
| Other services on the DC/hosts: web app, MSSQL, WinRM, FTP, NFS → foothold like any machine | [../../Machines/](../../Machines/README.md) |
| LLMNR/NBT-NS poisoning, coercion + relay (only when the lab has traffic or signing is off) | 02 §5 |
| Pre-auth CVEs on old DCs: ZeroLogon (destructive), PetitPotam unauth, MS17-010 | 02 §6 |

### B. One domain user (any privilege)

1. **BloodHound** collection, then read: *Shortest paths to Domain Admins*, *Outbound object control* of your user and of every group you are in → [03-acl-and-delegation.md](03-acl-and-delegation.md).
2. **Kerberoast** + **AS-REP roast** everything → crack ([02](02-kerberos-and-credentials.md)).
3. **ADCS**: `certipy find -vulnerable` → [04-adcs.md](04-adcs.md). Very often the intended path.
4. **Shares** as the user: SYSVOL/NETLOGON scripts, GPP, home dirs, IT shares ([01](01-enumeration.md) §4).
5. **LDAP loot**: `description`/`info` fields with passwords, LAPS, gMSA, `userPassword`, `unixUserPassword`.
6. **Password policy** → spray the password you have against every user (reuse), then spray seasonal ones.
7. **MachineAccountQuota** > 0 → you can add a computer: RBCD, noPac, ESC-style abuses need one.
8. **Where am I admin / can I log in?** `nxc smb|winrm|rdp|mssql <subnet> -u -p` → `(Pwn3d!)`.
9. Coercion (PetitPotam/PrinterBug/DFSCoerce) as an authenticated user → relay to LDAP/ADCS, or capture on an unconstrained-delegation host.

### C. Local admin / SYSTEM on a domain host

1. Dump: SAM, LSA secrets, LSASS, DPAPI, cached tickets → [05-lateral-movement-and-dumping.md](05-lateral-movement-and-dumping.md).
2. Machine account hash (`HOST$`) is a domain account: use it for LDAP/BloodHound, silver tickets, RBCD on itself.
3. Reuse every hash/password across the subnet (local admin reuse, service accounts).
4. Logged-on users / scheduled tasks / services running as domain accounts → their creds are in LSASS or LSA secrets.
5. Unconstrained delegation on this host? Coerce the DC → TGT of `DC$` → DCSync.

### D. Domain Admin / replication rights

`secretsdump` (DCSync) → `krbtgt` + all hashes → flags on every host; child → parent domain via trust key / SID history ([05](05-lateral-movement-and-dumping.md) §7).

## 2. Stuck list (AD edition)

- Re-run BloodHound **as the new principal** after every new credential; mark owned; re-check outbound control. Collection with `-c All` and a second pass with `--zip` from a different user finds different sessions/ACLs.
- A **disabled / expired / must-change-password** account: `STATUS_PASSWORD_MUST_CHANGE` → change it with `smbpasswd -r $DC -U user` or `nxc smb … -M change-password`; it is a valid credential.
- `STATUS_ACCOUNT_LOCKED_OUT` → you sprayed too fast; check `nxc smb $DC -u $U -p $P --pass-pol` first.
- Password works for SMB but no shell → try WinRM (5985), RDP, MSSQL, then *what can this user write/read*, not *where can it log in*.
- Group memberships that give powers by themselves: Backup Operators, Server Operators, Account Operators, DnsAdmins, Print Operators, Remote Management Users, Group Policy Creator Owners, Schema/Enterprise Admins, `LAPS` readers, `Protected Users` (blocks NTLM/delegation — use Kerberos + AES).
- Computer accounts you created or own can do everything a user can for Kerberos attacks.
- Check **deleted objects** (AD Recycle Bin), **GPO** write rights, **DNS** records, **trusts**, **Pre-Windows 2000** computer accounts (password = lowercase hostname), **timeroast**.
- Hash won't crack → it may not need to: pass it, relay it, or use it for a silver ticket.
- Flags: `C:\Users\<user>\Desktop\user.txt`, `C:\Users\Administrator\Desktop\root.txt`; multi-host labs hide them on each machine.

## 3. Tooling map

| Job | Linux | From a Windows shell |
|---|---|---|
| Swiss-army | NetExec `nxc` | — |
| Protocol scripts | impacket (`GetUserSPNs`, `secretsdump`, `psexec`, `getTGT`, `getST`, `addcomputer`, `rbcd`, `dacledit`, `owneredit`) | Rubeus, mimikatz |
| Graph | `bloodhound-python`, RustHound-CE → BloodHound CE | SharpHound |
| LDAP edits | `bloodyAD`, `ldapmodify`, `net rpc` | PowerView, AD module |
| ADCS | `certipy` | Certify |
| Shell | `evil-winrm`, `psexec.py`, `wmiexec.py`, `xfreerdp3` | — |
| Poison / relay / coerce | Responder, `ntlmrelayx`, `PetitPotam.py`, `coercer`, `mitm6` | — |
| User enum / spray | `kerbrute` | — |
| Crack | hashcat | — |

Installed on this box (checked 2026-12-09): `smbclient`, `rpcclient`, `kinit`, `nmap`, `hydra`, `hashcat`, `xfreerdp3`, Metasploit, Python `ldap3`.
**Not installed:** impacket, NetExec, BloodHound collectors, certipy, bloodyAD, evil-winrm, kerbrute, Responder, ldapsearch.
