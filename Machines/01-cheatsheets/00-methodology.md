# Machines (boot2root) — methodology and stuck list

> **What is going on.** A box is solved in two jumps: outside → a command running as a low user (foothold), then low user → root/SYSTEM (privilege escalation). Both jumps come from *enumeration*: listing everything and noticing the one thing that is unusual. New to machines: read [00-concepts.md](00-concepts.md) first; the reading list is in its [§10](00-concepts.md#10-resources--ordered).

Variables used in every sheet: `$T` = target IP · `$ME` = your VPN IP (`ip -4 addr show tun0`) · `$LP` = your listener port.

```bash
export T=10.10.10.10 ME=$(ip -4 -o addr show tun0 | awk '{print $4}' | cut -d/ -f1) LP=443
mkdir -p ~/boxes/name/{scans,loot,www} && cd ~/boxes/name
```

## 1. Loop

| Phase | Do | Sheet |
|---|---|---|
| Scan | all TCP ports, then scripts/versions on the open ones, then top UDP | [01](01-recon-and-services.md) §1 |
| Enumerate **every** service before attacking one | per-port table | [01](01-recon-and-services.md) §2 |
| Web | vhosts, directories, tech, source, then the bug class | [../../Web/](../../Web/README.md) |
| Foothold | exploit / creds / upload → reverse shell | [02](02-shells-and-transfers.md) |
| Stabilise | TTY upgrade, note user/groups/hostname/IPs | [02](02-shells-and-transfers.md) §3 |
| Loot as the user | configs, DB creds, history, keys, other users | [03](03-linux-privesc.md) §2 · [04](04-windows-privesc.md) §2 |
| Escalate | checklist top to bottom | [03](03-linux-privesc.md) · [04](04-windows-privesc.md) |
| Next host | new subnets, pivot, reuse creds | [05](05-pivoting.md) · [06](06-passwords-and-cracking.md) |
| Domain-joined Windows | switch to the AD sheets | [../../AD/](../../AD/README.md) |

Write down every username, password, hash, hostname, version and path as you see it (`loot/creds.txt`). Most boxes are solved by
reusing something seen earlier.

## 2. Version → exploit, quickly

```bash
searchsploit <product> <version>;  searchsploit -x <id>;  searchsploit -m <id>
msfconsole -q -x "search <product>; exit"
# search engines: "<product> <version> exploit" · "<product> <version> CVE" · "<product> RCE github poc"
```

Read a public exploit before running it: fix the hard-coded IP/port/path, check Python 2 vs 3, check the target path/version check.
An exploit that "fails" often needs only a different URL prefix, a valid session cookie, or the right architecture.

## 3. Stuck list

**No foothold**

- Did the scan cover **all 65535 TCP ports** and **UDP top 100** (SNMP 161, TFTP 69, IPMI 623, NFS)? Re-scan: boxes drop packets (`--min-rate` too high).
- Hostname in the TLS cert / redirect / SMTP banner / SMB → add to `/etc/hosts`, then **vhost-fuzz**. Same IP often serves several apps.
- Web: different wordlist, add extensions (`php,txt,bak,zip,old,html,aspx,jsp`), fuzz inside every found directory, check `robots.txt`, `.git/`, `/backup`, comments, JS files, default creds, and every parameter for LFI/SQLi/SSTI.
- Every login form: default creds, `admin:admin`, username enumeration, SQLi, creds found elsewhere, register an account.
- Every username found → try as password, try on SSH/FTP/SMB/WinRM; every password → every user and service.
- Anonymous access: FTP, SMB, NFS, rsync, Redis, MongoDB, Elasticsearch, LDAP, SNMP `public`.
- Is a file you can write (FTP/SMB/upload) served by the web server? → web shell.
- Versions: exact version of **everything** → searchsploit. CMS plugins/themes count.
- IPv6 (`nmap -6`), second interface names from SNMP, client-side (does a user/bot open links or files you send?).

**Shell but no root**

- Run the automated script **and** read it completely; the hint is usually one odd line (a custom SUID, a cron, a group, a port on 127.0.0.1).
- `sudo -l`, groups (`id`), internal ports (`ss -tlnp` / `netstat -ano`) → forward them and treat as a new service.
- Other users' home dirs, `/opt`, `/srv`, `/var/www`, `/var/backups`, web app config → DB → password hashes → crack → `su`.
- Watch processes for a few minutes (`pspy`); cron jobs and scripts called by root without full paths.
- Anything **non-default**: compare installed packages / binaries / services with a stock OS; the custom one is the path.
- Password reuse: every password for `su root`, `su <user>`, `sudo`.
- Kernel exploit is the last resort on CTF boxes, the first on very old ones (check `uname -r` / `systeminfo` early).

## 4. Flags

Linux: `/home/*/user.txt`, `/root/root.txt` · Windows: `C:\Users\*\Desktop\user.txt`, `C:\Users\Administrator\Desktop\root.txt`.

```bash
find / -name 'user.txt' -o -name 'root.txt' -o -name 'flag*' 2>/dev/null
```

```powershell
Get-ChildItem -Path C:\Users -Recurse -Include user.txt,root.txt,flag* -ErrorAction SilentlyContinue
```

## 5. Tools on this box (checked 2026-12-09)

Installed: `nmap`, `ffuf`, `gobuster`, `nikto`, `hydra`, `hashcat` 7.1.2, `socat`, `nc`/`ncat`, `ssh`, `smbclient`, `rpcclient`,
`redis-cli`, `mysql`, `psql`, `xfreerdp3`, Metasploit (`msfconsole`, `msfvenom`), Python `pwntools`, SecLists at `~/SecLists`.
**Not installed:** `searchsploit`, `john` (+ the `*2john` converters), `feroxbuster`, `rustscan`, `chisel`, `ligolo-ng`, `proxychains`,
`rlwrap`, `evil-winrm`, `enum4linux-ng`, `smbmap`, `snmpwalk`/`onesixtyone`, `showmount`, `wpscan`, `whatweb`, linPEAS/winPEAS, `pspy`.
`rockyou.txt` is only present as `~/SecLists/Passwords/Leaked-Databases/rockyou.txt.tar.gz` — extract it before the CTF.
