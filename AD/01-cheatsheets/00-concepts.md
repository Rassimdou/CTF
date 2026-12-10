# Active Directory — concepts first (read this once, before the command sheets)

Goal: after this page every command in the other sheets should answer the question *"which rule of AD am I abusing here?"*.
Coming from web: think of AD as **one big SSO system** (Kerberos + NTLM) on top of **one big database of objects with ACLs** (LDAP).
Almost every attack is either *stealing/forging a credential for the SSO* or *abusing a permission in the database*.

## 1. The pieces

| Word | What it is | Web analogy |
|---|---|---|
| **Domain** (`corp.local`) | one administrative unit: users, computers, groups, policies | one tenant |
| **Domain Controller (DC)** | the server that stores the database and answers logins. Runs LDAP (389), Kerberos (88), DNS (53), SMB (445) | identity provider + user DB |
| **Forest / trust** | several domains that trust each other's logins | federated SSO |
| **Object** | a row in the database: user, computer, group, OU, GPO, certificate template… | a record |
| **`ntds.dit`** | the database file on the DC, contains every password hash | the `users` table |
| **Computer account** (`PC01$`) | every joined machine is also a "user" with its own (random) password | a service identity |
| **Service account** | a user account that a service (SQL, IIS…) runs as; usually a human-chosen password | API user |
| **SPN** (`MSSQLSvc/sql01.corp.local:1433`) | the name that links a *service* to the *account* running it | audience / client_id |
| **Group** | members inherit the group's rights. *Domain Admins* = admin on everything | role |
| **OU / GPO** | folders of objects, and policies (settings, scripts) pushed to everything in the folder | config management |
| **SYSVOL** | a share on the DC every user can read: policies and logon scripts | public static bucket |
| **SID / RID** | unique id of a principal: `S-1-5-21-<domain>-<RID>`. RID 500 = built-in Administrator, 512 = Domain Admins, 519 = Enterprise Admins | user id |

Names you will mix up: `sAMAccountName` = `jdoe` (old-style login) · `UPN` = `jdoe@corp.local` · `FQDN` = `dc01.corp.local` · NetBIOS domain = `CORP`.

## 2. Two login protocols

### NTLM (old, still everywhere)

```
client ── "I am jdoe" ──────────────▶ server
client ◀── random challenge ──────── server
client ── HMAC(challenge, NT hash) ─▶ server ── asks the DC "is this right?"
```

- **NT hash** = `MD4(password)`, no salt. It is what Windows stores, and it is *all* the client needs to answer the challenge.
  → having the hash = having the password for NTLM: **pass-the-hash**.
- The answer the client sends (**NetNTLMv2 response**) is *not* the hash. You cannot pass it; you can **crack** it offline, or
  **relay** it: sit in the middle and forward the victim's challenge/response to another server, which then logs *you* in as the victim.
- Relay is stopped by **SMB/LDAP signing** (the session is tied to a key you do not have). That is why the sheets keep asking "is signing on?".
- To capture or relay you need the victim to connect to you: **poisoning** (answer LLMNR/NBT-NS name lookups) or **coercion** (ask a machine, via RPC, to authenticate to you).

### Kerberos (default in a domain)

```
1. AS-REQ   user ─────────────▶ KDC (on the DC)    "I am jdoe" + timestamp encrypted with jdoe's key   (= pre-authentication)
2. AS-REP   user ◀───────────── KDC                TGT (encrypted with the krbtgt key) + session key (encrypted with jdoe's key)
3. TGS-REQ  user ─── TGT ─────▶ KDC                "I want a ticket for MSSQLSvc/sql01"
4. TGS-REP  user ◀───────────── KDC                service ticket (encrypted with the SERVICE ACCOUNT's key)
5. AP-REQ   user ─── ticket ──▶ service            service decrypts it with its own key, reads who you are (the PAC), lets you in
```

- A user's **key** is derived from the password (RC4 key = the NT hash; AES keys = salted). The **krbtgt** account's key signs every TGT.
- The **PAC** inside a ticket lists your groups. Services trust it because it is encrypted/signed with keys only the DC and the service know.
- The KDC does **not** check whether you are allowed to use a service: it gives a ticket for any SPN to any authenticated user. The service decides later.
- Kerberos needs **names** (SPNs) and **synchronised clocks** (±5 min). Using an IP or a wrong clock → errors, not "access denied".

Every Kerberos attack is one of these steps misused:

| Attack | Step abused | Why it works |
|---|---|---|
| Username enumeration, password spray (kerbrute) | 1 | the KDC answers differently for unknown user / wrong password |
| **AS-REP roasting** | 2 | if an account has "no pre-authentication", anyone gets its AS-REP; part of it is encrypted with the user's key → crack offline |
| **Kerberoasting** | 4 | the service ticket is encrypted with the service account's password-derived key, and any user may request it → crack offline |
| **Pass-the-ticket** | 3/5 | a ticket file (`.ccache`/`.kirbi`) is a bearer token: copy it, use it |
| **Overpass-the-hash** | 1 | NT hash = RC4 key → ask for a real TGT with only the hash |
| **Silver ticket** | 5 | you know a service account's key → write your own service ticket with any user and groups in the PAC; the DC is never asked |
| **Golden ticket** | 3 | you know the krbtgt key → write your own TGT for anyone |
| **Unconstrained delegation** | 5 | the user's TGT is *included* in the ticket for that host → admin of the host collects TGTs of whoever connects (coerce the DC → DC's TGT) |
| **Constrained delegation** | S4U | account X may ask tickets *on behalf of any user* for a listed service → own X, impersonate an admin to that service |
| **RBCD** | S4U | same, but the list is stored on the **target** (`msDS-AllowedToActOnBehalfOfOtherIdentity`) → if you can write that attribute, you add an account you own |
| **noPac, MS14-068** | PAC | bugs in how the KDC builds/validates the PAC |

Cheat line: **TGT = "I am me", valid at the KDC. Service ticket = "I am me, for that service". Whoever holds the key that encrypts a ticket can forge it.**

## 3. Authorisation: everything is an object with an ACL

Each object has a list of entries: *principal P has right R on me*. AD admins delegate tasks with these, and leave mistakes.

| Right | Plain meaning |
|---|---|
| GenericAll | full control |
| GenericWrite / WriteProperty | change attributes (add an SPN, a logon script, a key, delegation settings) |
| WriteDACL | edit the ACL itself → give yourself GenericAll |
| WriteOwner | become owner → owners may edit the ACL |
| ForceChangePassword | set a new password without knowing the old one |
| AddMember / Self | put someone (yourself) in the group |
| "Replicating Directory Changes (All)" | ask a DC for password data like another DC would → **DCSync** |

**BloodHound** loads all objects, memberships, sessions and ACLs into a graph and finds the chain
*me → right → object → member of → … → Domain Admins*. Each arrow ("edge") is one small abuse; sheet 03 maps edge → command.
This is why you re-run it for every new account: a new account is a new starting node.

Two special attributes: **LAPS** (random local-admin password of a computer, stored in AD, readable by some group) and
**gMSA** (service account whose password AD manages; some principals may read it).

## 4. Certificates (ADCS) as a second kind of credential

A CA in the domain issues certificates from **templates**. With a certificate that says "I am X" you can do Kerberos login
(**PKINIT**) as X — and the DC even hands back X's NT hash. So: *get a certificate for someone else = become them*.

- **ESC1** in one sentence: the template lets the requester type the name that goes into the certificate, and you are allowed to enroll.
- Most other ESCs are ways to reach that situation: edit the template (ESC4), control the CA (ESC7), relay a machine's login to the CA's web page (ESC8), or change your own UPN so the CA writes the admin's name (ESC9/10/16).
- **Shadow credentials**: instead of asking the CA, write your own public key into the victim's `msDS-KeyCredentialLink` attribute (needs write on the victim) and log in with PKINIT.

## 5. Where secrets live on Windows

| Store | Contains | Needs |
|---|---|---|
| **SAM** (registry hive) | NT hashes of *local* accounts | local admin |
| **LSA secrets** | service-account passwords in clear, the machine account's hash, cached domain logons (DCC2) | local admin |
| **LSASS** (process memory) | hashes, Kerberos tickets, sometimes cleartext of every logged-on user | local admin / SeDebug |
| **DPAPI** | browser passwords, saved credentials, Wi-Fi keys — encrypted with keys derived from the user's password | the user or admin |
| **NTDS.dit** (DC only) | every domain account's hashes and Kerberos keys | DCSync right or admin on a DC |

The whole game is a loop: **credential → access to a host or an ACL edge → more credentials** until one of them is Domain Admin.

## 6. Crack, pass, relay, forge — what a secret lets you do

| You hold | Crack | Pass / use directly | Relay | Forge |
|---|---|---|---|---|
| Cleartext password | — | everything | — | — |
| NT hash | yes (fast) | NTLM logins, request a TGT | — | silver ticket (if it is a service/machine hash) |
| NetNTLMv2 response | yes (medium) | no | yes, while the victim is connecting | — |
| AS-REP / TGS blob | yes (medium) | no | — | — |
| Ticket (`.ccache`) | no | yes, until it expires | — | — |
| krbtgt hash | — | — | — | golden ticket |
| Certificate (`.pfx`) | — | PKINIT → TGT + NT hash | — | with the CA key: any certificate |

## 7. Glossary

**KDC** Kerberos server on the DC · **TGT** ticket-granting ticket · **ST / TGS** service ticket · **PAC** group list inside a ticket ·
**krbtgt** account whose key signs TGTs · **realm** Kerberos name of the domain (upper-case) · **GC** global catalog (forest-wide LDAP, 3268) ·
**MAQ** MachineAccountQuota: how many computers a normal user may join (default 10) · **UAC flags** `userAccountControl` bit field ·
**S4U2self / S4U2proxy** the two Kerberos extensions behind delegation · **PKINIT** Kerberos login with a certificate ·
**DCSync** replication request that returns hashes · **Coercion** making a machine authenticate to you ·
**Protected Users** group that forbids NTLM/RC4/delegation for its members · **AdminSDHolder / adminCount** protection template for privileged accounts.

## 8. Resources — ordered

**Read first (understanding)**

| Resource | Why |
|---|---|
| zer1t0, *Attacking Active Directory: 0 to 0.9* — <https://zer1t0.gitlab.io/posts/attacking_ad/> | the best single text: every concept above, in depth, with the protocols |
| hackndo blog (Pixis) — <https://en.hackndo.com/kerberos/> then the NTLM relay, delegation, pass-the-hash posts | short, drawn explanations of one mechanism each |
| Tarlogic, *How Kerberos works* — <https://www.tarlogic.com/blog/how-kerberos-works/> | Kerberos message by message |
| adsecurity.org (Sean Metcalf) — <https://adsecurity.org/> | classic posts on kerberoast, golden/silver tickets, delegation |
| SpecterOps, *Certified Pre-Owned* — <https://posts.specterops.io/certified-pre-owned-d95910965cd2> | the original ADCS (ESC1–8) research |

**Open while working (reference)**

| Resource | Why |
|---|---|
| The Hacker Recipes — <https://www.thehacker.recipes/> | each attack: theory paragraph + Linux and Windows commands |
| HackTricks AD methodology — <https://book.hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html> | broad checklist |
| Orange Cyberdefense AD mindmap — <https://orange-cyberdefense.github.io/ocd-mindmaps/> | one picture: "I have X → try Y" |
| InternalAllTheThings — <https://swisskyrepo.github.io/InternalAllTheThings/> | payload-style lists (where PayloadsAllTheThings moved its AD pages) |
| WADComs — <https://wadcoms.github.io/> | pick what you have (user, hash, shell) → ready commands |
| NetExec wiki — <https://www.netexec.wiki/> | every `nxc` protocol and module |
| Certipy wiki — <https://github.com/ly4k/Certipy/wiki> | exact syntax for each ESC |
| BloodHound docs, edges — <https://bloodhound.specterops.io/> | what each edge means and how to abuse it |
| ired.team — <https://www.ired.team/> | lab notes with screenshots, Windows side |
| dirkjanm.io — <https://dirkjanm.io/> | relay, krbrelayx, delegation research |

**Practice / watch**

| Resource | Why |
|---|---|
| GOAD lab — <https://github.com/Orange-Cyberdefense/GOAD> + walkthrough <https://mayfly277.github.io/> | a full vulnerable forest to run locally, solved step by step |
| 0xdf write-ups — <https://0xdf.gitlab.io/> (tags: `active-directory`, `bloodhound`, `adcs`) | every retired HTB AD box explained |
| IppSec search — <https://ippsec.rocks/> | type a technique, get the exact video timestamp |
| HTB Academy *Introduction to Active Directory*, TryHackMe *Active Directory Basics* | guided, beginner level |

Local copies with more depth: [claude-red AD notes](../02-reference/claude-red/offensive-active-directory/SKILL.md) ·
[full attack chain](../02-reference/codex-skills/active-directory-full-attack-chain/SKILL.md).
