# CTF Cheatsheets — Web Category (offline / no-AI kit)

Big, copy-paste-ready references for solving **hard** web challenges without internet/AI during a comp. Each sheet is built around: **how to identify the vuln → defenses & their bypasses → ready PoCs →** **chaining → a decision tree → recent CTF archetypes.**

## Web

- [x] 

- [CSRF](file:///home/rassim/ctf-cheatsheets/web/csrf.md) — bot model, SameSite/token/Fetch-Metadata bypasses, CSWSH, chaining → ATO/XSS

- [x] 

- XSS (reflected/stored/DOM, mutation, CSP bypass, filter evasion)

- [x] 

- SSTI (Jinja2/Twig/Freemarker/ERB/Velocity → RCE)

- [x] 

- SQLi (union/blind/time, WAF bypass) + NoSQLi

- [x] 

- SSRF (cloud metadata, gopher, DNS rebinding, IP-filter bypass)

- [x] 

- XXE / XML

- [x] 

- Prototype pollution → gadget RCE/XSS

- [ ] 

- JWT / OAuth / OIDC / SAML

- [ ] 

- Deserialization (PHP/Python pickle/Java/Node)

- [x] 

- HTTP request smuggling (CL.TE / TE.CL / H2.CL)

- [ ] 

- Cache poisoning / deception

- [x] 

- File upload → RCE/XSS

- [x] 

- Race conditions

- [x] 

- GraphQL

- [x] 

- XS-Leaks

- [ ] 

- Path traversal / LFI / RFI

> Convention per sheet: §identify → §preconditions → §defenses↔bypasses → §PoC library → §chaining → §decision tree → §recent CTF archetypes → §recon checklist.

Next: tell me which to write and I'll match this CSRF sheet's depth.

