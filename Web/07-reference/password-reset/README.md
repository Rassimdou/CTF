# Password-Reset vuln

This folder catalogs public research and disclosure material about password-reset, forgot-password, and adjacent account-recovery components.

## Contents

- [real-findings/](real-findings/README.md) — concrete researcher findings, public bounty records, and disclosed vulnerabilities with evidence labels.
- [SOURCE-INDEX.md](SOURCE-INDEX.md) — master index of the collected sources.
- [disclosures/](disclosures/README.md) — vendor advisories, CVE/GHSA records, and public disclosure records.
- [writeups/](writeups/README.md) — mixed technical writeups; labs and generic explainers are explicitly marked.
- [standards/](standards/README.md) — standards, testing guidance, and academic studies.
- [research/](research/METHODOLOGY.md) — collection methodology, taxonomy, synthesis, test checklist, and defensive guidance.

## Scope and date

The target is the server-side and web-facing password-reset flow: request initiation, token delivery, reset completion, session handling, and closely coupled recovery mechanisms. The real-findings section emphasizes concrete public research and disclosures available by 2026-08-20.

“Every” is treated as a reproducible collection goal, not a claim that the public internet has a finite, perfectly searchable set. Sources were deduplicated, primary advisories were preferred, and less authoritative or adjacent items are labeled.

## Safety and copyright

Use the testing material only against systems you own or are explicitly authorized to assess. The notes paraphrase source material and link to the original pages; they intentionally omit full article reproduction, private disclosures, real tokens, and turnkey attack automation.
