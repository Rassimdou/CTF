# Master source index

Collection date: 2026-08-20
Scope: web-facing password-reset and account-recovery components, plus clearly labeled adjacent disclosures.

The [real-findings collection](real-findings/FINDINGS-INDEX.md) is the primary reading path for concrete researcher findings. The [disclosure catalog](disclosures/CVE-CATALOG.md) contains the long-tail CVE/GHSA records. The links below point to concise local notes or the original primary source.

## Real findings and public researcher disclosures

See [real-findings/FINDINGS-INDEX.md](real-findings/FINDINGS-INDEX.md). It includes public program/vendor records and researcher case reports for GitHub, Facebook, InvoicePlane, Zender, Revive Adserver, Easy Digital Downloads, FuelCMS, and undisclosed bounty targets. Each record is labeled A, B, or C according to the strength of its public evidence.

## Standards and research

| Source | Local note | Original |
|---|---|---|
| OWASP Forgot Password Cheat Sheet | [note](standards/OWASP-Forgot-Password.md) | [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) |
| OWASP WSTG reset testing | [note](standards/OWASP-WSTG-AT-09.md) | [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/09-Testing_for_Weak_Password_Change_or_Reset_Functionalities) |
| CWE-640 | [note](standards/CWE-640.md) | [MITRE](https://cwe.mitre.org/data/definitions/640.html) |
| PortSwigger reset poisoning | [note](standards/PortSwigger-Password-Reset-Poisoning.md) | [Web Security Academy](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning) |
| Skeleton Scribe Host-header research | [note](standards/Skeleton-Scribe-Host-Header.md) | [Original](https://www.skeletonscribe.net/2013/05/practical-http-host-header-attacks.html?m=0) |
| DIMVA 2021 email-reset study | [note](standards/Academic-Email-Reset-DIMVA-2021.md) | [PDF](https://theseclab.org/publications/dimva2021youvegotmail.pdf) |
| 2016 recovery privacy study | [note](standards/Academic-Privacy-Leakage-2016.md) | [ArXiv](https://arxiv.org/abs/1608.01492) |
| ITU-T X.1236 | [note](standards/ITU-X1236.md) | [ITU](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.1236-202311-I%21%21PDF-E&lang=f&type=items) |

## Independent writeups and tutorials

| Source | Local note | Main theme |
|---|---|---|
| m8sec | [note](writeups/m8sec-password-reset-poisoning.md) | Host and forwarded-host poisoning |
| Securitum | [note](writeups/Securitum-improper-token-validation.md) | Improper token validation |
| OnSecurity | [note](writeups/OnSecurity-token-disclosure.md) | Token in API response |
| Pentest-Tools FuelCMS | [note](writeups/Pentest-Tools-FuelCMS.md) | Token leak, poisoning, and SQLi chain |
| SecuringLaravel | [note](writeups/SecuringLaravel-stealing-password-tokens.md) | Framework/proxy token exposure |
| Herish case study | [note](writeups/Herish-password-reset-case-study.md) | Recovery API logic flaw |
| Herish validation | [note](writeups/Herish-broken-reset-validation.md) | Broken token/account validation |
| Shakhawat | [note](writeups/Shakhawat-password-reset-otp.md) | OTP disclosed in response |
| Bug Culture | [note](writeups/Bug-Culture-reset-poisoning.md) | Reset poisoning |
| Red Secure Tech | [note](writeups/RedSecureTech-host-header.md) | Host-header poisoning |
| Red Secure Tech mailcow | [note](writeups/RedSecureTech-mailcow.md) | Secondary mailcow explanation |
| NanoTesting | [note](writeups/NanoTesting-host-header.md) | Host-header injection |
| Axeploit | [note](writeups/Axeploit-reset-poisoning.md) | Current practitioner guidance |
| Learn Hacking | [note](writeups/LearnHacking-PortSwigger-lab.md) | PortSwigger lab |
| Destinyoo | [note](writeups/Destinyoo-forwarded-host-lab.md) | Middleware forwarded-host lab |
| IppSec | [note](writeups/IppSec-video.md) | Training video |
| Seven Seas | [note](writeups/SevenSeas-video.md) | Training video |
| AppSecBrief | [note](writeups/AppSecBrief-host-header.md) | Host-header attack chains |

The direct URLs and provenance labels for this section are repeated in [writeups/CATALOG.md](writeups/CATALOG.md).

## Primary disclosure notes

| Product/advisory | Local note | Main weakness |
|---|---|---|
| Craft CMS CVE-2022-29933 | [note](disclosures/Craft-CMS-CVE-2022-29933.md) | Host-header poisoning |
| mailcow CVE-2025-25198 | [note](disclosures/mailcow-CVE-2025-25198.md) | Host-header poisoning |
| Sylius CVE-2022-24743 | [note](disclosures/Sylius-GHSA-mf3v-f2qq-pf9g.md) | Reusable token |
| Known CVE-2026-26273 | [note](disclosures/Known-CVE-2026-26273.md) | HTML token reflection |
| OpenAEV CVE-2026-24467 | [note](disclosures/OpenAEV-CVE-2026-24467.md) | Brute-forceable/non-expiring token |
| Vikunja CVE-2026-28268 | [note](disclosures/Vikunja-CVE-2026-28268.md) | Stale-token invalidation |
| Coolify GHSA-cgj8-7m5q-x5gv | [note](disclosures/Coolify-GHSA-cgj8-7m5q-x5gv.md) | Forwarded-host trust |
| LinkAce CVE-2026-40905 | [note](disclosures/LinkAce-CVE-2026-40905.md) | Forwarded-host trust |
| FOSSBilling CVE-2026-53646 | [note](disclosures/FOSSBilling-CVE-2026-53646.md) | Token reuse/expiry |
| Payload CMS CVE-2026-34751 | [note](disclosures/Payload-CMS-CVE-2026-34751.md) | Recovery input validation |
| Post SMTP CVE-2025-11833 | [note](disclosures/Post-SMTP-CVE-2025-11833.md) | Email-log token exposure |
| ZITADEL CVE-2025-64101 | [note](disclosures/ZITADEL-CVE-2025-64101.md) | Forwarded-host trust |
| Statamic CVE-2026-27593 | [note](disclosures/Statamic-CVE-2026-27593.md) | Token capture |
| osTicket CVE-2026-18363 | [note](disclosures/osTicket-CVE-2026-18363.md) | Expiry bypass |
| Flarum CVE-2026-39923 | [note](disclosures/Flarum-CVE-2026-39923.md) | Post-reset expiry omission |
| FuelCMS PTT-2025-025/029/030 | [note](disclosures/FuelCMS-PTT-2025-025-030.md) | Multi-finding reset chain |

## Long-tail CVE/GHSA and public product disclosures

See [disclosures/CVE-CATALOG.md](disclosures/CVE-CATALOG.md), grouped by:

- reset-link construction and Host/proxy trust;
- token disclosure, reflection, or secret exposure;
- token generation, entropy, and prediction;
- token validation, binding, and recovery logic;
- token reuse, expiry, and invalidation;
- session invalidation and adjacent reset controls.

The catalog includes product records for Economizzer, @perfood/couch-auth, PILOS, Sub2API, LaraDashboard, OneUptime, OpenXDMoD, Dell Secure Connect Gateway, Liferay, UserPro, GLPI, Codoforum, CTROMS, EMSigner, AnythingLLM, Easy Digital Downloads, Zender, PSW, Sufirmam, AutomationDirect Productivity Suite, Lunary, Fleet, Wallos, Open eClass, Shopware, Dradis, Discourse, listmonk, TYPO3, Nextcloud, Budibase, AVideo, and InvoicePlane, in addition to the individually documented advisories above.

## Reading order

1. Read [METHODOLOGY.md](research/METHODOLOGY.md) for scope and confidence.
2. Use [TAXONOMY.md](research/TAXONOMY.md) to group findings.
3. Read [CROSS-SOURCE-SYNTHESIS.md](research/CROSS-SOURCE-SYNTHESIS.md) for common patterns.
4. Use [TESTING-CHECKLIST.md](research/TESTING-CHECKLIST.md) and [DEFENSIVE-GUIDANCE.md](research/DEFENSIVE-GUIDANCE.md) for authorized review and remediation.
