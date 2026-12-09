# Writeup catalog

This is a broad compatibility index, not the provenance-first collection. Use [real-findings/FINDINGS-INDEX.md](../real-findings/FINDINGS-INDEX.md) for concrete reports and disclosures.

## Classification

- **Real or reported case:** m8sec, Securitum, OnSecurity, Pentest-Tools, SecuringLaravel, Herish, and Shakhawat.
- **Educational or secondary explanation:** Bug Culture, Red Secure Tech, NanoTesting, Axeploit, and AppSecBrief.
- **Training/lab only:** Learn Hacking, Destinyoo, IppSec, and Seven Seas.

| Source | Format | Main theme | Provenance |
|---|---|---|---|
| [m8sec](https://m8sec.dev/blog/password-reset-poisoning/) | Blog | Host and forwarded-host poisoning | Independent research |
| [Securitum](https://www.securitum.com/exploiting_improper_password_reset_token_validation_.html) | Blog | Broken server-side token validation | Independent research |
| [OnSecurity](https://onsecurity.io/article/pentest-files-account-takeover-via-password-reset-token-disclosure/) | Case study | Token returned in API response | Anonymized pentest |
| [Pentest-Tools](https://pentest-tools.com/blog/throwing-a-spark-in-fuelcms) | Disclosure writeup | FuelCMS token leak, poisoning, and SQLi chain | Vendor/product research writeup |
| [SecuringLaravel](https://securinglaravel.com/in-depth-stealing-password-tokens/) | Blog | Forwarded-host handling in Laravel ecosystems | Independent research |
| [Herish: $4,000 case](https://herish.me/blog/authbypass-password-reset-4000-bounty/) | Blog | API logic flaw in recovery flow | Secondary rewrite of a private bounty |
| [Herish: broken validation](https://herish.me/blog/auth-reset-flow-broken-validation/) | Blog | Token not validated or bound correctly | Independent educational writeup |
| [Shakhawat](https://shakhawat.me/write-ups/h1bh/h1bh2026/) | Writeup | OTP disclosed in HTTP response | Researcher self-published report |
| [Bug Culture](https://bugculture.io/pw-reset-poison/) | Blog | Reset poisoning and logic failures | Independent educational writeup |
| [Red Secure Tech](https://www.redsecuretech.co.uk/blog/post/password-reset-poisoning-host-header-attack/1005) | Blog | Host-header poisoning | Educational writeup |
| [Red Secure Tech: mailcow](https://www.redsecuretech.co.uk/blog/post/mailcow-host-header-poisoning-cve-2025-25198-explained/1003) | Blog | CVE-2025-25198 explanation | Secondary advisory explanation |
| [NanoTesting](https://www.nanotesting.com/blog/host-header-injection-explained) | Blog | Host and forwarded-host trust | Educational writeup |
| [Axeploit](https://axeploit.com/blog/password-reset-poisoning-the-15-minute-bug-that-takes-over-every-account-on-your-platform) | Blog | Reset poisoning testing patterns | Commercial educational content |
| [Learn Hacking](https://learnhacking.io/portswiggers-basic-password-reset-poisoning-walkthrough/) | Tutorial | PortSwigger basic lab | Training walkthrough |
| [Destinyoo](https://blog.destinyoo.com/Portswigger-Academy-Labs/Authentication-Vulnerabilities/Lab---Password-reset-poisoning-via-middleware) | Tutorial | Middleware forwarded-host lab | Training walkthrough |
| [IppSec](https://www.youtube.com/watch?v=KcYBV1L2w_s) | Video | Host header and mail-scanner behavior | Training video |
| [Seven Seas](https://www.youtube.com/watch?v=oWP53O0Kuzw) | Video | PortSwigger lab | Training video |
| [AppSecBrief](https://appsecbrief.com/articles/host-header-injection-password-reset-poisoning-cache-deception-ssrf/) | Blog | Host-header chains including reset poisoning | Educational writeup |

The catalog deliberately links to the original pages and keeps only short summaries.
