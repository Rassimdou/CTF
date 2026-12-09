# XML External Entity (XXE)

XXE challenges hide external-entity expansion inside a parser or a larger
analysis tool. The flag path is commonly local file read, SSRF, or blind
exfiltration through an error/output channel.

## Quick reference

- **Typical sinks / entry points:** XML configuration, document import, Java XML parsers, analysis databases.
- **Detection signal:** attacker-controlled XML reaches a parser with external entities enabled.
- **Escalation path to flag:** read `/flag`, trigger an internal request, or exfiltrate through a remote callback.
- **Tooling:** parser/source audit, XML payloads, controlled callback endpoint.

## Writeups

### 1. Protected-by-Java-SE — RealWorldCTF 2024
- **Idea:** Exploit XXE in CodeQL’s Java analysis flow to read the world-readable `/flag`, then use CodeQL’s own dataflow modeling to rediscover the vulnerable XML path.
- **Difficulty:** high
- **Link:** https://intrigus.org/research/2025/05/07/realworld-ctf-2024-using-codeql-to-find-bugs-in-codeql/

### 2. unagi — CSAW CTF 2019
- **Idea:** Bypass the XML WAF by submitting UTF-16BE encoded XML, use XXE to read server files, then apply a PHP filter wrapper to return the flag as Base64.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/16446

### 3. Cars — FireShell CTF 2020
- **Idea:** Switch the comment API to `application/xml`, confirm the server parses the XML body, and inject an external entity whose value is reflected in the JSON response to read the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/19044

### 4. Juggle — 35C3 CTF
- **Idea:** Modify the supplied XML document to declare a `SYSTEM` entity for `/flag`, then reference that entity in the parsed change-log text to obtain direct file disclosure.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/12782

### 5. Extraterrestrial — NahamCon CTF 2020
- **Idea:** Recognize that the server’s array-style error response is an XML parser oracle, inject an external entity referencing the flag, and recover the file contents from the reflected structure.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/21608

### 6. Alex Fan Club API — LIT CTF 2021
- **Idea:** Abuse blind XXE in the XML API’s `fromstring` parsing, exfiltrate the entity value through a timing/request channel, and reconstruct the flag from the returned data.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29293

### 7. XML is stupid — Neuland CTF 2022 Winter
- **Idea:** Upload XML containing a `SYSTEM` entity for `/opt/next/flag.txt`; the server’s XML parser expands the entity and reflects the flag in the rendered result.
- **Difficulty:** medium
- **Link:** https://hackerask.com/posts/neuland-ctf-2022-winter/

### 8. EXtravagant — NahamCon CTF 2022
- **Idea:** Submit XML with an external entity referencing `/var/www/flag.txt`, then use the XML viewing endpoint to reflect the entity-expanded file contents.
- **Difficulty:** medium
- **Link:** https://0x1rootjkqsta.hashnode.dev/nahamcon-ctf-2022-web-exploitation-all-challenges-writeup

### 9. Language generator — CTF17
- **Idea:** Decode the application’s URL/Base64-wrapped XML fields, inject an external entity into the generated document, and use the parser response to disclose a local file.
- **Difficulty:** high
- **Link:** https://sfi.pl/documents/12/SFI17_ctf_writeup.pdf

### 10. gphotos — Google CTF 2019
- **Idea:** Exploit ImageMagick’s XML-capable image processing path to perform XXE, then use the parser’s valid-XML response behavior to retrieve readable local files.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15840

### 11. Ezxxe — SJTU-CTF 2019
- **Idea:** Inject a file entity and recognize that the target path is a directory; use the returned directory entry to locate the real flag file and read it with a second entity request.
- **Difficulty:** medium
- **Link:** https://blog.gpx.moe/2020/02/11/SJTU-CTF-2019-WriteUp-Web/

### 12. Google CTF blind XXE — Google CTF 2019
- **Idea:** Confirm a blind XML entity oracle through differing errors for existing and missing files, then use a local-DTD error-based XXE payload to bring `/flag` into the parser error message.
- **Difficulty:** high
- **Link:** https://balsn.tw/ctf_writeup/20190622-googlectfquals/

### 13. card — shioCTF 2024
- **Idea:** Bypass input filtering that strips `&` and `%` by declaring UTF-7, encode the entity reference through UTF-7, and use XXE to read `/app/flag.txt`.
- **Difficulty:** high
- **Link:** https://tan.hatenadiary.jp/entry/2024/02/14/210343

### 14. Leaky Logs — MetaCTF CyberGames 2021
- **Idea:** Send XML to the event-log search API with a `SYSTEM` entity for `/flag.txt`, then reference the entity in the query so the parser reflects the local file contents.
- **Difficulty:** medium
- **Link:** https://securityboulevard.com/2022/01/ctf-walkthrough-metactf-cybergames-2021/

### 15. XXE challenge — Google CTF 2019 (video walkthrough)
- **Idea:** Exploit the image-processing/XML parser with a local-DTD error-based XXE technique, using parser errors to bring file contents into a reflected response.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=0fdpFQXWVu4

### 16. Exploiting XXE via image file upload — PortSwigger lab writeup
- **Idea:** Upload an SVG avatar containing an external entity, let Apache Batik parse it, and render `/etc/hostname` into the generated image response.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/XXE-Injection/xxe-8/

### 17. Blind XXE exfiltration with an external DTD — PortSwigger lab writeup
- **Idea:** Host a malicious parameter-entity DTD, make the XML parser fetch it, read `/etc/hostname`, and exfiltrate the value through a second external entity when the application returns no XML result.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/XXE-Injection/xxe-5/

### 18. Blind XXE using XML parameter entities — PortSwigger lab writeup
- **Idea:** When ordinary external entities are blocked and values are not reflected, declare a parameter entity in the DTD and use an OAST callback to prove the XML parser performs the external request.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/XXE-Injection/xxe-4/

### 19. Hex Color Palette — YesWeHack Dojo #42
- **Idea:** Submit a malicious XML colour document to an `lxml` parser configured with external DTD and entity resolution enabled, then use XXE to disclose `/tmp/flag.txt` through the rendered palette.
- **Difficulty:** high
- **Link:** https://www.yeswehack.com/dojo/dojo-ctf-challenge-winners-42

### 20. Anonymous — Excel 2025 CTF
- **Idea:** Use XXE in the XML-processing entry point to read internal files and discover deployment details, then chain the disclosure with an upload bypass and web-shell execution to retrieve the flag.
- **Difficulty:** high
- **Link:** https://www.hendryadrian.com/excel-2025-ctf-anonymous-miscellaneous-challenge-writeup/

### 21. XXE via image file upload — PortSwigger Web Security Academy
- **Idea:** Upload an SVG avatar containing an external entity, let Apache Batik parse the XML, and render `/etc/hostname` into the processed image.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/xxe/lab-xxe-via-file-upload

### 22. XInclude file retrieval — PortSwigger Web Security Academy
- **Idea:** When the application embeds only one controlled value into a server-side XML document and no `DOCTYPE` can be supplied, inject an XInclude element with `parse="text"` to read `/etc/passwd`.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/lab-xinclude-attack#entry-31

### 23. Blind XXE out-of-band interaction — PortSwigger Web Security Academy
- **Idea:** Use an external entity in a non-reflecting stock-check parser and monitor Burp Collaborator for DNS/HTTP callbacks to prove the blind XXE and SSRF primitive.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/xxe/blind/lab-xxe-with-out-of-band-interaction

### 24. Blind XXE through error-message exfiltration — PortSwigger Web Security Academy
- **Idea:** Host a malicious external DTD that reads `/etc/passwd` and deliberately causes a file-path parsing error containing the file contents in the application’s response.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/blind/lab-xxe-with-data-retrieval-via-error-messages

### 25. XXE to cloud metadata SSRF — PortSwigger Web Security Academy
- **Idea:** Define an external entity pointing at the simulated EC2 metadata service and traverse its paths until the IAM credentials endpoint is reached.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/lab-exploiting-xxe-to-perform-ssrf

### 26. Blind XXE with parameter entities — PortSwigger Web Security Academy
- **Idea:** Bypass a filter that blocks regular external entities by declaring a parameter entity that triggers the out-of-band Collaborator request.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/blind/lab-xxe-with-out-of-band-interaction-using-parameter-entities

### 27. Blind XXE via local DTD repurposing — PortSwigger Web Security Academy
- **Idea:** Import a DTD already present on the server, redefine one of its entities, and use the resulting parser error to disclose `/etc/passwd` without a remote DTD.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/blind/lab-xxe-trigger-error-message-by-repurposing-local-dtd

### 28. Exploiting XXE to retrieve files — PortSwigger lab writeup
- **Idea:** Define an external entity pointing to a local file and place it in a reflected XML field to read `/etc/passwd` through the stock-check response.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/XXE-Injection/xxe-1/

### 29. Exploiting XXE to perform SSRF — PortSwigger lab writeup
- **Idea:** Use an external XML entity to request the simulated EC2 metadata service, enumerate the IAM role, and retrieve its secret access key.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/XXE-Injection/xxe-2/

### 30. Blind XXE with out-of-band interaction — PortSwigger lab writeup
- **Idea:** Place an attacker-controlled external entity in the XML and confirm blind parsing through DNS/HTTP callbacks to Burp Collaborator.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/XXE-Injection/xxe-3/

### 31. XInclude attack — PortSwigger Web Security Academy
- **Idea:** When the application embeds attacker-controlled XML fragments inside a server-generated document, inject an XInclude directive to read a local file despite external entities being unavailable.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/lab-xinclude-attack

### 32. XXE through file upload — PortSwigger Web Security Academy
- **Idea:** Upload an SVG containing an external entity and make the server’s image-processing path parse it, turning the upload feature into a local-file disclosure primitive.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/lab-xxe-via-file-upload#entry-32

### 33. CTF17 XML language generator — SFI17
- **Idea:** Decode the base64-wrapped XML request, inject an external entity into the language generator, and use the reflected result to retrieve a server-side file.
- **Difficulty:** high
- **Link:** https://sfi.pl/documents/12/SFI17_ctf_writeup.pdf#entry-33

### 34. Google CTF XXE challenge — video writeup
- **Idea:** Exploit the challenge’s XML parser with an external entity to access protected server-side data, demonstrating XXE in a CTF application.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=0fdpFQXWVu4#entry-34

### 35. Bedsheets — Fetch the Flag CTF 2023
- **Idea:** Inject an external entity into the XML-to-XLSX conversion workflow and make the generated spreadsheet include `/home/challenge/flag.txt`.
- **Difficulty:** high
- **Link:** https://www.justus.pw/writeups/fetch-the-flag-ctf-2023/bedsheets.html

### 36. XML is stupid — Neuland CTF 2022 Winter
- **Idea:** Upload an XML document with a file-backed external entity, then use the rendered response to disclose `/opt/next/flag.txt`.
- **Difficulty:** medium
- **Link:** https://hackerask.com/posts/neuland-ctf-2022-winter/#entry-36

### 37. SOAP — picoCTF 2023
- **Idea:** Send a custom XML body containing a `DOCTYPE` and local-file entity to the SOAP endpoint, causing `/etc/passwd` and the challenge flag to be reflected.
- **Difficulty:** medium
- **Link:** https://tech.royozaki.net/tech/jp/writeup_picoctf_SOAP.html

### 38. XSLT/XXE browser pivot — DiceCTF 2023
- **Idea:** Use an external XML entity in the browser-side XSLT processing path to load attacker-controlled content and exfiltrate the flag despite ordinary script restrictions.
- **Difficulty:** high
- **Link:** https://blog.ankursundara.com/dicectf23-writeups/

### 39. unagi WAF bypass — CSAW CTF 2019 (author mirror)
- **Idea:** Reproduce the UTF-16BE parser/WAF discrepancy, then combine reflected XXE with a PHP stream wrapper to extract the flag as Base64.
- **Difficulty:** high
- **Link:** https://github.com/ajdumanhug/ctf/tree/master/web/xxe

### 40. XXE through SSRF and blacklist bypass — Fifth Space CTF
- **Idea:** Reach the XML endpoint through a gopher SSRF, bypass a destructive keyword filter with doubled tokens, and use a PHP filter entity to read the flag source.
- **Difficulty:** high
- **Link:** https://www.secpulse.com/archives/137409.html

### 41. Leaky Logs — MetaCTF CyberGames 2021 video walkthrough
- **Idea:** Identify XML log ingestion, inject an external entity, and use the application’s reflected log output to disclose a local file.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=nxqQqLZhM-I

### 42. Message Board — Pwn2Win CTF 2018
- **Idea:** Exploit Java XML parsing for local file inclusion, then chain the XXE primitive through a server-side gopher request to reach later challenge functionality and RCE.
- **Difficulty:** high
- **Link:** https://bookgin.tw/2018/12/03/from-xxe-to-rce-pwn2win-ctf-2018-writeup/

### 43. XXE reference cases — BUUCTF web writeup collection
- **Idea:** Compare direct file entities, blind XXE, and Google CTF-style local-DTD error exfiltration across several archived web challenges.
- **Difficulty:** high
- **Link:** https://paper.vulsee.com/ctf-pdf/BUUCTF%E5%88%B7%E9%A2%98%E8%AE%B0%E5%BD%95%28%E6%8C%81%E7%BB%AD%E6%9B%B4%E6%96%B0%E4%B8%AD~%29_xiaolong22333%E7%9A%84%E5%8D%9A%E5%AE%A2.pdf

### 44. Send A Letter — Tenable CTF 2021
- **Idea:** Inject an external entity into the letter-processing XML workflow and use the parser’s entity expansion to disclose server-side file contents.
- **Difficulty:** high
- **Link:** https://gist.github.com/u0pattern/6d1d901c3a47fcd99d0ce09c87df18d0

### 45. Alex Fan Club API — LITCTF 2021
- **Idea:** Abuse Python XML parsing in the template API for blind XXE, using an external entity and an out-of-band channel to confirm and extract server-side data.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29293#entry-45

### 46. Exploiting XXE to retrieve files — PortSwigger Web Security Academy
- **Idea:** Define a `file://` external entity and place it in a reflected XML field so the stock-check response returns the contents of `/etc/passwd`.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/xxe/lab-exploiting-xxe-to-retrieve-files

### 47. Exploiting XXE to perform SSRF — PortSwigger Web Security Academy
- **Idea:** Point an external XML entity at the simulated metadata service, enumerate the IAM role, and read the role’s secret access key through the XML response.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/lab-exploiting-xxe-to-perform-ssrf#entry-47

### 48. Blind XXE with out-of-band interaction — PortSwigger Web Security Academy
- **Idea:** Submit an XML document with an attacker-controlled external entity and confirm blind server-side parsing through an out-of-band HTTP/DNS callback.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/xxe/blind/lab-xxe-with-out-of-band-interaction#entry-48

### 49. Scatchy Data Input — Wizer CTF 2025
- **Idea:** Reach a legacy XML parsing path behind a JSON API, then use XXE to exfiltrate `/etc/hosts` from the Node.js `libxmljs` parser.
- **Difficulty:** medium
- **Link:** https://github.com/AounShAh/Wizer-CTF-2025-CH-2-Writeup

### 50. Scatchy Data Input — Wizer CTF 2025
- **Idea:** Exploit the same overlooked backward-compatible XML endpoint with a crafted external entity, demonstrating file disclosure through the challenge’s parser configuration.
- **Difficulty:** medium
- **Link:** https://github.com/fodhil-benhiba/wizer_ctf_2k25_writeups
