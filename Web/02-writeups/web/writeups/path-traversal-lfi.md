# Path Traversal / LFI

Path traversal and local file inclusion challenges often combine a weak path
normalizer with source disclosure, PHP wrappers, poisoned logs, or a second
stage such as command execution.

## Quick reference

- **Typical sinks / entry points:** `file`, `page`, download, image, template, and static-file parameters.
- **Detection signal:** `../`, encoded separators, alternate separators, or wrapper schemes affect file selection.
- **Escalation path to flag:** source/config disclosure, log poisoning, PHP filter chains, or secret-file read.
- **Tooling:** Burp, URL-encoding differentials, `php://filter`, and source/error analysis.

## Writeups

### 1. Layers of Lies — JerseyCTF V
- **Idea:** Abuse `include_once` plus the `php://filter` wrapper to read files and build a PHP filter chain that writes a webshell despite dot and absolute-path filtering.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40136

### 2. Exploring the Universe — INS'hAck 2019
- **Idea:** Read a hidden Vim swap file to recover source, then use encoded `..` traversal to escape the `/public/` directory and fetch the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/15191

### 3. Poisoned — JerseyCTF III
- **Idea:** Bypass a filter that removes `../` with `....//`, include the poisoned Apache access log, and execute the injected PHP code stored in it.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36800

### 4. Knight Search — KnightCTF 2023
- **Idea:** Evade a single URL-decoded `../` check through double URL encoding, turning a Flask file lookup into arbitrary local-file read.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/KnightCTF-2023/web/knight-search/

### 5. msfrognymize — corCTF 2023
- **Idea:** Bypass a `..` filter by exploiting `os.path.join`’s reset on an absolute path, then use double URL decoding to reach `/flag.txt` through the image path.
- **Difficulty:** high
- **Link:** https://fireshellsecurity.team/corctf2023-web/

### 6. Watermelon — BlackHat MEA CTF 2024
- **Idea:** Upload a filename containing traversal segments; although Flask’s `secure_filename` sanitizes the saved name, the unsanitized database `filepath` is later used for access, exposing `instance/db.db` and the admin credentials.
- **Difficulty:** medium
- **Link:** https://blog.shameerkashif.me/blog/2024/blackhat-mea-24-qualifiers-web-writeups/#watermelon

### 7. Free Flag — BlackHat MEA CTF 2024
- **Idea:** Turn an unrestricted `file_get_contents` parameter into an LFI primitive, then bypass the “must begin with PHP/HTML” check with a `php://filter` chain to read the flag.
- **Difficulty:** high
- **Link:** https://blog.shameerkashif.me/blog/2024/blackhat-mea-24-qualifiers-web-writeups/#free-flag

### 8. LFI 1 — CTF_INSA 2024
- **Idea:** Replace the page parameter’s normal PHP filename with the absolute path disclosed in the HTML source, directly including `/var/www/flag.txt` through the vulnerable include route.
- **Difficulty:** medium
- **Link:** https://nouman404.github.io/CTFs/CTF_INSA_2024/Web/LFI/#lfi-1

### 9. LFI 2 — CTF_INSA 2024
- **Idea:** Use the second include endpoint’s file-handling behavior to turn a restricted page selector into local-file inclusion and continue to the challenge’s flag file.
- **Difficulty:** high
- **Link:** https://nouman404.github.io/CTFs/CTF_INSA_2024/Web/LFI/#lfi-2

### 10. secret_of_j4ck4l — BackdoorCTF 2023
- **Idea:** Bypass a sanitizer that strips dots and slashes by exploiting URL decoding order and encoded traversal, escaping the `message/` base directory to read `../flag.txt`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38379

### 11. Clouded — HTB University CTF 2024
- **Idea:** Defeat an upload-service path filter with double URL-encoded traversal (`..%252F`), escape the S3-backed `/uploads/` directory, and retrieve files whose randomized names would otherwise be impractical to guess.
- **Difficulty:** high
- **Link:** https://acfirth.com/writeups/ctf/HTB-University-CTF-2024/clouded

### 12. SafeNotes — Intigriti CTF Challenge 0824
- **Idea:** Bypass a `../` check using encoded traversal to move the bot’s JSON fetch outside the note route, chain it with a POST open redirect, host a crafted JSON `debug` field, and turn the resulting unsanitized value into blind XSS.
- **Difficulty:** high
- **Link:** https://jorenverheyen.github.io/Intigriti-August-2024/intigriti_august_2024.pdf

### 13. Testimonial — Cyber Apocalypse 2024
- **Idea:** Traverse through the template path supplied to the Go service, overwrite the rendered `index.templ` with attacker-controlled template/code, and use the resulting execution path to read the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38744

### 14. LFI in imagehost — b01lers CTF 2024
- **Idea:** Exploit a path traversal in the image-serving route using an `/app/../uploads` path-normalization bypass to escape the intended directory and disclose the flag file.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39145

### 15. Exhibition website — HITCON Exhibition CTF 2025
- **Idea:** Reach a Bun/Hono static-file handler through the challenge’s launcher, then exploit URI-decoded path handling and weak extension/path checks to read application files with LFI and recover the decryption material.
- **Difficulty:** high
- **Link:** https://iancmd.dev/posts/cybersecurity/ctf/hitcon-exhibition-ctf-2025/

### 16. Double URL-decoded image traversal — PortSwigger lab writeup
- **Idea:** Double-encode `../` so the first filter sees no traversal sequence, then let the application’s later URL decode restore the path and read `/etc/passwd` through the image endpoint.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Directory-Traversal/dt-4/

### 17. Traversal bypass via path-prefix validation — PortSwigger lab writeup
- **Idea:** Satisfy a naive “starts with `/var/www/images/`” check, then append `/../../../etc/passwd` so filesystem normalization escapes the approved directory.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Directory-Traversal/dt-5/

### 18. Server-side parameter pollution with REST path traversal — PortSwigger lab writeup
- **Idea:** Inject encoded `../` segments into a username used in an internal REST URL, reach undocumented API paths, and retrieve a privileged password-reset token.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/api-testing/api-5/

### 19. QuickBlog upload path traversal — HTB Business CTF 2025
- **Idea:** Reach the privileged upload function through stored XSS, then use a traversal filename to escape the upload directory and write a CherryPy session file.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/QuickBlog

### 20. Evil File reader — BDSEC CTF 2025
- **Idea:** Exploit an unrestricted filename reader with traversal sequences to access files outside the web root, then use the challenge’s character-handling quirk to reach the protected flag path.
- **Difficulty:** medium
- **Link:** https://emp3r0r10.github.io/ctf%20writeups/BDSEC_CTF_2025_Writeup/

### 21. pearl — ImaginaryCTF 2025
- **Idea:** Abuse a Perl two-argument `open` on a path assembled from the request, bypass the partial pipe blacklist with a single trailing pipe and URL-decoded newline, and execute a command while the server believes it is opening a file.
- **Difficulty:** high
- **Link:** https://blog.hitc.at/posts/ctf/imaginaryctf-2025/pearl/

### 22. dummyhole — SECCON CTF 14 Quals 2025
- **Idea:** Combine a MIME-type validation bypass with a crafted post identifier containing `../../images/` to traverse the application’s file path and reach attacker-controlled stored content, then chain the result into the browser-side exploit.
- **Difficulty:** high
- **Link:** https://cyber-man.pl/SECCON-Quals-2025-dummyhole-web

### 23. Knight Search — KnightCTF 2023
- **Idea:** Abuse the Flask file-search parameter with traversal sequences, enumerate files outside the intended search directory, and use the resulting disclosure to locate the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/36100

### 24. Home on the Range — UTCTF 2024
- **Idea:** Traverse through a custom HTTP server into `/proc/self/` after the flag file is deleted, recover process-memory-backed data, and extract the flag from the running service.
- **Difficulty:** high
- **Link:** https://r3verii.github.io/ctf/2024/04/01/utctf-writeup.html

### 25. CokePHP — IERAE CTF 2025
- **Idea:** Abuse PHP router path parsing, double URL decoding, null-byte/backslash path construction, and configuration-overwrite parameters to redirect controller resolution and reach the diagnostic endpoint for flag disclosure.
- **Difficulty:** extreme
- **Link:** https://gmo-cybersecurity.com/blog/ierae-ctf-2025-writeup-web/#extreme-cokephp

### 26. File path traversal, simple case — PortSwigger Web Security Academy
- **Idea:** Replace an image filename with traversal sequences to read `/etc/passwd` from a server-side file-displaying endpoint.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/file-path-traversal/lab-simple

### 27. Absolute path validation bypass — PortSwigger Web Security Academy
- **Idea:** Supply an absolute filesystem path after the application rejects ordinary traversal sequences, bypassing a check that only removes relative navigation.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/file-path-traversal/lab-absolute-path-bypass

### 28. Non-recursive traversal stripping — PortSwigger Web Security Academy
- **Idea:** Nest traversal markers so a sanitizer removes one layer but leaves a valid `../` sequence for the filesystem resolver.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-path-traversal/lab-strip-non-recursively

### 29. Superfluous URL decoding — PortSwigger Web Security Academy
- **Idea:** Double-encode slash characters so the filter sees harmless text while a later URL-decode restores traversal before file access.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-path-traversal/lab-superfluous-url-decode

### 30. Start-of-path validation bypass — PortSwigger Web Security Academy
- **Idea:** Keep the expected directory prefix while appending traversal sequences, satisfying a naive `startsWith` check and escaping the intended folder.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-path-traversal/lab-validate-start-of-path

### 31. File-extension validation with null byte — PortSwigger Web Security Academy
- **Idea:** Append a null byte and the expected image extension after the target file so validation accepts the name while lower-level path handling truncates it.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-path-traversal/lab-validate-file-extension-null-byte-bypass

### 32. musicplayer — b01lers CTF 2025
- **Idea:** Submit an archive containing traversal entries so `shutil.unpack_archive` writes a Python file outside the intended extraction directory; the autoreloader then turns the write primitive into code execution.
- **Difficulty:** high
- **Link:** https://ctf.gg/blog/b01lersctf-2025/musicplayer

### 33. A Step Back To Leap Forward — BlackHat USA CTF 2025
- **Idea:** Abuse an unsafe document filename in the Flask viewer with `../` to escape `public_docs`, read `app.py`, and recover the flag from application source.
- **Difficulty:** medium
- **Link:** https://www.belagavivoice.in/blackhat-usa-2025-writeup-a-step-back-to-leap-forward/

### 34. Code Analysis — TryHackMe CTF
- **Idea:** Trace a Node/Express file-reading route and use the required traversal depth to reach `/opt/m0th3r`, demonstrating source-assisted LFI/path traversal in a multi-stage web challenge.
- **Difficulty:** medium
- **Link:** https://prosetesting.prose.sh/codeanalysis

### 35. URL Parsing Discrepancies, Path Traversal and XSS — Intigriti January 2025 Challenge
- **Idea:** Exploit disagreement between URL parsers to bypass path checks, traverse to attacker-controlled content, and chain the file/path primitive with XSS.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=Lt5hS-q2DqY

### 36. LFI 1/2 — CTF INSA 2024
- **Idea:** Replace a PHP page parameter with a local flag path, then use `php://filter/convert.base64-encode` to read PHP source and recover secrets hidden in comments.
- **Difficulty:** medium
- **Link:** https://nouman404.github.io/CTFs/CTF_INSA_2024/Web/LFI/#lfi-1-2

### 37. Web Newbie — BambooFox CTF 2019
- **Idea:** Bypass a content check in a file-viewing endpoint with PHP stream-wrapper encoding, then use traversal and the exposed application layout to read the flag.
- **Difficulty:** high
- **Link:** https://bamboofox.github.io/write-ups/2020/01/07/2019-bamboofox-ctf-official-write-up.html

### 38. notrequired — DOA 2021
- **Idea:** Exploit a user-controlled file parameter for LFI, use a PHP filter wrapper to disclose source, and follow the discovered path to the flag file.
- **Difficulty:** medium
- **Link:** https://0x41head.github.io/CTF-Writeups/book/DOA2021ctf/web/notrequired/notrequired.html

### 39. old-25 — webhacking.kr
- **Idea:** Abuse the `file` parameter for local file inclusion and switch to a Base64 PHP wrapper to bypass PHP execution and read the protected `flag.php` source.
- **Difficulty:** medium
- **Link:** https://deskel.github.io/posts/webhackingkr/old-25

### 40. Traversal Troubles — NZCSC24
- **Idea:** Traverse out of the intended web-root directory through a relative path parameter and use the resulting file disclosure to retrieve the challenge flag.
- **Difficulty:** medium
- **Link:** https://www.cybersecuritychallenge.org.nz/FILES/NZCSC24_R0_writeup.pdf

### 41. Golem is stupid! — ASIS CTF Finals 2017
- **Idea:** Use path traversal in the article loader to read the Flask secret key, forge the session, and chain file disclosure into SSTI.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/7410

### 42. File Explorer — Fetch the Flag CTF 2022
- **Idea:** Bypass a static-file server’s directory boundary with URL-encoded traversal and read the flag outside the public directory.
- **Difficulty:** medium
- **Link:** https://snyk.io/fr/blog/fetch-the-flag-ctf-2022-writeup-file-explorer/

### 43. Nghinx — Ignite CTF 2023
- **Idea:** Exploit a file-reading route to access `/etc/passwd` and application files, then use the disclosed paths and Nginx configuration weakness to continue the compromise.
- **Difficulty:** medium
- **Link:** https://blog.hanzalaghayasabbasi.com/posts/ignite-ctf-machine-nghinx/

### 44. Dark Portal — Real World CTF 2023
- **Idea:** Abuse a `file://`-based local file inclusion to download the application WAR, then reverse the recovered Java web handler for the next stage.
- **Difficulty:** high
- **Link:** https://gist.github.com/stong/5236143fdb6a3b656ac295e534988902

### 45. Blog / Blog Revenge — HackTM CTF 2023
- **Idea:** Exploit a local file inclusion path, then chain the disclosed PHP application behavior into a webshell-writing route and flag access.
- **Difficulty:** high
- **Link:** https://blog.maple3142.net/2023/02/19/hacktm-ctf-2023-writeups/

### 46. truco — wargames.my 2023
- **Idea:** Investigate a PHP challenge’s source-disclosure behavior, recover the included flag logic, and use the revealed path and parameter checks to solve it.
- **Difficulty:** high
- **Link:** https://ctf.danplace.tech/posts/wargamesmy-2023-writeup/

### 47. msfrognymize — corCTF 2023
- **Idea:** Bypass a path-traversal filter with double URL encoding, reach the server-side file reader, and use the resulting LFI to read the challenge’s protected file.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/corCTF-2023/web/msfrognymize/

### 48. Pizza Paradise — 1337UP Live 2024
- **Idea:** Bypass weak validation on a download parameter with traversal sequences and use the resulting local file inclusion to read challenge files.
- **Difficulty:** medium
- **Link:** https://www.linkedin.com/posts/kulindu-kodithuwakku-570185220_pizza-paradise-1337up-live-2024-writeup-activity-7263714662737678336-hw4Q

### 49. Apache path traversal and RCE — SecCTF
- **Idea:** Exploit Apache’s path normalization flaw to read files outside the document root, then chain the traversal primitive into CGI command execution.
- **Difficulty:** high
- **Link:** https://jespereggers.com/wp-content/uploads/2025/06/secctf-doc.pdf

### 50. Path traversal/LFI challenge collection — Jorian Woltjer
- **Idea:** Chain a symlink-based arbitrary file read with an SSRF blacklist bypass and a Gopher pivot into an internal database, as documented in this CTF writeup.
- **Difficulty:** high
- **Link:** https://paper.vulsee.com/ctf-pdf/34C3%20CTF%20Web%E9%A2%98%20extract0r%20Writeup%20%28%E8%BD%AF%E9%93%BE%E6%8E%A5%E5%AE%9E%E7%8E%B0%E4%BB%BB%E6%84%8F%E8%AF%BB%E6%96%87%2F%E7%9B%AE%E5%BD%95%2BSSRF%E7%BB%95%E8%BF%87%E5%86%85%E7%BD%91ip%E9%BB%91%E5%90%8D%E5%8D%95%2BGopher%E6%94%BB%E5%87%BBMySQL%2Bzip%E6%96%87%E4%BB%B6%E6%9E%84%E9%80%A0%29_KevinLuo2000%E7%9A%84%E5%8D%9A%E5%AE%A2.pdf
