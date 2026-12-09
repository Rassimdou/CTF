# File Upload

File-upload challenges become interesting when extension, MIME, filename, or
content checks disagree with the server-side parser. The goal is often to turn
the upload into code execution or abuse filename parsing as another injection
surface.

## Quick reference

- **Typical sinks / entry points:** extension checks, image parsers, filename interpolation, upload directories, archive extraction.
- **Detection signal:** server errors reveal a different parser/runtime than the UI suggests.
- **Escalation path to flag:** executable upload, parser confusion, path traversal, or filename-to-code injection.
- **Tooling:** Burp, multipart editing, magic-byte inspection, source/error analysis.

---

## Writeups

### 1. The Most Secure File Uploader — InCTF 2018
- **Idea:** Exploit Python expression evaluation hidden behind a `.png` filename requirement, comment out the suffix, and bypass a blacklist with `dir()`/`getattr()` to reach the file class and read `flag`.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11528

### 2. Sharer’s World — HITCON CTF 2023
- **Idea:** Combine arbitrary MIME uploads with an LFI in `res.render` to read the certificate private key, sign an SXG containing XSS for the admin origin, and use the SXG `cert-uri` request to trigger the bot visit.
- **Difficulty:** high
- **Link:** https://blog.splitline.tw/hitcon-ctf-2023/

### 3. Review — Neuland CTF 2023
- **Idea:** Bypass the upload filter with filename case variation (`shell.webp.Php`), matching image MIME/magic bytes while retaining PHP execution, then invoke the uploaded webshell to read the flag.
- **Difficulty:** high
- **Link:** https://neuland-ingolstadt.de/de/blog/neuland-ctf-web-12-2023

### 4. Watermelon — BlackHat MEA CTF 2024
- **Idea:** Abuse multipart filename traversal in the upload route: the saved filename is sanitized, but the separately stored path is not, allowing an uploaded request to reference `instance/db.db` and expose admin credentials.
- **Difficulty:** medium
- **Link:** https://blog.shameerkashif.me/blog/2024/blackhat-mea-24-qualifiers-web-writeups/

### 5. Trickster — picoCTF 2024
- **Idea:** Bypass the PNG-only upload logic by supplying a PHP payload with a server-accepted compound extension (`.png.php`), then execute commands through the uploaded file and locate the flag outside the upload directory.
- **Difficulty:** medium
- **Link:** https://brandon-t-elliott.github.io/trickster

### 6. So Many Flags — GPN CTF 2024
- **Idea:** Upload HTML that is opened by Chrome with `--disable-web-security` and local-file access enabled, use `fetch("file:///flag.txt")`, and exfiltrate the file contents from the browser.
- **Difficulty:** high
- **Link:** https://emanuelduss.ch/posts/ctf-writeup-gpnctf2024/

### 7. File Store — KalmarCTF 2024
- **Idea:** Use the upload filename and session path control to write a crafted pickle into Flask’s filesystem session directory, then trigger unsafe unpickling for code execution and copy the flag into a served upload path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40063

### 8. JuniorCTF - Upload — 34C3 CTF 2017
- **Idea:** Upload a ZIP archive containing a symbolic link that points outside the extraction directory, then download the link target to read the remote `flag.php` file.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/8488

### 9. 4spam — DawgCTF 2025
- **Idea:** Upload a crafted image that is passed to Ghostscript for thumbnail/validation processing, then abuse the interpreter’s file/command handling to read the flag through the generated output.
- **Difficulty:** high
- **Link:** https://no-sudo-for-you.github.io/projects/ctf-dawgctf-4spam.html

### 10. zupload-pro — BeginCTF 2024
- **Idea:** Intercept the browser upload request to bypass its client-side archive/type restriction, upload a PHP webshell, and combine it with the server’s file-reading action parameter to reach the flag.
- **Difficulty:** high
- **Link:** https://blog.kengwang.com.cn/archives/612/

### 11. Magicom — HTB Business CTF 2024
- **Idea:** After ordinary image validation blocks a webshell, exploit PHP upload-progress behavior to place attacker-controlled PHP source in a predictable temporary file and execute it through the application.
- **Difficulty:** high
- **Link:** https://nhienit.wordpress.com/2024/05/24/htb-bussiness-ctf-2024-writeup/

### 12. Schrödinger — UTCTF 2024
- **Idea:** Upload ZIP archives containing preserved symbolic links, first pointing at `/etc/passwd` to discover the service account and then at that account’s home-directory flag, exploiting unsafe symlink extraction.
- **Difficulty:** medium
- **Link:** https://gerlachsnezka.github.io/writeups/utctf/2024/web/schr%C3%B6dinger/

### 13. Remote code execution via polyglot web shell upload — PortSwigger Web Security Academy walkthrough
- **Idea:** Construct a JPEG/PHP polyglot that passes image validation while remaining executable by the server-side PHP handler, then invoke the uploaded file for RCE.
- **Difficulty:** high
- **Link:** https://blog.deephacking.tech/en/posts/remote-code-execution-via-polyglot-web-shell-upload/

### 14. GigaUpload — SAS Quals 2025
- **Idea:** Upload attacker-controlled content, use UTF-7 header injection to install a Service Worker in the bot’s origin, and make the privileged bot fetch and exfiltrate the stored flag.
- **Difficulty:** high
- **Link:** https://albertofdr.github.io/post/sasquals-2025/

### 15. musicplayer — b01lers CTF 2025
- **Idea:** Upload an archive containing a traversing Python file, exploit the autoreloader’s reload-on-`.py` behavior, and turn the resulting import/runtime gadget into RCE that reads the flag.
- **Difficulty:** high
- **Link:** https://ctf.gg/blog/b01lersctf-2025/musicplayer

### 16. Upload Server — Insomni’hack CTF 2025
- **Idea:** Upload a crafted `traceback.py` into the application directory, trigger the server’s error path so Python imports that module, and use the imported payload to copy `/flag.txt` into a readable location.
- **Difficulty:** high
- **Link:** https://disconnect3d.pl/2025/03/16/Insomnihack-CTF-2025-uploadserver-writeup/

### 17. Talk Tuah — NahamCon CTF 2025
- **Idea:** Upload a syntactically valid MP3 whose metadata contains a Python payload and a traversal filename, hijack an imported module after the reload, and write `/app/flag.txt` into the public static directory.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/NahamCon-CTF-2025/Web/Talk-Tuah/

### 18. Web shell upload via race condition — PortSwigger lab writeup
- **Idea:** Repeatedly upload a PHP shell while the server’s slow virus/type checks run, racing requests to hit the temporary file before validation deletes it and then reading the protected secret.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/File-Upload-Vulnerabilities/fuv-7/

### 19. sniffy — DownUnderCTF 2024
- **Idea:** Bypass a file MIME-type check by crafting upload metadata/content that the application parses inconsistently, then use the accepted file to reach the protected functionality.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/DownUnderCTF-2024/web/sniffy/

### 20. Multer Module LFI — CODEGATE CTF 2025
- **Idea:** Exploit a filename decoding discrepancy in Multer so a Unicode slash is reinterpreted as `/`, bypass path sanitization and write an uploaded file outside the intended directory.
- **Difficulty:** high
- **Link:** https://research.rewritelab.org/2025/08/25/%5BENG%5D%202025%20CODEGATE%20CTF%20Web%20Challenges%20Final%20Writeup/

### 21. QuickBlog arbitrary-path upload — HTB Business CTF 2025
- **Idea:** Chain stored XSS into admin access, use `../` in the upload filename to write a file outside `uploads`, and place a malicious CherryPy session artifact.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/QuickBlog

### 22. novacore TAR/ELF polyglot upload — HTB Business CTF 2025
- **Idea:** Combine a client-side path traversal with unrestricted upload, then submit a TAR/ELF polyglot to reach code execution through the upload pipeline.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/novacore

### 23. Web shell upload via extension blacklist bypass — PortSwigger lab writeup
- **Idea:** Bypass a PHP-extension blacklist with an alternate executable extension, then upload a directory-specific `.htaccess` file that maps the extension back to PHP and execute the web shell.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/File-Upload-Vulnerabilities/fuv-4/

### 24. Remote code execution via polyglot web shell upload — PortSwigger lab writeup
- **Idea:** Create a file that remains a valid image while embedding PHP in metadata, pass content inspection, and execute the server-side payload after upload.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/File-Upload-Vulnerabilities/fuv-6/

### 25. Remote code execution via web shell upload — PortSwigger Web Security Academy
- **Idea:** Upload a server-side script through an unrestricted image upload and request the stored file to execute the web shell.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-web-shell-upload

### 26. Content-Type restriction bypass — PortSwigger Web Security Academy
- **Idea:** Submit a web shell while labeling the multipart part as an allowed image MIME type, exploiting a server that trusts the client-supplied content type.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-content-type-restriction-bypass

### 27. Web shell upload via path traversal — PortSwigger Web Security Academy
- **Idea:** Put traversal in the multipart filename to escape the upload directory and write the shell into a script-executable location.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-path-traversal

### 28. Web shell upload via extension blacklist bypass — PortSwigger Web Security Academy
- **Idea:** Upload a directory-specific server configuration file first, then use an alternate extension that the blacklist misses but the server executes.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-extension-blacklist-bypass

### 29. Web shell upload via obfuscated file extension — PortSwigger Web Security Academy
- **Idea:** Exploit inconsistent filename parsing with an obfuscated executable extension so validation and the web server disagree about the file type.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-obfuscated-file-extension

### 30. Upload race condition — PortSwigger Web Security Academy
- **Idea:** Exploit the short interval between storing an upload and deleting it after validation by repeatedly requesting the temporary web shell during that window.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-race-condition

### 31. Trickster — picoCTF 2024 (alternate writeup)
- **Idea:** Satisfy a PNG signature check with a polyglot, bypass the filename/content validation mismatch, and upload a PHP payload that executes when requested from the upload path.
- **Difficulty:** high
- **Link:** https://tech.royozaki.net/tech/jp/writeup_picoctf_Trickster.html

### 32. Web shell via polyglot metadata — PortSwigger lab video
- **Idea:** Embed server-side code in image metadata, preserve a valid image structure, and combine the polyglot with upload validation/configuration weaknesses to execute the shell.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=uGk5_yDbSeQ

### 33. File upload attacks — PortSwigger research walkthrough
- **Idea:** Compare extension, MIME, content, filename, storage-path, archive, and parser checks, then chain a validation mismatch into executable or browser-active uploaded content.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/file-upload

### 34. Secure file upload exercise — Web application security CTF course
- **Idea:** Work through the hard upload exercise’s validation and retrieval controls, identifying how unsafe names, types, and server-side storage create an upload exploit path.
- **Difficulty:** high
- **Link:** https://mdpi-res.com/d_attachment/electronics/electronics-11-03517/article_deploy/electronics-11-03517.pdf

### 35. File upload validation mismatch — PortSwigger knowledge base
- **Idea:** Audit a real upload surface for executable polyglots, traversal in filenames, archive extraction, active HTML/SVG delivery, and unsafe content-type handling.
- **Difficulty:** high
- **Link:** https://portswigger.net/kb/issues/00500980_file-upload-functionality

### 36. Watermelon — BlackHat MEA CTF Qualifiers 2024
- **Idea:** Abuse the authenticated file-sharing upload path and its insufficient filename/content validation to place attacker-controlled content where the application later interprets it.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39405

### 37. So Many Flags — GPN CTF 2024 (alternate team writeup)
- **Idea:** Upload HTML to a Chrome-based processing bot launched with disabled web security and local-file access, then fetch `file:///flag.txt` and exfiltrate it.
- **Difficulty:** high
- **Link:** https://platypwnies.de/writeups/2024/gpn/web/so-many-flags/

### 38. Upload filter bypass — ISCTF 2025
- **Idea:** Recover the upload implementation from its editor backup, study the extension blacklist and temporary/target directories, and craft an accepted file that reaches the executable upload path.
- **Difficulty:** high
- **Link:** https://2025.isc.tf/wp/WriteUP.pdf

### 39. File upload web challenges — Cyber Invasion CTF 2025
- **Idea:** Combine upload validation weaknesses with path and extension handling to place a server-interpreted payload, then use the resulting web execution to read the flag.
- **Difficulty:** high
- **Link:** https://sajjadsiam.medium.com/cyber-invasion-2025-complete-ctf-writeup-journey-5e1bbcdbb188

### 40. Magic Informer — HTB University CTF 2022
- **Idea:** Abuse unrestricted resume uploads and traversal in the generated document path to reach uploaded content and turn the upload/LFI chain into local file disclosure.
- **Difficulty:** high
- **Link:** https://utkar5hm.github.io/posts/magicinformer/

### 41. Clouded — HTB University CTF 2024
- **Idea:** Analyze the cloud upload handler’s accepted document formats and exploit unsafe XML processing in an uploaded file to trigger XXE during server-side parsing.
- **Difficulty:** high
- **Link:** https://acfirth.com/writeups/ctf/HTB-University-CTF-2024/clouded

### 42. The Most Secure File Uploader — InCTF 2018 (author writeup)
- **Idea:** Bypass the uploader’s filename/content restrictions with a crafted upload name that injects Python expression syntax, then escape the restricted evaluator to read the flag.
- **Difficulty:** high
- **Link:** https://github.com/flawwan/CTF-Writeups/blob/master/inCTF2018/secure-file-uploader.md

### 43. File Store — KalmarCTF 2024 (author writeup)
- **Idea:** Abuse the file store’s upload path and session-specific storage to place a crafted serialized payload, then trigger the server-side processing path that consumes the uploaded object.
- **Difficulty:** high
- **Link:** https://github.com/Berry-95/CTF-Writeups/tree/master/KalmarCTF_2024/web/File_Store

### 44. Gullible — San Diego CTF 2022
- **Idea:** Test extension and MIME validation independently, discover both can be bypassed, and use an uploaded server-side file to reach the hidden flag path.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/33756

### 45. Talk Tuah — NahamCon CTF 2025 (alternate collection)
- **Idea:** Abuse an arbitrary file-write path in the upload handler, overwrite an imported Python module with a payload, and trigger Flask’s debug/reload behavior for command execution.
- **Difficulty:** high
- **Link:** https://hackmd.io/eQsjExvASNi9nLn9-rKaOA

### 46. Video Bazar — InCTF 2020
- **Idea:** Recover the upload implementation, bypass its media-extension restrictions, and exploit the file-processing path to access the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/23948

### 47. Percival PCAP Pandemonium Part 2 — DawgCTF 2020
- **Idea:** Abuse WebCTRL’s weak add-on upload validation to submit a malicious WAR archive, then reach the deployed web component for code execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/19850

### 48. File Upload Restriction Bypass — Metasploit Community CTF 2020
- **Idea:** Bypass extension checks with a multi-dot filename, satisfy MIME validation using a real PNG polyglot, and execute appended PHP code from the uploaded file.
- **Difficulty:** high
- **Link:** https://alexsanford.blog/2020/12/11/metasploit-community-ctf-december-2020/

### 49. 9 of Spades — Metasploit Community CTF 2021
- **Idea:** Upload `.htaccess` to change the directory handler, then upload a PHP payload disguised as a JPEG so the server executes it.
- **Difficulty:** high
- **Link:** https://jaimelightfoot.com/blog/metasploit-ctf-2021-writeup/

### 50. WannaGetTheFlag — BSidesTLV CTF 2025
- **Idea:** Analyze the signed-form upload validation and exploit the accepted document-processing path to satisfy the challenge’s “do not want the flag” gate.
- **Difficulty:** high
- **Link:** https://jctf.team/writeups/BSidesTLV-2025/WannaGetTheFlag/
