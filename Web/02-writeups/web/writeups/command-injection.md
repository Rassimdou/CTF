# OS Command Injection

_Research queue: 50 verified medium/high-difficulty CTF writeups._

## Writeups

### 1. SaaS — ImaginaryCTF 2021
- **Idea:** Inject into a `sed` command without shell separators by using GNU sed’s `/e` execution modifier, then evade a command blacklist through quoted fragments.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/29484

### 2. ASCII art as a service — ASIS CTF Quals 2021
- **Idea:** Supply an array where the application expects a URL so the JavaScript spread operator adds attacker-controlled `jp2a` options; use `--output` for file write and a request-file path for file read.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/31101

### 3. Voice Changer — UofTCTF 2024
- **Idea:** Inject shell substitution into a pitch value interpolated into an `ffmpeg` command, using the returned logs as the command-output side channel.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/38462

### 4. Connect — TAMUCTF 2023
- **Idea:** Inject a newline into a URL interpolated into a shell `curl` command, then use the command’s file-upload option to exfiltrate the flag to an attacker-controlled listener.
- **Difficulty:** medium
- **Link:** https://vicevirus.github.io/posts/tamuctf-2023-writeup/

### 5. Discover — Blitzstorm CTF 2024
- **Idea:** Break the command allowlist with a newline, then bypass blacklisted words and spaces using shell character classes and `${IFS}` to execute `cat` against the flag.
- **Difficulty:** medium
- **Link:** https://blog.hanzalaghayasabbasi.com/posts/blitzstorm-ctf-web-2024/#entry-12

### 6. Pearl — ImaginaryCTF 2025
- **Idea:** Abuse Perl’s two-argument `open` on a URL-decoded path: newline injection followed by a single trailing pipe turns the requested filename into a shell command source despite the partial blacklist.
- **Difficulty:** high
- **Link:** https://blog.hitc.at/posts/ctf/imaginaryctf-2025/pearl/

### 7. bing_revenge — DeadSec CTF 2024
- **Idea:** Use a time-based blind command injection in the host parameter, conditionally sleeping when a guessed flag character matches the contents of `/flag.txt`.
- **Difficulty:** high
- **Link:** https://blog.exon.kr/posts/ctf/2024/deadsec/

### 8. Open Seasame — PatriotCTF 2024
- **Idea:** Chain stored XSS in a score UUID with a bot visit to a protected calculator endpoint, where the bot’s secret cookie enables command injection through the `modifier` parameter.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39480

### 9. Spongebobs Homepage — UMassCTF 2024 (CTFtime publication)
- **Idea:** Inject ImageMagick options and shell substitution through the image `size` parameter, store the flag in image metadata, and recover it with `exiftool`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/39103

### 10. oneecho — Google CTF 2024
- **Idea:** Evade a recursive Bash AST allowlist by hiding command substitution inside arithmetic/array expansion, then redirect `cat /flag` through `/proc/1/fd/1` to the permitted echo output.
- **Difficulty:** high
- **Link:** https://blog.chummydns.com/blogs/google-ctf-2024/

### 11. Echoes — RITSEC CTF 2023
- **Idea:** Inject a newline into a word passed to the server’s `echo` command, escape the intended command, and execute `cat flag.txt` through the resulting OS command injection.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/36630

### 12. Discover — Blitzstorm CTF 2024
- **Idea:** Use a newline to bypass the command allowlist, then evade keyword filters with a shell character class (`f[l]ag`) and `${IFS}` spacing to execute the file-read command.
- **Difficulty:** medium
- **Link:** https://blog.hanzalaghayasabbasi.com/posts/blitzstorm-ctf-web-2024/

### 13. SAFE_CONTENT — TFC CTF 2024
- **Idea:** Bypass a localhost-only URL check with a parser differential, feed attacker-controlled content into an `exec`-built shell command, and exploit the blind command injection to write command output into a web-readable file.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/TFC-CTF-2024/Web/SAFE_CONTENT/

### 14. Feature Unlocked — CyberSpace CTF 2024
- **Idea:** Hijack the validation server through a debug-controlled preferences cookie, forge the signed access date to unlock the feature, then exploit blind shell command injection in the word-counting endpoint and exfiltrate the flag.
- **Difficulty:** high
- **Link:** https://cryptocat.me/blog/ctf/2024/cyberspace/web/feature_unlocked

### 15. ARIKA — Huntress CTF 2025
- **Idea:** Abuse a regex allowlist’s user-controlled flags to inject a newline into the matched command, then append an arbitrary command and retrieve `flag.txt`.
- **Difficulty:** high
- **Link:** https://mresecurity.com/blog/huntress-ctf-2025-web-challenges-full-writeups

### 16. Blind OS command injection with out-of-band interaction — PortSwigger lab writeup
- **Idea:** Inject a shell command into the vulnerable stock-check workflow and use an out-of-band DNS/HTTP callback to prove execution when command output is not reflected.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/OS-Command-Injection/osci-4/

### 17. Blind OS command injection with out-of-band data exfiltration — PortSwigger lab writeup
- **Idea:** Inject into the asynchronous feedback mail command, then encode `whoami` output into a DNS label or pipe it through `curl` to an OAST endpoint when no response output is available.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/OS-Command-Injection/osci-5/

### 18. SAFE_CONTENT — TFC CTF 2024
- **Idea:** Abuse PHP `parse_url` validation with a `data:` URI, then exploit unsafe base64 handling in `exec` for blind shell command injection.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/TFC-CTF-2024/Web/SAFE_CONTENT/#entry-18

### 19. onlyecho — Google CTF 2024
- **Idea:** Bypass a JavaScript bash-jail AST filter that permits only `echo` by hiding command substitution inside arithmetic expansion, then leak command output through numeric encoding.
- **Difficulty:** high
- **Link:** https://ribombalt.github.io/ctf-writeup/2024/06/24/GoogleCTF2024

### 20. April 2023 challenge — Intigriti official video writeup
- **Idea:** Chain type juggling and LFI into log poisoning, then exploit the resulting command-injection path while bypassing the challenge’s input filters.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=9TCLI04vlvg

### 21. 3-city-elves-writeups — b01lers CTF 2024
- **Idea:** Bypass a blacklist around a submitted writeup, inject shell syntax into the server-side processing path, and exfiltrate the flag image through an attacker-controlled file server.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39102

### 22. Open Seasame — PatriotCTF 2024
- **Idea:** Chain stored XSS in a score UUID with a bot’s secret cookie, then trigger command injection in the calculator’s `modifier` parameter and exfiltrate the command output through an image request.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/39480#entry-22

### 23. Voice Changer — UofTCTF 2024
- **Idea:** Inject shell substitution into a pitch value interpolated into an `ffmpeg` filter, use the resulting command execution to read the flag, and observe the output in processing logs.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38462#entry-23

### 24. Spongebobs Homepage — UMassCTF 2024 (author writeup)
- **Idea:** Inject ImageMagick arguments and shell substitution through the image `size` parameter, write the flag into image metadata, and recover it with `exiftool`.
- **Difficulty:** high
- **Link:** https://xeunwa.github.io/umass-ctf-2024/#webspongebobs-homepage

### 25. LibraryVault — BSides Algiers CTF 2025
- **Idea:** Inject newline-separated environment assignments into a backup configuration, abuse Python environment-variable behavior to execute code, and write the flag into a web-readable location.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40527

### 26. OS command injection, simple case — PortSwigger Web Security Academy
- **Idea:** Inject a shell separator into the stock checker’s `storeID` parameter and use the reflected command output to identify the executing user.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/os-command-injection/lab-simple

### 27. Blind command injection with time delays — PortSwigger Web Security Academy
- **Idea:** Inject a `ping` command into the feedback email field and confirm blind execution from the deterministic response delay.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/os-command-injection/lab-blind-time-delays

### 28. Blind command injection with output redirection — PortSwigger Web Security Academy
- **Idea:** Redirect `whoami` output into the application’s served image directory, then retrieve the generated file through the image endpoint.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/os-command-injection/lab-blind-output-redirection

### 29. Blind command injection with OOB exfiltration — PortSwigger Web Security Academy
- **Idea:** Use an asynchronous shell injection to perform a DNS lookup containing the output of `whoami`, then read the result through Collaborator.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band-data-exfiltration

### 30. Command injection through an LLM API — PortSwigger Web Security Academy
- **Idea:** Map the tools exposed to a chat model, induce a call to an unsafe newsletter API, and use the API’s command-injection primitive to delete a server-side file.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/llm-attacks/lab-exploiting-vulnerabilities-in-llm-apis

### 31. Ping Pong — LITCTF 2023
- **Idea:** Inject a shell separator into a Flask ping service’s hostname parameter and use the reflected `os.popen()` output to read `/flag.txt`.
- **Difficulty:** medium
- **Link:** https://nqthangcs.github.io/CTF/write-ups/pingpong/

### 32. Echoes — RITSEC CTF 2023
- **Idea:** Identify the user-controlled string passed into the web app’s command runner, break the intended command context, and turn it into remote code execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36630#entry-32

### 33. SAFE_CONTENT — TFC CTF 2024
- **Idea:** Bypass the localhost restriction with a crafted data URL, inject shell syntax into the fetched content, and exfiltrate results from a blind command-injection sink.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/TFC-CTF-2024/Web/SAFE_CONTENT/#entry-33

### 34. DeadSec Ping2 and bing_revenge — DeadSec CTF 2024
- **Idea:** Exploit direct command injection in one ping challenge and a time-based blind injection in another to recover a flag character by character.
- **Difficulty:** high
- **Link:** https://blog.exon.kr/posts/ctf/2024/deadsec/#entry-34

### 35. Network Analyzer — Amazon x WiCyS CTF 2023
- **Idea:** Inject shell syntax into a network diagnostic input, then automate the blind/observable result to extract the flag from the command-execution path.
- **Difficulty:** high
- **Link:** https://wassila-chtioui.com/post/amazon_ctf/

### 36. Discover — Blitzstorm CTF 2024
- **Idea:** Bypass a command allowlist with a newline, then evade keyword and whitespace filters using shell character classes and `${IFS}` to execute the flag-reading command.
- **Difficulty:** high
- **Link:** https://blog.hanzalaghayasabbasi.com/posts/blitzstorm-ctf-web-2024/#entry-36

### 37. Ping Pong — LITCTF 2023
- **Idea:** Inject shell syntax into a hostname passed to `ping`, then use the command’s output to read `/flag.txt` from the vulnerable Flask service.
- **Difficulty:** medium
- **Link:** https://nqthangcs.github.io/CTF/write-ups/pingpong/#entry-37

### 38. Reboot — BYUCTF 2024
- **Idea:** Modify the router’s reboot input so the injected command is persisted and executed only when the simulated device restart occurs.
- **Difficulty:** high
- **Link:** https://v0lk3n.github.io/writeup/ByuCTF-2024/ByuCTF2024-WriteUp.html

### 39. Illusion — SHELL CTF 2022
- **Idea:** Study the command filter and construct a shell-metacharacter payload that bypasses its restrictions to obtain command execution in the web challenge.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=v0mhNI-8X-c

### 40. Looking Glass — Hack The Box walkthrough
- **Idea:** Exploit a web-facing command runner by injecting shell syntax into the input consumed by the diagnostic command, then use the resulting execution for access.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=5kTqV0YnSus

### 41. OS command injection, simple case — PortSwigger lab writeup
- **Idea:** Break the stock-checker shell command with a separator and execute `whoami` through the reflected command-output path.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/OS-Command-Injection/osci-1/

### 42. Blind command injection with time delays — PortSwigger lab writeup
- **Idea:** Inject a newline and a timed `ping` into the feedback mail command, confirming execution from the ten-second response delay.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/OS-Command-Injection/osci-2/

### 43. Blind command injection with output redirection — PortSwigger lab writeup
- **Idea:** Redirect `whoami` output into a writable, web-served image directory and retrieve the generated file through the image endpoint.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/OS-Command-Injection/osci-3/

### 44. Command Injection — NCU ADL CTF 2023
- **Idea:** Bypass a blacklist blocking shell metacharacters by placing shell evaluation inside JSON parsed by `jq`, then use character-splitting to run the flag command.
- **Difficulty:** high
- **Link:** https://1chooo.github.io/ctf-writeups/web/

### 45. Command Injection — AppSec CTF 2021
- **Idea:** Confirm that the input reaches a real shell, then use command substitution and an out-of-band callback to prove execution and extract the flag.
- **Difficulty:** high
- **Link:** https://abifog.com/blog/appsec-ctf-writeups/

### 46. QuickNote — HCMUS CTF 2025
- **Idea:** Reach a PHP command-execution sink in the note-processing flow by abusing the premium/validation distinction and the server-side command construction.
- **Difficulty:** high
- **Link:** https://linhnph05.github.io/posts/hcmusctf/hcmus2025/

### 47. Cat Chat — Google CTF
- **Idea:** Abuse a missing `break` in the chat command dispatcher so an attacker-controlled `/ban` argument falls through into `/secret` and executes the privileged command path.
- **Difficulty:** high
- **Link:** https://terjanq.github.io/google-ctf-writeups/

### 48. Pearfect Markdown — Dreamhack CTF Season 7
- **Idea:** Feed crafted Markdown into the server-side conversion command, escape the intended parser context, and execute shell syntax to recover the flag.
- **Difficulty:** high
- **Link:** https://vodanh1903.github.io/archives/Dreamhack-CTF-Season-7-Round-3/

### 49. Christmas 2019 — TryHackMe
- **Idea:** Supply shell metacharacters to the vulnerable `/api/cmd` endpoint, turning the intended command wrapper into arbitrary command execution and file disclosure.
- **Difficulty:** medium
- **Link:** https://muirlandoracle.co.uk/2020/01/06/tryhackme-christmas-2019-challenge-write-up/

### 50. U.A. High School — TryHackMe
- **Idea:** Identify the hidden OS-command injection in the academy web service, then chain the initial execution with the challenge’s special-character bypass for full access.
- **Difficulty:** high
- **Link:** https://cyberjagadeesh.github.io/posts/u.a.highschool/writeup/
