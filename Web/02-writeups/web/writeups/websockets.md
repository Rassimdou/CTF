# WebSockets

WebSocket challenges often hide authentication or authorization logic in a
secondary protocol that normal HTTP tooling does not exercise.

## Quick reference

- **Typical sinks / entry points:** login handshakes, internal WebSocket routes, message-type dispatch, browser-only APIs.
- **Detection signal:** the page establishes a socket and sends protocol messages instead of a normal form request.
- **Escalation path to flag:** brute-forceable socket authentication, username leakage, or message authorization flaws.
- **Tooling:** browser devtools, `websocat`, Python WebSocket clients, concurrency.

## Writeups

### 1. Websockets — UTCTF 2022
- **Idea:** Discover the internal socket login protocol and brute-force the three-digit admin PIN concurrently, then reuse the returned session to access the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/32568

### 2. Websockets — UTCTF 2022
- **Idea:** Use username-error differences to enumerate `admin`, inspect the JavaScript WebSocket protocol, and automate the PIN search against the `begin/user/pass` message sequence.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32495#entry-9

### 3. Port Authority — Hacky Holidays
- **Idea:** Reverse-engineer the game’s WebSocket message protocol and drive the hard final ship level programmatically until the server emits the `WIN` message containing the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34732

### 4. Ws Todo — Hack The Box
- **Idea:** Use an admin-bot XSS to open an authenticated WebSocket, exploit JSON/string construction plus the fixed-length database column to overwrite the task encryption secret, then decrypt the privileged quote containing the flag.
- **Difficulty:** medium
- **Link:** https://owalid.com/writeups/ws-todo

### 5. Online Chatroom — NahamCon CTF 2023
- **Idea:** Interact directly with the WebSocket command protocol, discover the hidden `!history` operation, and bypass its documented index range to read another user’s chat history containing the flag.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37283

### 6. wasmcloud — UIUCTF 2021
- **Idea:** Use the admin bot’s cross-origin WebSocket connection to a browser-runtime endpoint, send a `Runtime.evaluate` message containing file-read JavaScript, and exfiltrate the returned flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29642

### 7. Percetron — Cyber Apocalypse CTF 2024
- **Idea:** Use WebSocket smuggling to bypass the proxy’s route restrictions, then chain SSRF to the internal MongoDB service and continue to administrative access.
- **Difficulty:** high
- **Link:** https://blog.saintbarber.xyz/posts/percetron/#entry-15

### 8. chatUWU — RealWorld CTF 2023
- **Idea:** Abuse URL parsing in the Socket.IO client to make the admin bot connect to an attacker-controlled WebSocket server, then deliver an HTML message that executes XSS in the bot’s chat context.
- **Difficulty:** high
- **Link:** https://www.jackfromeast.site/blog/RealWorld-2023-CTF-Writeup

### 9. Websockets — UTCTF 2022
- **Idea:** Enumerate the `admin` username through differing login errors, reconstruct the `/internal/ws` login protocol from client JavaScript, and brute-force the three-digit PIN over concurrent WebSocket connections.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/32495

### 10. Grey Cat The Flag 2022 — Share
- **Idea:** Exploit cross-site WebSocket hijacking against the admin bot: bypass the weak origin check with an attacker-controlled hostname beginning with `localhost`, then read the bot’s authenticated `/share` WebSocket response.
- **Difficulty:** high
- **Link:** https://ctf.zeyu2001.com/2022/grey-cat-the-flag-2022

### 11. WeCTF 2021 — Coin Exchange
- **Idea:** Abuse the missing CSRF protection on a custom-protocol WebSocket, make the admin bot buy cryptocurrency and transfer it to the attacker, and trigger the flag threshold.
- **Difficulty:** high
- **Link:** https://fireshellsecurity.team/wectf2021-coin-exchange/

### 12. corchat x — corCTF 2024
- **Idea:** Abuse Socket.IO’s polling/JSONP transport and a client-side message-evaluation sink to inject JavaScript into the privileged chat context, bypassing the intended CSP and exfiltrating the bot’s secret.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2024/09/23/en/hitconctf-corctf-sekaictf-2024-writeup/

### 13. WebSockfish — picoCTF 2025
- **Idea:** Inspect the browser’s WebSocket chess protocol instead of playing normally, then send protocol-level moves/messages that satisfy the server’s win condition and reveal the flag.
- **Difficulty:** medium
- **Link:** https://ddhuya.com/posts/pico-ctf/

### 14. Rainbow Road — GreyCTF 2025
- **Idea:** Abuse a WebSocket game’s `endGame` state cleanup so the server treats the player position as undefined, bypasses adjacency checks, and permits arbitrary movement through the maze to reconstruct the hidden flag.
- **Difficulty:** high
- **Link:** https://blog.jloh02.dev/ctf/greyctf-rainbow-road/

### 15. Percetron — Cyber Apocalypse 2024
- **Idea:** Use WebSocket smuggling to bypass the proxy’s route restrictions, then pivot through SSRF into the internal MongoDB service before chaining database and Cypher/OS injection to reach command execution.
- **Difficulty:** high
- **Link:** https://blog.saintbarber.xyz/posts/percetron/#entry-21

### 16. Cross-site WebSocket hijacking — PortSwigger lab writeup
- **Idea:** Exploit a WebSocket handshake that authenticates only with ambient cookies and lacks an Origin check, connect from an attacker page, and read private messages from the victim’s socket.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/WebSockets/ws-3/

### 17. WebSocket handshake manipulation — PortSwigger lab writeup
- **Idea:** Alter the WebSocket handshake and message flow to bypass the application’s intended origin/authentication assumptions, then invoke a privileged server-side action over the upgraded connection.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/websockets/lab-manipulating-handshake-to-exploit-vulnerabilities

### 18. Stored XSS through a WebSocket chat message — PortSwigger lab writeup
- **Idea:** Intercept the live-chat WebSocket frame, inject an event-handler payload into the message, and have the support agent’s browser execute it when rendering the chat.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/WebSockets/ws-1/

### 19. Chat — UTCTF 2025
- **Idea:** Use the live WebSocket command channel to race channel-state updates: toggle a new channel between admin-only/log modes and exploit the inconsistent authorization state to access privileged log data.
- **Difficulty:** high
- **Link:** https://mqcybersec.org/writeups/25-utctf-chat/

### 20. Candy Crush — Cyhub CTF 2025
- **Idea:** Reverse the encrypted Socket.IO game protocol and exploit a race in nonce/replay handling to submit concurrent candy-collection events and reach the flag-purchase threshold.
- **Difficulty:** high
- **Link:** https://varik.dev/blog/cyhubctf2025/candy-crush

### 21. Percetron — Cyber Apocalypse CTF 2024
- **Idea:** Smuggle a WebSocket request through a restrictive proxy, use the upgraded channel as an SSRF primitive against an internal MongoDB service, then chain database privilege escalation with Cypher and OS injection for RCE.
- **Difficulty:** high
- **Link:** https://blog.saintbarber.xyz/posts/percetron/

### 22. Conspiracy Social — CyberSecurityRumble Quals 2024
- **Idea:** Abuse the challenge’s WebSocket-backed social workflow together with a browser-side injection to impersonate or interact with another conspirator and recover privileged conversation data.
- **Difficulty:** high
- **Link:** https://pwn-la-chapelle.eu/posts/csr2024_conspiracysocial/

### 23. Handshake manipulation and WebSocket XSS — PortSwigger Web Security Academy
- **Idea:** Resend a chat message over the WebSocket, bypass an aggressive XSS filter with mixed-case syntax, and spoof the reconnect IP using `X-Forwarded-For` after the server bans the original address.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/WebSockets/ws-2/

### 24. Manipulating WebSocket messages — PortSwigger Web Security Academy
- **Idea:** Intercept a client-encoded chat frame and replace it with an HTML payload, exploiting the server’s trust in WebSocket message contents to trigger stored XSS in the support agent’s browser.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/websockets/lab-manipulating-messages-to-exploit-vulnerabilities

### 25. SameSite Strict bypass via sibling-domain CSWSH — PortSwigger Web Security Academy
- **Idea:** Chain reflected XSS on a same-site sibling domain with a cross-site WebSocket hijack to exfiltrate the victim’s chat history and credentials.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain

### 26. ChatUWU — Real World CTF 2023
- **Idea:** Review the WebSocket-backed chat application and its server-side code, identify the malicious-server interaction, and use the protocol flow to obtain the challenge flag.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=B1hlxOX29HM

### 27. Online Chatroom — NahamCon CTF 2023
- **Idea:** Inspect the Go chat server’s WebSocket command handling, discover the hidden `!history` command, and request an out-of-range index to disclose the flag-bearing chat history.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/37283#entry-27

### 28. Artifact Bunker — DEF CON CTF Qualifier 2023
- **Idea:** Reverse-engineer the WebSocket command API, combine archive upload/download behavior with YAML and path handling, and use the exposed server-side functionality to retrieve the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/37195

### 29. Manipulating WebSocket messages — PortSwigger lab writeup
- **Idea:** Intercept the live-chat frame and inject an HTML event-handler payload so the support agent’s browser executes JavaScript from a WebSocket message.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/WebSockets/ws-1/#entry-29

### 30. Cross-site WebSocket hijacking — PortSwigger lab writeup
- **Idea:** Open the victim’s authenticated WebSocket cross-site, request chat history, exfiltrate the frames to an exploit server, and use the recovered password to take over the account.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/WebSockets/ws-3/#entry-30

### 31. chatUWU — RealWorld CTF 2023
- **Idea:** Abuse Socket.IO connection handling and client-side injection in the admin-bot flow to hijack the chat interaction and recover the admin cookie.
- **Difficulty:** high
- **Link:** https://www.jackfromeast.site/blog/RealWorld-2023-CTF-Writeup#entry-31

### 32. Kaboot — TJCTF 2024
- **Idea:** Analyze the base64 JSON carried in WebSocket messages, read the supplied server source, and exploit the answer-validation race window with concurrent connections.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/TJCTF-2024/web/kaboot/

### 33. Ignite Islamabad WebSocket desync — Regional CTF 2024
- **Idea:** Abuse a legacy `Sec-Websocket-Key1` parsing discrepancy between HAProxy and Gunicorn to smuggle an internal request, then combine it with the challenge’s web-layer exploit.
- **Difficulty:** high
- **Link:** https://blog.shameerkashif.me/blog/2024/ctf-ignite-islamabad-regional-24-web-writeups

### 34. Online Chatroom source analysis — NahamCon CTF 2023
- **Idea:** Inspect the Go WebSocket command protocol, discover the hidden history operation, and send an out-of-range index to disclose the flag-bearing record.
- **Difficulty:** medium
- **Link:** https://github.com/LazyTitan33/CTF-Writeups/blob/main/Nahamcon2023/Warmups/Online_Chatroom.md

### 35. El Bandito — TryHackMe
- **Idea:** Use SSRF to force an HTTP/1.1 upgrade to an internal WebSocket endpoint, bypass the front-end route filter, and reach the admin flag service through WebSocket smuggling.
- **Difficulty:** high
- **Link:** https://medium.com/%40karma55/el-bandito-smuggling-fe829ad182a0

### 36. ChatUWU — RealWorld CTF 2023
- **Idea:** Abuse the Socket.IO client’s attacker-controlled connection parameters, then combine the resulting cross-origin socket interaction with an admin-bot XSS to recover the privileged cookie.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36057

### 37. wasmcloud — UIUCTF 2021
- **Idea:** Make the bot connect to a browser-runtime WebSocket endpoint and send a `Runtime.evaluate` command that reads `flag.txt` from the Node.js process.
- **Difficulty:** high
- **Link:** https://github.com/IrisSec/irissec.github.io/blob/master/_posts/2021-08-03-wasmcloud.md

### 38. Websockets — UTCTF 2022
- **Idea:** Reconstruct the socket login state machine from the supplied JavaScript, enumerate the admin account, and concurrently test the three-digit PIN until the server returns a session.
- **Difficulty:** high
- **Link:** https://barelycompetent.dev/post/ctfs/2022-03-13-utctf/#websockets&entry-45

### 39. ChatUWU — RealWorld CTF 2023 (alternate public writeup)
- **Idea:** Abuse Socket.IO URL parsing with attacker-controlled nickname/query data to make the bot connect to an attacker-controlled chat server, then use the bot interaction to recover its cookie.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36065

### 40. Winja — Nullcon Goa CTF 2023
- **Idea:** Manipulate the WebSocket `rows` parameter to expose records outside the intended range, then turn the response behavior into a blind SQL-injection oracle and dump the flag.
- **Difficulty:** high
- **Link:** https://blog.aravindha.in/winja-ctf-nullcon-goa-2023/

### 41. WebSocket smuggling and Istio RBAC — Snyk Labs
- **Idea:** Combine HTTP response-header injection with Envoy’s WebSocket upgrade detection so the proxy treats a normal connection as an upgraded socket and forwards traffic past an Istio path policy.
- **Difficulty:** high
- **Link:** https://labs.snyk.io/resources/breaking-caches-bypassing-istio-rbac/

### 42. Cross-Site WebSocket Hijacking exploitation in 2025 — Include Security
- **Idea:** Exploit a cookie-authenticated WebSocket that does not validate `Origin`, allowing an attacker page to open a two-way socket as the victim and read or issue privileged messages.
- **Difficulty:** high
- **Link:** https://blog.includesecurity.com/2025/04/cross-site-websocket-hijacking-exploitation-in-2025/

### 43. Gitpod remote-code execution via WebSocket hijacking — Snyk Labs
- **Idea:** Use a browser link to induce an authenticated Gitpod WebSocket connection, then invoke its unauthenticated JSON-RPC channel to reach extension functionality and execute commands.
- **Difficulty:** high
- **Link:** https://labs.snyk.io/resources/gitpod-remote-code-execution-vulnerability-websockets/

### 44. WebSocket VPN — DownUnderCTF 2024
- **Idea:** Treat the WebSocket as a raw packet tunnel, complete a TCP handshake to an internal host, and send an HTTP request through the resulting SSRF-capable channel.
- **Difficulty:** high
- **Link:** https://ouuan.moe/post/2024/07/ductf-2024

### 45. Websockets — UTCTF 2022 original writeup
- **Idea:** Connect directly to an internal WebSocket route, automate the PIN exchange, and exploit the protocol’s state machine to obtain an authenticated session.
- **Difficulty:** high
- **Link:** https://barelycompetent.dev/post/ctfs/2022-03-13-utctf/#websockets

### 46. Tic Tac Toe — Securinets CTF Quals 2018
- **Idea:** Reimplement the Socket.IO client and send trusted game-state messages directly, bypassing client-side move validation until the win counter yields the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/9325

### 47. Port Authority — Hacky Holidays 2022
- **Idea:** Reverse the WebSocket message protocol and automate the challenge’s state transitions to control the simulated port and collect flags.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/34732#entry-47

### 48. Online Chatroom — NahamCon CTF 2023 original repository
- **Idea:** Inspect the WebSocket command set, invoke an undocumented history operation with an out-of-range index, and read another user’s hidden chat record.
- **Difficulty:** medium
- **Link:** https://github.com/LazyTitan33/CTF-Writeups/blob/main/Nahamcon2023/Warmups/Online_Chatroom.md#entry-48

### 49. Socket.IO chat exploitation — HITCON/corCTF/SekaiCTF 2024
- **Idea:** Abuse Socket.IO disconnect semantics, JSONP transport, and resource timing to turn a WebSocket-backed chat into a CSP-bypass data leak.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2024/09/23/en/hitconctf-corctf-sekaictf-2024-writeup/#entry-49

### 50. WebSocket game protocol abuse — Securinets CTF alternate source
- **Idea:** Use a custom WebSocket client to forge trusted game events and exploit server-side acceptance of client-controlled state transitions.
- **Difficulty:** high
- **Link:** https://github.com/Tartifletteuhh/UnlockTheCityCTF2022-WriteUps-SKBO/tree/master/District1/Port_Authority
