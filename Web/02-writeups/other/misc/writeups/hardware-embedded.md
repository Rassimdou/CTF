# JavaScript / Browser Sandbox Challenges

JavaScript and Node.js jails involving restricted globals, prototype/object
tricks, `vm` escapes, V8 behavior, or syntax filters.

## Writeups

### 1. JS_is_not_a_jail — CODEGATE 2016
- **Idea:** Inspect the exposed V8 globals and abuse the challenge function’s JavaScript object behavior to bypass its intended validation and disclose the flag.
- **Difficulty:** medium
- **Link:** https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2016/CODEGATE/misc/jsisnotajail

### 2. LambDash — picoCTF 2018
- **Idea:** Analyze the AST whitelist and exploit the exposed `hidden.getFlag` function inside a Node `vm2` sandbox through permitted functional JavaScript.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11670

### 3. Jail — RCTF 2019
- **Idea:** Turn a stored XSS and upload primitive into a Service Worker registration that escapes the page’s CSP sandbox and exfiltrates browser-side secrets.
- **Difficulty:** high
- **Link:** https://github.com/zsxsoft/my-ctf-challenges/tree/master/rctf2019/jail%20%26%20password

### 4. JS_is_not_a_jail — CODEGATE 2016 (CTFtime publication)
- **Idea:** Override `Math.random` and `Math.floor` to force the challenge’s random-value-derived array to equal the required verifier sequence.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/2833

### 5. MathSH — Google CTF 2020
- **Idea:** Abuse reflective JScript/.NET resolver behavior and a partially trusted AppDomain to load a second-stage assembly that reads outside the sandbox.
- **Difficulty:** extreme
- **Link:** https://gist.github.com/bennofs/6a4466cdc746a5b994a32cfa923a9e8e

### 6. jwtjail — DiceCTF 2023
- **Idea:** Escape a Node `vm` context with null-prototype globals and disabled string/wasm code generation by abusing Proxy traps and constructor reachability, then invoke native process bindings.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/36146

### 7. JS Safe 2.0 — Google CTF 2018 Quals
- **Idea:** Reverse the browser-side JavaScript “safe,” identify weaknesses in its validation and localStorage handling, and recover the protected secret through the client runtime.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/10929

### 8. Jeil — Midnight Sun CTF 2018 Quals
- **Idea:** Defeat a JavaScript jail that filters most punctuation and alphabetic characters by constructing useful values and operations from the remaining syntax.
- **Difficulty:** high
- **Link:** https://nandynarwhals.org/midnightsun2018-jeil/

### 9. Jail-1 — SEC-T CTF
- **Idea:** Escape a JavaScript sandbox through the challenge’s exposed runtime objects and use the resulting capability to execute outside the restricted evaluator.
- **Difficulty:** high
- **Link:** https://teamrocketist.github.io/2017/09/15/Pwn-SECTF-Jail-1/

### 10. Baby JS Blacklist — UofTCTF 2024
- **Idea:** Replace the blacklist checker, then use Node’s native `process.binding("fs")` interface to read the flag despite the JavaScript filter.
- **Difficulty:** high
- **Link:** https://colleirose.github.io/uoft-ctf-baby-js-blacklist-writeup

### 11. yellsatjavascript — WolvCTF 2023
- **Idea:** Bypass `eval` input checks for the words `flag`, dots, and braces using bracket property access and Base64 decoding.
- **Difficulty:** medium
- **Link:** https://gist.github.com/shinmai/5720d1f0a214d0878cfb530eb975c469#yellsatjavascript---misc-364-pts

### 12. Autoraider — WolvSec Security Conference 2022
- **Idea:** Treat a `vm2`-based JavaScript autograder as an oracle: infer hidden answers from whether sequential test cases fail or throw, then submit the recovered solution.
- **Difficulty:** high
- **Link:** https://github.com/Nolan1324/CTF-Writeups/tree/main/wolvseccon-2022/autoraider

### 13. Web Assembly — Google CTF 2017 Quals
- **Idea:** Escape the browser JavaScript sandbox by exploiting asynchronous worker/promise lifecycle behavior so the worker remains usable after the intended termination point.
- **Difficulty:** extreme
- **Link:** https://gist.github.com/itsZN/9e07180b536b464ec57dcbf4e6fb479f

### 14. Unsafereputation — Shakti CTF 2021
- **Idea:** Bypass a Node.js blacklist around `eval` by reaching the allowed `fs` module dynamically, then enumerate and read the hidden file containing the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/27195

### 15. onlyecho — Google CTF 2024
- **Idea:** Fool a JavaScript Bash-parser jail that permits only `echo` AST nodes by exploiting parser semantics and shell arithmetic/substitution to recover flag bytes.
- **Difficulty:** high
- **Link:** https://amalmurali.me/posts/code-execution-using-echo/

### 16. sbxcalc — corCTF 2022
- **Idea:** Bypass a JavaScript `Proxy` calculator’s `get` trap with `Object.getOwnPropertyDescriptor`, recovering the protected target property rather than the proxy-returned value.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2022/12/08/en/ctf-js-notes/#corctf-2022-sbxcalc

### 17. HORKOS — Google CTF 2022
- **Idea:** Escape a JavaScript object sandbox through implicit thenable and serialization hooks such as `then`, `toString`, `valueOf`, and `toJSON` that execute during host-side conversions.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2022/07/09/google-ctf-2022-writeup/#horkos-10-solves

### 18. CaaSio PSE — ångstromCTF 2022
- **Idea:** Use JavaScript’s `with` scope resolution to reference restricted globals without the filtered dot-property syntax in a code-as-a-service sandbox.
- **Difficulty:** medium
- **Link:** https://blog.huli.tw/2022/05/05/angstrom-ctf-2022-writeup/#misccaasio-pse

### 19. Good WAF — ASIS CTF Quals 2018
- **Idea:** Turn a blind Node.js expression injection into useful access to the application’s `vm2`-hosted objects, then abuse the exposed backend state rather than relying on a direct `require` escape.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/9935

### 20. yet-another-javascript-jail — Secuinside CTF 2014
- **Idea:** Abuse a V8 array/prototype length bug to obtain out-of-bounds memory access, leak the native process, and overwrite a GOT entry for code execution.
- **Difficulty:** extreme
- **Link:** https://ithelp.ithome.com.tw/m/articles/10221093

### 21. A-Z — Harekaze CTF 2019
- **Idea:** In a context jail banning quotes, backticks, and numbers, derive the required integer through constructor metadata and console property lengths.
- **Difficulty:** medium
- **Link:** https://blog.harold.kim/2019/05/harekaze-ctf-2019-writeup/

### 22. deno-ppjail — SECCON CTF 2023 Quals
- **Idea:** Prototype-pollute `Object.prototype.return` with a constructed function, then trigger ECMAScript `IteratorClose` during an exception to obtain RCE in Deno.
- **Difficulty:** high
- **Link:** https://blog.arkark.dev/2023/09/21/seccon-quals/#deno-ppjail

### 23. node-ppjail — SECCON CTF 2023 Quals
- **Idea:** Adapt prototype pollution to Node’s event-loop and inspection gadgets: inject callbacks/getters into internal objects and execute a constructed function for RCE.
- **Difficulty:** high
- **Link:** https://blog.arkark.dev/2023/09/21/seccon-quals/#node-ppjail

### 24. Jail-1 — SEC-T CTF 2014
- **Idea:** Reconstruct forbidden JavaScript punctuation from an allowed template, then use `process.dlopen` to load Node internals and escape the evaluator.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/7464

### 25. jsjail — 2021 CTF challenge
- **Idea:** Bypass a Node.js banlist that removes quotes, punctuation, and whitespace by deriving characters from existing objects and using computed property access.
- **Difficulty:** high
- **Link:** https://blog.chrxw.com/archives/2021/10/23/1631.html

### 26. wasmcloud — UIUCTF 2021
- **Idea:** Use exposed Node process functions from a WebAssembly sandbox to start the inspector, recover its WebSocket endpoint, and execute code through the debugger protocol.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/29642

### 27. CaaSio PSE — ångstromCTF 2022 alternate solution
- **Idea:** Encode a forbidden JavaScript payload inside a regex literal, recover it with `unescape`, and combine that parser bypass with a Node `vm` constructor escape.
- **Difficulty:** high
- **Link:** https://lebr0nli.github.io/blog/security/angstromCTF-2022/#caasio-pse

### 28. Functionless — TSG CTF 2023
- **Idea:** In a Node VM forbidding parentheses/backticks and string code generation, abuse host `Function` plus `Function.prototype`/`Error.prepareStackTrace` behavior to execute code during object conversion.
- **Difficulty:** extreme
- **Link:** https://hackmd.io/yXCR4ahnT1KdB2jN8yfLYg

### 29. Easy Jail — Aegis CTF 2024
- **Idea:** Pass a staged Python-to-JavaScript jail by exploiting numeric parsing differences between JavaScript `Number()` and JavaScript `Function` evaluation, using an octal-looking input.
- **Difficulty:** high
- **Link:** https://unichk.github.io/aegisCTF-2024/#easy-jail

### 30. 2 calls — jailCTF 2024
- **Idea:** Reduce JavaScript to the tiny alphabet `![]+` and two pairs of parentheses, then use JSFuck coercions to reach a callable object and escape the Node evaluator.
- **Difficulty:** extreme
- **Link:** https://zenn.dev/tchen/articles/5c446d9dbd9920#%E2%9C%85-2-calls-1288pts-5-715solves-%E3%82%AF%E3%83%AA%E3%82%A2%E7%8E%87-0.70

### 31. v8sbx — HITCON CTF 2024 Quals
- **Idea:** Exploit the V8 heap sandbox’s exposed trusted-pointer-table API to redirect a function to forged bytecode, leak the binary base, pivot the stack, and run a ROP chain.
- **Difficulty:** extreme
- **Link:** https://u1f383.github.io/ctf/2024/07/16/hitcon-ctf-qual-2024-pwn-challenge-part-1-halloween-and-v8sbx.html#v8sbx---v8-sandbox-escape

### 32. Challenge — GlacierCTF 2022
- **Idea:** Bypass a Node calculator’s “no letters” filter by compiling a JSFuck payload that calls `process.mainModule.require('fs')` and reads the flag.
- **Difficulty:** high
- **Link:** https://jia.je/ctf-writeups/2022-11-26-glacierctf2022/pwn/Break%20the%20Calculator.html

### 33. unary-only — Infobahn CTF 2025
- **Idea:** Hide a long JavaScript payload in a block comment containing `//`; the sanitizer validates the stripped text while the original code executes, enabling `process.env.flag` extraction.
- **Difficulty:** high
- **Link:** https://ctf-flags.dev/competitions/infobahn-ctf-2025/slash-slash/

### 34. JSfuck — PoliCTF 2017
- **Idea:** Use JavaScript’s six-character JSFuck encoding to reconstruct forbidden identifiers and execute the intended JavaScript payload inside the challenge page.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/6932

### 35. discordvm — HTB Business CTF 2021
- **Idea:** Escape a Node `vm` calculator through `this.constructor.constructor`, recover the host object despite a space restriction, and use its loaded `fs` module to read `flag.txt`.
- **Difficulty:** high
- **Link:** https://blog.cyberethical.me/htb-business-ctf-2021-discordvm

### 36. SymCalc.js — sdctf 2022
- **Idea:** Defeat a Node `vm` calculator with `codeGeneration.strings` disabled by using JavaScript coercion and constructor reachability rather than direct string evaluation.
- **Difficulty:** high
- **Link:** https://sheeptester.github.io/longer-tweets/ctf/#ctf-node-calculator-escape-vm-codegeneration-false

### 37. js-without-getattr — jailCTF 2024
- **Idea:** Use an allowed `with` statement to access `console` without member expressions, replace the host’s post-`eval` logger with `eval`, and decode a filesystem payload through `atob`.
- **Difficulty:** extreme
- **Link:** https://zenn.dev/tchen/articles/5c446d9dbd9920#%E2%9C%85-js-without-getattr-1266pts-7-715solves-%E3%82%AF%E3%83%AA%E3%82%A2%E7%8E%87-0.98

### 38. JShit — PascalCTF 2026
- **Idea:** Decode a six-character JSFuck program embedded in HTML to recover the hidden JavaScript checker and its flag condition.
- **Difficulty:** medium
- **Link:** https://blog.kudaliar.id/blog/pascalctf-2026-jshit/

### 39. JS_is_not_a_jail — CODEGATE 2016, alternate writeup
- **Idea:** Rewrite `Object.getPrototypeOf`, provide an array-like object with negative length, and control the challenge’s random-index sequence to force the expected verifier string.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/2888

### 40. yellsatjavascript — WolvCTF 2023, CTFtime writeup
- **Idea:** Bypass filters on `flag`, dots, and braces by Base64-decoding the identifier and using bracket property access with `console['log']`.
- **Difficulty:** medium
- **Link:** https://ctftime.org/writeup/36389

### 41. undefined — DiceCTF 2022
- **Idea:** Recover capabilities after the jail deletes globals by using dynamic `import()`, caller arguments, and structured stack traces to regain Node’s `require` function.
- **Difficulty:** extreme
- **Link:** https://blog.maple3142.net/2022/02/07/dicectf-2022-writeups/

### 42. pp4 — SECCON CTF 13 Quals
- **Idea:** Combine JSON prototype pollution with four-character JSFuck: pollute `Object.prototype` with strings, reconstruct `constructor.constructor`, and execute a filesystem payload.
- **Difficulty:** extreme
- **Link:** https://qiita.com/claustra01/items/82f1741cab1b17cc79fe

### 43. PyJsJail — CDDC 2025
- **Idea:** Build one polyglot payload that passes a shared keyword filter and executes in both Python and Node, using `//` as Python floor division and a JavaScript comment boundary.
- **Difficulty:** high
- **Link:** https://medium.com/d-classified/cybersecurity-defenders-discovery-camp-2025-cddc-9b797e578117

### 44. memory hole — DiceCTF 2022
- **Idea:** Turn a V8 array out-of-bounds primitive into arbitrary memory access, overwrite a JIT function’s code field, and execute shellcode outside the V8 heap sandbox.
- **Difficulty:** extreme
- **Link:** https://ctftime.org/writeup/32255

### 45. funtimejs 2 — CSAW CTF 2017
- **Idea:** Escape the challenge’s JavaScript VM by using the exposed Node runtime capability to load `fs` and read the flag file from the server.
- **Difficulty:** high
- **Link:** https://github.com/ctfs/write-ups-2017/tree/master/csaw-ctf-2017/misc/funtimejs-2

### 46. memory hole — DiceCTF 2022, alternate exploit
- **Idea:** Use the V8 sandbox’s in-cage read/write to locate WebAssembly JIT code, then overwrite the executable region with shellcode for an out-of-cage escape.
- **Difficulty:** extreme
- **Link:** https://blog.kylebot.net/2022/02/06/DiceCTF-2022-memory-hole/

### 47. pp4 — SECCON CTF 13 Quals, alternate writeup
- **Idea:** Use the polluted empty-string and `undefined` properties to synthesize the `Function` constructor and call `process.mainModule.require` while restricted to four distinct characters.
- **Difficulty:** extreme
- **Link:** https://labs.spookies.co.jp/entry/2024/12/27/123608

### 48. CaaSio PSE — ångstromCTF 2022, regex-literal technique
- **Idea:** Convert a regular-expression literal to source text, use URI decoding to recover blocked punctuation, and then reach the host `Function` constructor from Node’s `vm` context.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/33667

### 49. Functionless — TSG CTF 2023, host-context technique
- **Idea:** Escape a Node VM with no callable syntax by exploiting the host `this` object’s constructor chain and the fact that `vm.createContext(undefined)` retains host constructors.
- **Difficulty:** extreme
- **Link:** https://blog.maple3142.net/2023/11/05/tsg-ctf-2023-writeups/

### 50. JS_is_not_a_jail — CODEGATE 2016, prototype/checker technique
- **Idea:** Replace the verifier’s prototype and random functions, supply an array-shaped object with a negative length, and force the checker to print its hidden flag.
- **Difficulty:** high
- **Link:** https://fadec0d3.blogspot.com/2016/03/codegate-ctf-2016-jsisnotajail-100.html
