# Insecure Deserialization

Deserialization challenges expose a format that reconstructs attacker-controlled
objects. The useful distinction is the runtime and the available gadget chain:
Python pickle, Java `ObjectInputStream`, PHP object serialization, or a custom
restricted loader.

## Quick reference

- **Typical sinks / entry points:** pickle, Java serialization, PHP `unserialize`, custom binary object loaders.
- **Detection signal:** serialized bytes are accepted and parsed server-side.
- **Escalation path to flag:** `__reduce__`, gadget chains, magic methods, or exception-based output.
- **Tooling:** source audit, ysoserial-style gadget analysis, runtime-specific serializers.

## Writeups

### 1. File Store — KalmarCTF 2024
- **Idea:** Upload a crafted pickle into the Flask session directory; its `__reduce__` executes `cat /flag.txt` and writes the result into a web-accessible upload path.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40063#entry-7

### 2. Old System — Real World CTF 3rd
- **Idea:** Mine a Java 1.4-compatible gadget chain rather than assuming modern ysoserial payloads work; use `HashMap`/`TreeMap` to reach `BeanComparator` and a JNDI-related getter.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25670#entry-8

### 3. Misc 300 — Trend Micro CTF 2018
- **Idea:** Exploit a restricted Java deserializer with a CommonsCollections chain, using `BadAttributeValueExpException` and transformer calls to invoke the flag method through an exception.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/11133

### 4. cursedjava — Black Hat MEA CTF 2023
- **Idea:** Chain Java deserialization with SSTI and an SSRF-capable method gadget, using a local-only URL check and path normalization to reach protected application functionality.
- **Difficulty:** high
- **Link:** https://exp10it.io/posts/blackhat-mea-ctf-2023-web-writeup/

### 5. jwtjail — DiceCTF 2023
- **Idea:** Abuse the challenge’s custom “unserialize” routine, which executes attacker-controlled JavaScript inside a non-security-boundary `vm` context, then use a cross-context object and `constructor.constructor` to escape and recover the flag.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36146

### 6. Cash Cache — UMASS CTF 2024
- **Idea:** Smuggle a request through the Python reverse proxy to reach a debug endpoint, overwrite a Redis-stored pickled object with attacker data, and trigger unsafe unpickling for code execution.
- **Difficulty:** high
- **Link:** https://sectt.github.io/writeups/UMASS24/README

### 7. File Store — KalmarCTF 2024
- **Idea:** Upload a crafted pickle into Flask-Session’s filesystem storage by controlling the session path, then trigger the server to unpickle the object and execute its `__reduce__` payload.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/40063

### 8. Old System — Real World CTF 2021
- **Idea:** Send a serialized Java object to a web servlet that calls `readObject()`, then build a custom gadget chain from the old JRE and application libraries to reach `TemplatesImpl` and execute a command.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/25670

### 9. Paddle — Real World CTF 2023
- **Idea:** Control a tensor field that Paddle Serving passes through pickle deserialization, supply a malicious `__reduce__` payload, and obtain server-side command execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/36069

### 10. SerialFlow — Cyber Apocalypse CTF 2024
- **Idea:** Abuse Flask-Session’s Memcached backend by injecting a command through the cache key, then place a malicious pickle in the resulting session value for deserialization-based RCE.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/38743

### 11. gurke — 32C3 CTF
- **Idea:** Handcraft a Python pickle whose `__reduce__`-equivalent opcode invokes a permitted function during deserialization, then use a restricted `ctypes`/frame-inspection chain to recover the flag held in server memory.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/2239

### 12. Pickle Factoty — MapleCTF 2022
- **Idea:** Abuse a JSON-to-pickle conversion service and its later template rendering to inject object keys that survive serialization, then chain unsafe deserialization into SSTI and code execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/35478

### 13. Too Many Credits 2 — TAMUctf 2020
- **Idea:** Decode the compressed serialized session cookie, modify the Java object graph to inflate the credit counter, and use a Java serialization gadget payload to progress from the first flag to a shell.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/19265

### 14. Toxic — Hack The Box
- **Idea:** Decode the PHP session cookie to identify a serialized `PageModel`, change its file property to an attacker-controlled remote resource, and leverage PHP object deserialization to obtain file inclusion/RCE.
- **Difficulty:** high
- **Link:** https://0xd4y.com/reports/Toxic%20Writeup.pdf

### 15. XML profile — BsidesCTF 2025
- **Idea:** Submit a crafted XML object graph to Java `XMLDecoder`, instantiate `ProcessBuilder` during deserialization, and execute a shell command that exfiltrates `/flag.txt` through an out-of-band request.
- **Difficulty:** high
- **Link:** https://senseixenus.github.io/posts/ctf/BsidesCTF/2025/writeup.html

### 16. Arbitrary object injection in PHP — PortSwigger lab writeup
- **Idea:** Decode the PHP session cookie, discover a destructor gadget in `CustomTemplate`, and inject a serialized object whose `lock_file_path` makes the destructor delete Carlos’s target file.
- **Difficulty:** medium
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-4/

### 17. PHAR deserialization with a custom gadget chain — PortSwigger lab writeup
- **Idea:** Build a JPEG/PHAR polyglot whose metadata contains a `Blog` object and Twig payload, then trigger the `phar://` stream so magic methods execute the custom gadget chain.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-10/

### 18. StuxCTF — PHP custom destructor gadget chain
- **Idea:** Abuse PHP `__destruct()` during unserialization to write a web shell, then trigger the object through a file parameter to obtain code execution.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/tryhackme/StuxCTF/

### 19. PHP signed-cookie gadget chain — PortSwigger lab writeup
- **Idea:** Recover a leaked signing key, generate a Symfony `phpggc` command gadget, sign the serialized cookie, and execute it when the application unserializes the session.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-6/

### 20. Ruby Marshal gadget chain — PortSwigger lab writeup
- **Idea:** Replace a Ruby Marshal session object with a documented Gem gadget chain, adapt its command sink, and trigger RCE during deserialization.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-7/

### 21. QuickBlog CherryPy session pickle RCE — HTB Business CTF 2025
- **Idea:** Write a crafted Python pickle into a CherryPy session file via the upload traversal, then trigger session loading so the pickle executes server-side.
- **Difficulty:** high
- **Link:** https://github.com/hackthebox/business-ctf-2025/tree/master/web/QuickBlog

### 22. Modifying serialized objects — PortSwigger Web Security Academy
- **Idea:** Decode a serialized PHP session object, change its `admin` boolean from false to true, and use the resulting forged session to reach the administrator panel.
- **Difficulty:** medium
- **Link:** https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-modifying-serialized-objects

### 23. Modifying serialized data types — PortSwigger Web Security Academy
- **Idea:** Change a serialized PHP username and convert the access token from a string to integer `0`, abusing PHP’s loose comparison behavior to authenticate as the administrator.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-modifying-serialized-data-types

### 24. Java deserialization with Apache Commons — PortSwigger Web Security Academy
- **Idea:** Replace a serialized session cookie with a Commons Collections gadget chain generated by ysoserial to execute a server-side command.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-java-deserialization-with-apache-commons

### 25. PHAR deserialization custom gadget chain — PortSwigger Web Security Academy
- **Idea:** Upload a PHAR/JPG polyglot, trigger `phar://` metadata deserialization through an avatar handler, and reach a custom PHP gadget chain for code execution.
- **Difficulty:** high
- **Link:** https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-using-phar-deserialization-to-deploy-a-custom-gadget-chain

### 26. The Two Step — FSIIECTF 2024
- **Idea:** Identify Python `pickle` deserialization in the web application, craft a malicious serialized object, and use its execution callback to obtain a shell and read the flag.
- **Difficulty:** high
- **Link:** https://qiaonpc.github.io/post/the-two-step/

### 27. HORKOS — Google CTF 2022
- **Idea:** Analyze a custom JavaScript serializer that restores object behavior, abuse a magic method such as `toJSON`, and turn the reconstructed object into server-side command execution.
- **Difficulty:** high
- **Link:** https://blog.huli.tw/2022/07/11/en/googlectf-2022-horkos-writeup/

### 28. HackTM 2023 Web — HackTM CTF
- **Idea:** Decode the serialized PHP user cookie, modify object properties and the embedded image data, then exploit PHP deserialization behavior in the supplied application.
- **Difficulty:** high
- **Link:** https://shangs.gitbook.io/shine/write-up-ctf/ctf-competitions/hacktm-ctf-2023-writeup-web

### 29. Serialization Saga — CloudSEK Nullcon CTF 2023
- **Idea:** Base64-decode the `sess` parameter, forge private PHP object properties, and invoke the class’s `__wakeup()` function map to reach the flag-returning function.
- **Difficulty:** medium
- **Link:** https://aftabsama.com/writeups/ctf/cloudsek-nullcon-2023/

### 30. Modifying serialized objects — PortSwigger lab writeup
- **Idea:** Decode the PHP session object, change its `admin` boolean from false to true, re-encode it, and use the forged cookie to enter the admin panel.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-1/

### 31. Modifying serialized data types — PortSwigger lab writeup
- **Idea:** Change a serialized PHP access token from a string to integer zero and exploit loose comparison to authenticate as `administrator`.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-2/

### 32. Application functionality with serialized objects — PortSwigger lab writeup
- **Idea:** Replace the serialized avatar path with `/home/carlos/morale.txt`, then invoke the normal account-delete feature so its file-removal behavior deletes the target.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-3/

### 33. Arbitrary object injection in PHP — PortSwigger lab writeup
- **Idea:** Inject an unexpected PHP object into a serialized session and use its magic-method behavior to reach a file-deletion sink.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-4/#entry-33

### 34. Java deserialization with Apache Commons — PortSwigger lab writeup
- **Idea:** Identify a Java serialized session, generate an Apache Commons Collections gadget chain with ysoserial, and deliver it through the cookie to execute a command.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-5/

### 35. PHP deserialization with a pre-built gadget chain — PortSwigger lab writeup
- **Idea:** Enumerate the application’s available PHP classes, select a PHPGGC-compatible chain, and inject the serialized payload through the session mechanism for code execution.
- **Difficulty:** high
- **Link:** https://siunam321.github.io/ctf/portswigger-labs/Insecure-Deserialization/deserial-6/#entry-35

### 36. Dating — BSidesCTF 2025
- **Idea:** Send a crafted XML object graph to Java `XMLDecoder`, instantiate `ProcessBuilder` during deserialization, and execute a command that reads the flag.
- **Difficulty:** high
- **Link:** https://senseixenus.github.io/posts/ctf/BsidesCTF/2025/writeup.html#entry-36

### 37. Push and Pickle — UIUCTF 2024
- **Idea:** Bypass a blacklist of pickle `GLOBAL` opcodes by constructing an alternative opcode sequence, then make `pickle.loads()` execute an attacker-controlled callable.
- **Difficulty:** high
- **Link:** https://mkofdwu.github.io/ctf-writeups/push-and-pickle

### 38. Web 3 — NCSA CTF Boot Camp 2025
- **Idea:** Exploit PHP insecure deserialization and serialization-length handling to inject a private-property object whose magic method reaches the challenge’s command-execution path.
- **Difficulty:** high
- **Link:** https://blog.noonomyen.com/posts/ctf/ncsa-ctf-boot-camp-4-2025-writeups/

### 39. C.O.P — Hack The Box
- **Idea:** Chain SQL injection into unsafe Python `pickle.loads()` processing, then use a malicious `__reduce__` object to copy the flag into a public application path.
- **Difficulty:** high
- **Link:** https://motasem-notes.net/exploiting-python-pickle-with-sql-injection-hackthebox-c-o-p/

### 40. baby website rick — Hack The Box
- **Idea:** Submit a malicious Python pickle to the web application and abuse `__reduce__` execution during unpickling to obtain server-side command execution.
- **Difficulty:** high
- **Link:** https://www.youtube.com/watch?v=NfLGOuHLjIo

### 41. Seriously — NahamCon CTF 2020
- **Idea:** Abuse a Node.js JSON deserialization cookie handled by `node-serialize`, then use error-based output to recover the result of command execution.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/21594

### 42. Inspector Gadget — BSidesTLV 2021
- **Idea:** Construct a Ruby Marshal gadget chain that survives the challenge firewall and reaches `Kernel.system` during object loading.
- **Difficulty:** high
- **Link:** https://ctftime.org/writeup/29496

### 43. Pickle Phreaks — HTB Cyber Apocalypse 2024
- **Idea:** Exploit Python pickle execution to call an imported system function, then bypass a restricted-name list in the revenge variant by mutating application globals.
- **Difficulty:** high
- **Link:** https://blog.caller.xyz/htb-cyber-apocalypse-ctf-2024-writeup/

### 44. Pickle Phreaks — alternate detailed writeup
- **Idea:** Analyze pickle opcodes and use a protocol-aware callable chain to reach `os.system`, then overwrite the blacklist before replaying the payload.
- **Difficulty:** high
- **Link:** https://seanedevane.com/blog/htb-cyber-apocalypse-2024-pickle-phreaks

### 45. PHP object injection — NewStar CTF 2025
- **Idea:** Feed a crafted PHP serialized object through a dotted parameter name, then trigger a magic-method chain from `__wakeup` through `__invoke`, `__toString`, and `__call` to retrieve the flag.
- **Difficulty:** high
- **Link:** https://www.cnblogs.com/yangykaifa/p/19379994

### 46. Zeezy’s Notes — Hackcon CTF 2025
- **Idea:** Forge a serialized user object in a cookie to gain admin access, then abuse a second unserialized admin-notes cookie and a custom POP chain for RCE.
- **Difficulty:** high
- **Link:** https://senseixenus.github.io/posts/ctf/CTF-CREATION/HackconCTF25/writeup.html

### 47. Unsafe Ruby JSON deserialization — security case study
- **Idea:** Use polymorphic JSON deserialization to instantiate attacker-selected Ruby objects, build a gadget chain, and turn a JSON request into command execution.
- **Difficulty:** high
- **Link:** https://github.blog/security/vulnerability-research/execute-commands-by-sending-json-learn-how-unsafe-deserialization-vulnerabilities-work-in-ruby-projects/

### 48. Unsafe deserialization in Java — exploitation case study
- **Idea:** Identify attacker-controlled Java object streams, select a compatible gadget chain, and use reflective invocation to reach command execution.
- **Difficulty:** high
- **Link:** https://blog.certcube.com/insecure-deserialization-exploitation-in-java/

### 49. CTF 4 — insecure deserialization RCE walkthrough
- **Idea:** Submit a serialized object to a vulnerable challenge endpoint and use the deserialization callback to execute a command that reads the secret file.
- **Difficulty:** medium
- **Link:** https://www.youtube.com/watch?v=PV5wB9ngq7Q

### 50. HITCON CTF 2022 — pickle deserialization
- **Idea:** Exploit Python pickle loading and bypass the application’s restricted import surface by reaching an already-imported module and modifying its state.
- **Difficulty:** high
- **Link:** https://nese.team/writeup/hitcon2022.pdf
