#!/usr/bin/env python3
"""Regenerate INDEX.md: every doc in this repo, grouped by bug class.

    python3 bin/mkindex.py

A file lands under a class when its repo-relative PATH matches the class regex.
When the matching part is a directory name, the whole directory is listed once.
"""
import os
import re
import sys
from collections import OrderedDict, defaultdict
from urllib.parse import quote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# class -> regex over the lowercased relative path
CLASSES = OrderedDict([
    ("XSS", r"xss|cross.site.script|html.injection|dom.based|dom.vulns|mxss|mutation.xss"),
    ("CSP bypass", r"csp"),
    ("CSS injection / XS-Leaks", r"css.injection|xs.?leak|browser.state.leak|beyond.xss"),
    ("Prototype pollution / DOM clobbering", r"proto.*pollution|clobber|beyond.xss"),
    ("postMessage / cross-window", r"post.?message|web.message|browser.channel|named.window|tabnabbing|beyond.xss"),
    ("CSRF", r"csrf|cross.site.request"),
    ("CORS", r"cors"),
    ("Clickjacking", r"clickjack"),
    ("SQL injection", r"sql.?i(?![a-z])|sql.injection|sqlmap|sqli|orm.leak"),
    ("NoSQL injection", r"nosql"),
    ("Command injection", r"command.injection|cmdi|os.command"),
    ("SSTI", r"ssti|template.injection"),
    ("SSRF", r"ssrf|request.forgery(?!.*cross)|dns.rebinding|metadata"),
    ("XXE / XML / XSLT / XPath", r"xxe|xml|xslt|xpath"),
    ("LFI / path traversal / file inclusion", r"(?<![a-z])[lr]fi(?![a-z])|path.traversal|directory.traversal|file.inclusion|zip.slip"),
    ("File upload", r"file.?upload|upload.insecure|web.shell"),
    ("Deserialization", r"deseriali|ysoserial|pickle|java.rmi"),
    ("PHP tricks / type juggling", r"type.juggling|php"),
    ("Web crypto (hashes, block ciphers, PRNG)", r"crypto|hash_ext|padding.oracle|(?<![a-z])aes|(?<![a-z])rsa(?![a-z])|prng|hashes|jwt_forge|flask_session"),
    ("Python / Flask / Django", r"python|flask|werkzeug|django|jinja"),
    ("Node.js / Express", r"node|express|ejs|javascript.jail"),
    ("Exploit scripts and bot payloads", r"^(http_session|blind_extract|race|exfil_server|smuggle|jwt_forge|flask_session|hash_ext|padding_oracle|werkzeug_pin)\.py$|^www$"),
    ("Auth / login / 2FA / password reset", r"auth(?!z)|login|2fa|mfa|password.reset|brute.force|account.takeover|(?<![a-z])ato(?![a-z])|session"),
    ("JWT", r"jwt|json.web.token"),
    ("OAuth / SAML / SSO", r"oauth|saml|(?<![a-z])sso(?![a-z])|oidc"),
    ("Access control / IDOR", r"access.control|idor|authz|object.level|insecure.direct|mass.assignment"),
    ("Race conditions", r"(?<![a-z])race|toctou|single.packet"),
    ("Request smuggling", r"smuggl|desync"),
    ("Cache poisoning / deception", r"cache"),
    ("Host header / virtual hosts / proxies", r"host.header|virtual.host|reverse.proxy|proxy|crlf"),
    ("GraphQL", r"graphql"),
    ("WebSockets", r"websocket|web.socket"),
    ("API testing", r"api(?![a-z])"),
    ("Open redirect", r"open.redirect|navigation"),
    ("Business logic", r"business.logic"),
    ("Headless browser / render pipelines", r"headless|render|plutobook|docflow|html2pdf"),
    ("Other injections (LDAP, LaTeX, CSV, SSI, regex)", r"ldap|latex|csv.injection|server.side.include|regular.expression|encoding"),
    ("LLM / prompt injection / jailbreak", r"llm|prompt|jailbreak|ai_pentesting|ai.agent|(?<![a-z])mcp(?![a-z])|(?<![a-z])rag(?![a-z])"),
    ("WAF bypass", r"waf|bypass.403"),
    ("Jail escapes / sandbox", r"jail|sandbox"),
    ("Containers / Linux privesc / k8s", r"docker|kube|privesc|privilege.escalation|capabilities"),
    ("Recon / methodology", r"recon|methodology|enumeration|hidden.param|source.code.management|essential.skills|speed.commands|stuck|dork|search.engine"),
])

COLLECTIONS = [
    "01-cheatsheets", "02-writeups", "03-Web_Pentesting", "04-portswigger-kb",
    "05-PayloadsAllTheThings", "06-courses", "07-reference", "08-past-ctf", "scripts",
    "private", "books",
]
DOC_EXT = {".md", ".html", ".pdf", ".txt", ".py", ".js", ".sh"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", "Images", "images", "Files", "bin"}


def link(rel):
    return quote(rel, safe="/")


def main():
    hits = {c: defaultdict(set) for c in CLASSES}   # class -> collection -> {entry}
    total = 0
    for coll in COLLECTIONS:
        base = os.path.join(ROOT, coll)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                if os.path.splitext(fn)[1].lower() not in DOC_EXT:
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fn), ROOT)
                total += 1
                inner = rel[len(coll) + 1:]
                parts = inner.split(os.sep)
                for cname, rx in CLASSES.items():
                    r = re.compile(rx)
                    # first path component (inside the collection) that matches
                    for i, p in enumerate(parts):
                        if r.search(p.lower()):
                            is_dir = i < len(parts) - 1
                            entry = os.path.join(coll, *parts[: i + 1]) + ("/" if is_dir else "")
                            hits[cname][coll].add(entry)
                            break

    out = ["# INDEX — every doc, by bug class", "",
           f"Generated by `bin/mkindex.py` over {total} files. "
           "Entries ending in `/` are whole directories. "
           "Order inside a class = fastest read first (cheatsheets → writeups → deep notes → payload lists).", "",
           "## Classes", ""]
    for c in CLASSES:
        n = sum(len(v) for v in hits[c].values())
        anchor = re.sub(r"[^a-z0-9 -]", "", c.lower()).replace(" ", "-")
        out.append(f"- [{c}](#{anchor}) ({n})")
    out.append("")
    for c in CLASSES:
        out += [f"## {c}", ""]
        for coll in COLLECTIONS:
            entries = sorted(hits[c].get(coll, ()))
            if not entries:
                continue
            out.append(f"**{coll}**")
            out.append("")
            for e in entries:
                label = e[len(coll) + 1:]
                out.append(f"- [{label}]({link(e)})")
            out.append("")
    with open(os.path.join(ROOT, "INDEX.md"), "w") as f:
        f.write("\n".join(out) + "\n")
    print(f"INDEX.md: {total} files scanned, {len(CLASSES)} classes", file=sys.stderr)


if __name__ == "__main__":
    main()
