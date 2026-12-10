#!/usr/bin/env python3
"""Exploit skeleton. Copy, rename, fill in solve().

    python3 http_session.py http://target:1337
    BURP=1 python3 http_session.py http://target:1337     # route through Burp on 127.0.0.1:8080
"""
import os
import re
import secrets
import sys

import requests

requests.packages.urllib3.disable_warnings()

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:1337").rstrip("/")
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,12}\{[^}\n]{3,120}\}")


def new_session():
    s = requests.Session()
    s.verify = False
    s.headers["User-Agent"] = "Mozilla/5.0"
    if os.environ.get("BURP"):
        s.proxies = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
    return s


def find_flag(text):
    m = FLAG_RE.search(text if isinstance(text, str) else text.decode(errors="replace"))
    return m.group(0) if m else None


def show(r, n=600):
    """Print a response the way you want to read it while debugging."""
    print(f"[{r.status_code}] {r.request.method} {r.url}  ({len(r.content)} bytes)")
    for k in ("Location", "Set-Cookie", "Content-Type", "X-Cache", "Age"):
        if k in r.headers:
            print(f"    {k}: {r.headers[k]}")
    print(r.text[:n])
    f = find_flag(r.text)
    if f:
        print("\n*** FLAG:", f)
    return r


def register_and_login(s, user=None, pw=None):
    user = user or "u" + secrets.token_hex(4)
    pw = pw or secrets.token_hex(8)
    s.post(f"{BASE}/register", data={"username": user, "password": pw}, allow_redirects=False)
    r = s.post(f"{BASE}/login", data={"username": user, "password": pw}, allow_redirects=False)
    print("[*] account", user, pw, "->", r.status_code, dict(s.cookies))
    return user, pw


def csrf_token(s, path, name="csrf"):
    """Grab a hidden input value from a form page."""
    html = s.get(f"{BASE}{path}").text
    m = re.search(rf'name=["\']?{name}[^>]*value=["\']([^"\']+)', html) or \
        re.search(rf'value=["\']([^"\']+)["\'][^>]*name=["\']?{name}', html)
    return m.group(1) if m else None


def solve():
    s = new_session()
    show(s.get(f"{BASE}/"))
    # register_and_login(s)
    # r = s.post(f"{BASE}/api/x", json={"k": "v"})
    # raw path (no normalisation of ../ or %2f):
    #   req = requests.Request("GET", BASE + "/static/..%2fadmin").prepare(); req.url = BASE + "/static/../admin"
    #   show(s.send(req))


if __name__ == "__main__":
    solve()
