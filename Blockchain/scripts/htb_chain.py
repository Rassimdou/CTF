#!/usr/bin/env python3
"""Talk to a HackTheBox-style blockchain instance handler (the `nc` menu) and print ready-to-paste variables.

  htb_chain.py HOST PORT                 option 1: connection information  -> export lines (bash/zsh)
  htb_chain.py HOST PORT --fish          same, as fish `set -x` lines
  htb_chain.py HOST PORT flag            option 3: get flag
  htb_chain.py HOST PORT restart         option 2: restart instance
  htb_chain.py HOST PORT --rpc-port N    the RPC is usually the OTHER port of the instance: adds RPC=http://HOST:N

  eval "$(./htb_chain.py 94.237.1.2 31337 --rpc-port 31338)"          bash
  ./htb_chain.py 94.237.1.2 31337 --rpc-port 31338 --fish | source     fish

Standard library only. Menu handled:  1 - Connection information / 2 - Restart Instance / 3 - Get flag / action?
"""
import re
import socket
import sys

MENU = {"info": b"1", "restart": b"2", "flag": b"3"}
NAMES = [                                   # first match wins
    (r"private\s*key|priv", "PK"),
    (r"setup", "SETUP"),
    (r"target", "TARGET"),
    (r"rpc", "RPC"),
    (r"(player|user|wallet|your)?\s*address", "ME"),
]


def talk(host, port, choice, timeout=6.0):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    buf = b""

    def read_until_quiet(stop=None):
        nonlocal buf
        got = b""
        while True:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            got += chunk
            if stop and re.search(stop, got):
                break
        buf += got
        return got

    read_until_quiet(rb"(action\?|:|>)\s*$")          # the menu
    s.sendall(choice + b"\n")
    s.settimeout(timeout * 2)                         # deploying an instance can take a few seconds
    out = read_until_quiet()
    s.close()
    return out.decode(errors="replace")


def parse(text):
    info = {}
    for line in text.splitlines():
        line = re.sub(r"^\s*\[[*+!]\]\s*", "", line).strip()
        m = re.match(r"^([A-Za-z][A-Za-z0-9 _/-]*?)\s*:\s+(\S.*)$", line)
        if not m:
            continue
        key, val = m.group(1).strip(), m.group(2).strip()
        if not re.match(r"^(0x[0-9a-fA-F]+|https?://\S+|wss?://\S+)$", val):
            continue
        for pat, name in NAMES:
            if re.search(pat, key, re.I):
                break
        else:
            name = re.sub(r"\W+", "_", key).upper()
        info.setdefault(name, val)
    return info


def main(argv):
    rpc_port = None
    if "--rpc-port" in argv:
        i = argv.index("--rpc-port")
        if i + 1 >= len(argv):
            print("--rpc-port needs a number", file=sys.stderr)
            return 1
        rpc_port = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    args = [a for a in argv if not a.startswith("--")]
    if len(args) < 2 or "-h" in argv or "--help" in argv:
        print(__doc__)
        return 1
    host, port = args[0], int(args[1])
    action = args[2] if len(args) > 2 else "info"
    if action not in MENU:
        print("action must be one of: info, flag, restart", file=sys.stderr)
        return 1
    text = talk(host, port, MENU[action])
    if action != "info":
        print(text.strip())
        return 0
    info = parse(text)
    if not info:
        print(text.strip(), file=sys.stderr)
        print("\n# nothing recognised above: copy the values by hand", file=sys.stderr)
        return 1
    if rpc_port:
        tail = ""
        if "RPC" in info and "/rpc/" in info["RPC"]:           # per-team path: keep it, fix host and port
            tail = "/rpc/" + info["RPC"].rsplit("/rpc/", 1)[1]
        info["RPC"] = f"http://{host}:{rpc_port}{tail}"
    fish = "--fish" in argv
    for name, val in info.items():
        print(f"set -x {name} {val}" if fish else f"export {name}={val}")
    if "RPC" in info:
        print(f"set -x ETH_RPC_URL {info['RPC']}" if fish else f"export ETH_RPC_URL={info['RPC']}")
    else:
        print("# no RPC URL in the handler output: pass --rpc-port (the instance's other port)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
