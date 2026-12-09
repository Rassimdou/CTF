import subprocess,os,sys
# build URL path: pad with "a/%2e%2e/" segments then target
target=sys.argv[1] if len(sys.argv)>1 else "tmp/TRUNCTGT"
base="/tmp/cc"
for total in range(230, 300, 1):
    # path string length control: pad segments then traversal to /tmp
    pad_unit="a/%2e%2e/"     # resolves to nothing, 9 chars in URL, 6 chars decoded "a/../"
    # decoded length matters (filesystem path). decoded unit = "a/../" = 5 chars
    pass
print("see shell")
