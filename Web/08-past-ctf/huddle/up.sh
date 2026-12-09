#!/bin/bash
B=http://e33efbdb4da484bbf5569e78a1bbb569.playat.flagyard.com
FID=$(curl -s -m 30 -X POST "$B/api/files/upload" -H 'Content-Type: application/octet-stream' -b ~/ctf/huddle/cookies.txt --data-binary @"$1" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("file_id",d))')
echo "fid=$FID" >&2
curl -s -m 90 -X POST "$B/api/files/thumbnail" -H 'Content-Type: application/json' -b ~/ctf/huddle/cookies.txt -d "{\"file_id\":\"$FID\"}"
echo
