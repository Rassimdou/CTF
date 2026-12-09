import json,urllib.request,sys
B="http://e33efbdb4da484bbf5569e78a1bbb569.playat.flagyard.com"
sid=[l.split()[-1] for l in open('cookies.txt') if 'sid' in l][0]
def req(path, obj=None, raw=None):
    h={'Cookie':'sid='+sid}
    if raw is not None:
        h['Content-Type']='application/octet-stream'; data=raw
    else:
        h['Content-Type']='application/json'; data=json.dumps(obj).encode()
    r=urllib.request.Request(B+path,data=data,headers=h)
    try:
        x=urllib.request.urlopen(r,timeout=90); return json.loads(x.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())
def upload(b): return req('/api/files/upload', raw=b)['file_id']
def thumb(f): return req('/api/files/thumbnail', {'file_id':f})

ts=open('t.ts','rb').read()
tid=upload(ts)
print("ts file id:",tid)
exts=['','.ts','.mp4','.mov','.mkv','.avi','.m4v','.mpg','.mpeg','.webm','.bin','.dat','.tmp','.m4s','.vob','.wav','.3gp','.ogv']
for e in exts:
    pl=("#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-TARGETDURATION:10\n#EXTINF:5.0,\n%s%s\n#EXT-X-ENDLIST\n"%(tid,e)).encode()
    pid=upload(pl)
    r=thumb(pid)
    print(repr(e), r)
    if r.get('ok'): print("FOUND naming:",e); break
