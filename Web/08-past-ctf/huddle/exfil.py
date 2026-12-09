import sys, os, json, urllib.request, io, time
sys.path.insert(0,'/home/rassim/ctf/huddle')
from reader import build_reader, bitplane_palette
from PIL import Image

B="http://e33efbdb4da484bbf5569e78a1bbb569.playat.flagyard.com"
sid=[l.split()[-1] for l in open('/home/rassim/ctf/huddle/cookies.txt') if 'sid' in l][0]

def api(path, obj=None, raw=None):
    h={'Cookie':'sid='+sid}
    if raw is not None:
        h['Content-Type']='application/octet-stream'; data=raw
    else:
        h['Content-Type']='application/json'; data=json.dumps(obj).encode()
    r=urllib.request.Request(B+path,data=data,headers=h)
    try:
        return json.loads(urllib.request.urlopen(r,timeout=120).read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())

def get(path):
    return urllib.request.urlopen(urllib.request.Request(B+path,headers={'Cookie':'sid='+sid}),timeout=120).read()

def shot(mp4bytes):
    fid=api('/api/files/upload',raw=mp4bytes)
    if 'file_id' not in fid: return None
    r=api('/api/files/thumbnail',{'file_id':fid['file_id']})
    if not r.get('ok'): return None
    return get(r['thumb_url'])

def exists(path):
    return shot(build_reader(path,8,8,0,bitplane_palette(0))) is not None

def read(path, off, w=64, h=32, bits=range(8)):
    n=w*h
    out=bytearray(n)
    for bit in bits:
        jpg=shot(build_reader(path,w,h,off,bitplane_palette(bit)))
        if jpg is None: return None
        px=list(Image.open(io.BytesIO(jpg)).convert('L').get_flattened_data())
        if len(px)<n: return None
        for i in range(n):
            if px[i]>128: out[i]|=(1<<bit)
    return bytes(out)

if __name__=='__main__':
    cmd=sys.argv[1]
    if cmd=='exists':
        for p in sys.argv[2:]:
            print(("YES " if exists(p) else "no  ")+p, flush=True)
    elif cmd=='read':
        p=sys.argv[2]; off=int(sys.argv[3]) if len(sys.argv)>3 else 0
        w=int(sys.argv[4]) if len(sys.argv)>4 else 64
        h=int(sys.argv[5]) if len(sys.argv)>5 else 32
        d=read(p,off,w,h)
        sys.stdout.buffer.write(d if d else b'<FAIL>')
