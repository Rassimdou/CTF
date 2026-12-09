import os,sys,random,subprocess,time,hashlib
wid=sys.argv[1]; dur=float(sys.argv[2])
seeds=[open("/seed/"+f,"rb").read() for f in os.listdir("/seed") if f.startswith("img_")]
if not seeds: seeds=[b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"]
html=b'<!doctype html><body><img src="http://127.0.0.1:9000/i%s.bin"></body>'%wid.encode()
open("/w/h%s.html"%wid,"wb").write(html)
def mut(d):
    d=bytearray(d)
    for _ in range(random.randint(1,20)):
        r=random.random(); L=len(d)
        if L<2: d+=bytes(random.randrange(256) for _ in range(8)); continue
        if r<0.5:
            i=random.randrange(L); d[i]=random.randrange(256)
        elif r<0.7:
            i=random.randrange(L); d[i:i]=bytes([random.randrange(256)])*random.randint(1,300)
        elif r<0.85 and L>8:
            i=random.randrange(L-4); del d[i:i+random.randint(1,32)]
        else:
            i=random.randrange(L); 
            import struct
            d[i:i+4]=struct.pack("<I",random.choice([0,1,0xffffffff,0x7fffffff,0x10000,65535,0x80000000]))
    return bytes(d)
img="/w/i%s.bin"%wid; url="http://127.0.0.1:9000/h%s.html"%wid
n=0;t0=time.time()
while time.time()-t0<dur:
    data=mut(random.choice(seeds)); open(img,"wb").write(data)
    try:
        rc=subprocess.run(["/app/tools/html2pdf",url,"/tmp/oi%s.pdf"%wid,"--cache","/tmp/c"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode
    except subprocess.TimeoutExpired: rc=-99
    if rc<0 and rc not in (-6,-99):
        h=hashlib.md5(data).hexdigest()[:8]
        open("/crash/img_%s_%s_%d.bin"%(wid,h,-rc),"wb").write(data)
        print("IMGCRASH sig=%d file=/crash/img_%s_%s_%d.bin"%(-rc,wid,h,-rc),flush=True)
    n+=1
print("imgworker %s done %d"%(wid,n),flush=True)
