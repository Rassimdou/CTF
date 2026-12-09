import os,sys,random,subprocess,time,hashlib
wid=sys.argv[1]; dur=float(sys.argv[2])
cor=[open("/cor/"+f,"rb").read() for f in os.listdir("/cor") if f.endswith(".html")]
toks=[b"<b>",b"</b>",b"<a>",b"<table>",b"<tr>",b"<td>",b"<svg>",b"</svg>",b"<path d=\"M0,0 ",b"<use href=\"#g\"/>",b"<div style=\"",b"transform:matrix(1,2,3,4,5,6)",b"content:qrcode(\"x\")",b"counter(n)",b"url(#g)",b"<stop offset=.5/>",b"colspan=3",b"rowspan=2",b"<template>",b"<math>",b"<mi>",b"<foreignObject>",b"<tspan>",b"<textPath href=\"#p\">",b"list-style:georgian",b"<style>",b"</style>",b"<font-face>",b'"'*3,b"A"*random.randint(20,2000)]
def mut(d):
    d=bytearray(d)
    for _ in range(random.randint(1,10)):
        r=random.random(); L=len(d)
        if L<2: break
        if r<0.35:
            i=random.randrange(L); d[i:i]=random.choice(toks)
        elif r<0.55:
            # splice a fragment of another seed
            o=random.choice(cor); a=random.randrange(len(o)); b=min(len(o),a+random.randint(5,120))
            i=random.randrange(L); d[i:i]=o[a:b]
        elif r<0.7 and L>6:
            i=random.randrange(L); d[i]=random.randrange(256)
        elif r<0.85 and L>10:
            i=random.randrange(L-4); del d[i:i+random.randint(1,40)]
        else:
            i=random.randrange(L); d[i:i]=(random.choice(toks))*random.randint(1,40)
    return bytes(d)
f="/w/sf%s.html"%wid; url="http://127.0.0.1:9000/sf%s.html"%wid
n=0;t0=time.time()
while time.time()-t0<dur:
    data=mut(random.choice(cor)); open(f,"wb").write(data)
    try:
        rc=subprocess.run(["/app/tools/html2pdf",url,"/tmp/os%s.pdf"%wid,"--cache","/tmp/c"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode
    except subprocess.TimeoutExpired: rc=-99
    if rc<0 and rc not in (-6,-99):
        h=hashlib.md5(data).hexdigest()[:8]
        open("/crash/sf_%s_%s_%d.html"%(wid,h,-rc),"wb").write(data)
        print("SFCRASH sig=%d file=/crash/sf_%s_%s_%d.html"%(-rc,wid,h,-rc),flush=True)
    n+=1
print("sf %s done %d"%(wid,n),flush=True)
