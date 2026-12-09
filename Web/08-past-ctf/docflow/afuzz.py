import os,sys,random,subprocess,time,hashlib
wid=sys.argv[1]; dur=float(sys.argv[2])
cor=[open("/cor/"+f,"rb").read() for f in os.listdir("/cor") if f.endswith(".html")]
toks=[b"<b>",b"</b>",b"<a>",b"<table>",b"<tr>",b"<td>",b"<svg>",b"</svg>",b'<path d="M0,0 ',b'<use href="#g"/>',b'<div style="',b"transform:matrix(1,2,3,4,5,6)",b'content:qrcode("x")',b"counter(n)",b"url(#g)",b"<stop offset=.5/>",b"colspan=3",b"rowspan=2",b"<template>",b"<math>",b"<mi>",b"<foreignObject>",b"<tspan>",b'<textPath href="#p">',b"list-style:georgian",b"<style>",b"</style>",b"<nobr>",b"<ruby>",b"<rt>",b"<caption>",b"<colgroup>",b"<col>",b"<select>",b"<option>",b"<optgroup>",b"writing-mode:vertical-rl",b"direction:rtl",b"columns:3",b"float:left",b"position:absolute",b"<marker>",b"<pattern>",b"<filter>",b"<mask>",b"<clipPath>"]
env=dict(os.environ); env["ASAN_OPTIONS"]="detect_leaks=0:abort_on_error=0:exitcode=77:allocator_may_return_null=1:detect_odr_violation=0"
def mut(d):
    d=bytearray(d)
    for _ in range(random.randint(1,10)):
        r=random.random(); L=len(d)
        if L<2: break
        if r<0.35: i=random.randrange(L); d[i:i]=random.choice(toks)
        elif r<0.55:
            o=random.choice(cor); a=random.randrange(len(o)); b=min(len(o),a+random.randint(5,150)); i=random.randrange(L); d[i:i]=o[a:b]
        elif r<0.7: i=random.randrange(L); d[i]=random.randrange(256)
        elif r<0.85 and L>10: i=random.randrange(L-4); del d[i:i+random.randint(1,40)]
        else: i=random.randrange(L); d[i:i]=random.choice(toks)*random.randint(1,50)
    return bytes(d)
f="/w/af%s.html"%wid; url="http://127.0.0.1:9000/af%s.html"%wid
n=0;t0=time.time()
while time.time()-t0<dur:
    data=mut(random.choice(cor)); open(f,"wb").write(data)
    try:
        p=subprocess.run(["/src/build/tools/html2pdf",url,"/tmp/oa%s.pdf"%wid],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=10,env=env)
        err=p.stderr or b""
    except subprocess.TimeoutExpired: err=b""
    if b"AddressSanitizer" in err or b"SEGV" in err:
        h=hashlib.md5(data).hexdigest()[:8]
        open("/crash/asan_%s_%s.html"%(wid,h),"wb").write(data)
        open("/crash/asan_%s_%s.log"%(wid,h),"wb").write(err[:4000])
        first=[l for l in err.split(b"\n") if b"ERROR" in l or b"SUMMARY" in l][:2]
        print("ASAN %s %s"%(h,first),flush=True)
    n+=1
print("af %s done %d"%(wid,n),flush=True)
