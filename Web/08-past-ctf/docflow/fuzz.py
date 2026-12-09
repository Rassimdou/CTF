import os,sys,random,subprocess,time,hashlib
wid=sys.argv[1]; dur=float(sys.argv[2])
seed=open("/seed/s1.html","rb").read()
frag=[b"a",b"b",b"i",b"table",b"tr",b"td",b"svg",b"div",b"p",b"ol",b"li",b"select",b"option",b"math",b"mi",b"template",b"form",b"rect",b"text",b"tspan",b"use",b"g",b"style",b"caption",b"colgroup",b"col",b"thead",b"tbody",b"tfoot",b"nobr"]
nums=[b"2147483647",b"4294967295",b"9223372036854775807",b"-1",b"99999999999",b"0",b"65536",b"1e308",b"1e-308",b"340282350000000000000000000000000000000"]
chunks=[b'"',b"'",b"url(#x)",b"<",b">",b"&#x110000;",b"&#0;",b"\x00",b"%",b"()",b"/*",b"*/",b"{",b"}",b";",b"content:qrcode(",b"counter(c)",b"attr(x)"]
def mut(d):
    d=bytearray(d)
    for _ in range(random.randint(1,15)):
        r=random.random(); L=len(d)
        if r<0.25 and L>4:
            i=random.randrange(L); d[i]=random.randrange(256)
        elif r<0.45:
            i=random.randrange(L)
            ins=random.choice([b"<"+random.choice(frag)+b">",b"</"+random.choice(frag)+b">",random.choice(nums),b"A"*random.randint(8,6000),random.choice(chunks),b"data:image/gif;base64,"+b"A"*random.randint(0,300)])
            d[i:i]=ins
        elif r<0.62 and L>8:
            i=random.randrange(L-4); j=min(L,i+random.randint(1,80)); del d[i:j]
        elif r<0.8:
            i=random.randrange(L); d[i:i]=(b"<"+random.choice(frag)+b">")*random.randint(1,80)
        else:
            i=random.randrange(L); d[i:i]=random.choice(nums)
    return bytes(d)
f="/w/f%s.html"%wid; url="http://127.0.0.1:9000/f%s.html"%wid
n=0;t0=time.time()
while time.time()-t0<dur:
    data=mut(seed); open(f,"wb").write(data)
    try:
        rc=subprocess.run(["/app/tools/html2pdf",url,"/tmp/o%s.pdf"%wid,"--cache","/tmp/c"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode
    except subprocess.TimeoutExpired: rc=-99
    if rc<0 and rc not in (-6,-99):
        h=hashlib.md5(data).hexdigest()[:8]
        open("/crash/c_%s_%s_%d.html"%(wid,h,-rc),"wb").write(data)
        print("CRASH sig=%d file=/crash/c_%s_%s_%d.html"%(-rc,wid,h,-rc),flush=True)
    n+=1
print("worker %s done %d"%(wid,n),flush=True)
