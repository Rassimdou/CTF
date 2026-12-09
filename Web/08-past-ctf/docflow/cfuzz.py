import os,sys,random,subprocess,time,hashlib,string
wid=sys.argv[1]; dur=float(sys.argv[2])
base="http://127.0.0.1:9000"
def rnd_path():
    r=random.random()
    if r<0.2:
        return "/"+"%2e%2e/"*random.randint(1,900)+"X"
    if r<0.4:
        return "/"+"A"*random.randint(200,5000)
    if r<0.55:
        return "/"+"/".join("A"*random.randint(1,300) for _ in range(random.randint(1,40)))
    if r<0.7:
        return "/"+"".join(random.choice(["%2e","%2f","%00","%0a","%25","%c0%af","..","/","."," ","%FF","%80"]) for _ in range(random.randint(5,300)))
    if r<0.85:
        return "/"+"%2f"*random.randint(1,200)+"Y"
    return "/"+"".join(random.choice(string.printable[:95].replace('"','').replace("<","").replace(">","")) for _ in range(random.randint(1,400)))
f="/w/cf%s.html"%wid
n=0;t0=time.time()
while time.time()-t0<dur:
    p=rnd_path()
    try:
        open(f,"w").write('<!doctype html><body><iframe src="%s%s" width=50 height=20></iframe></body>'%(base,p))
    except Exception: continue
    cd="/tmp/cf%s"%wid
    try:
        rc=subprocess.run(["/app/tools/html2pdf","%s/cf%s.html"%(base,wid),"/tmp/oc%s.pdf"%wid,"--cache",cd],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5).returncode
    except subprocess.TimeoutExpired: rc=-99
    if rc<0 and rc not in (-6,-99):
        h=hashlib.md5(p.encode()).hexdigest()[:8]
        open("/crash/cache_%s_%s_%d.txt"%(wid,h,-rc),"w").write(p)
        print("CACHECRASH sig=%d path=%r"%(-rc,p[:200]),flush=True)
    n+=1
print("cf %s done %d"%(wid,n),flush=True)
