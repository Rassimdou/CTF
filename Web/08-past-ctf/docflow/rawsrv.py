import socket,threading,sys
port=int(sys.argv[1]); body=b"<!doctype html><html><body style='margin:0;background:#fff'>OK</body></html>"
def h(c):
    try:
        c.settimeout(3); data=b""
        while b"\r\n\r\n" not in data:
            x=c.recv(4096)
            if not x: break
            data+=x
        r=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"%len(body)+body
        c.sendall(r)
    except Exception: pass
    finally:
        try: c.close()
        except Exception: pass
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",port)); s.listen(64)
while True:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
