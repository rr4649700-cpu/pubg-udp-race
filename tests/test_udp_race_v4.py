#!/usr/bin/env python3
import signal, socket, subprocess, sys, threading, time
BIN=sys.argv[1] if len(sys.argv)>1 else "./udp-race-v4-host"
HOST="127.0.0.1"; LP=39170; TP=39171
A0,A1,B0,B1=45100,45131,46100,46131
observed=[]; stop=threading.Event()
def server():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((HOST,TP)); s.settimeout(.1)
    while not stop.is_set():
        try:
            data,peer=s.recvfrom(65535); observed.append(peer[1]); s.sendto(data,peer)
        except socket.timeout: pass
    s.close()
th=threading.Thread(target=server,daemon=True); th.start()
p=subprocess.Popen([BIN,HOST,str(LP),HOST,str(TP),HOST,str(A0),str(A1),str(B0),str(B1),"5000"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
try:
    time.sleep(.25)
    c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); c.bind((HOST,0)); c.settimeout(1.5)
    c.sendto(b"stable-flow-one",(HOST,LP)); assert c.recvfrom(65535)[0]==b"stable-flow-one"
    time.sleep(.15)
    c.sendto(b"stable-flow-two",(HOST,LP)); assert c.recvfrom(65535)[0]==b"stable-flow-two"
    time.sleep(.2)
    assert len(observed)>=4, observed
    p1=set(observed[:2]); p2=set(observed[2:4])
    assert len(p1)==2 and p1==p2,(p1,p2,observed)
    assert all(A0<=x<=A1 or B0<=x<=B1 for x in p1),p1
    print("PASS stable source-port pair reused for both client datagrams:",sorted(p1))
    c.close()
finally:
    stop.set(); p.send_signal(signal.SIGTERM)
    try: p.wait(timeout=2)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
    th.join(timeout=1)
    err=p.stderr.read() if p.stderr else ""
    if p.returncode not in (0,-signal.SIGTERM):
        print(err,file=sys.stderr); raise SystemExit(p.returncode)
