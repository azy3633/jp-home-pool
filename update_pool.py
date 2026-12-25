#!/usr/bin/env python3
"""Generate clean JP residential pool yaml for proxy-provider hosting.
Runs in GitHub Actions hourly. Only public VPN Gate nodes, no credentials."""
import json, os, re, socket, subprocess, sys, urllib.request, time
from concurrent.futures import ThreadPoolExecutor
import yaml
MIRROR="https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv"
BAD_EXIT=("laud",)
DENY_SERVERS={"119.230.108.83",  # OPTAGE Itami: muse.ai restricted page 2026-12-24
              "118.159.108.111"}  # KDDI Ichibancho: muse.ai login-layer restriction 2026-12-25 (homepage 200, blocked after login)
urllib.request.urlretrieve(MIRROR,"vpngate-mirror.csv")
rows=[l for l in open("vpngate-mirror.csv",encoding="utf-8",errors="ignore") if not l.startswith("public-vpn-")]
open("vpngate-nopub.csv","w").writelines(rows)
env=dict(os.environ,VPNGATE_IP_CHECK_BUDGET="100")
r=subprocess.run(["python3","vpngate-auto-sub/scripts/build_clash.py","--country","JP","--top-n","80","--tcp-only","--csv","vpngate-nopub.csv","--out","vpngate-jp-wide.yaml"],capture_output=True,text=True,env=env)
if r.returncode!=0:
    print(r.stderr[-1000:]); sys.exit(1)
report=json.loads(r.stderr.strip().splitlines()[-1])
res=[x for x in report if x.get("ip_check") and not x["ip_check"]["hosting"] and not any(b in x["name"] for b in BAD_EXIT)]
keep=[x for x in res if not x["ip_check"]["proxy"]]
if len(keep)<3:
    print("too few clean",len(keep)); sys.exit(1)
body=json.dumps([{"query":x["ip"],"fields":"query,city,isp,proxy,hosting,mobile"} for x in keep]).encode()
isps=[]
for _ in range(3):
    try:
        req=urllib.request.Request("http://ip-api.com/batch",data=body,headers={"Content-Type":"application/json"})
        isps=json.load(urllib.request.urlopen(req,timeout=20)); break
    except Exception: time.sleep(3)
wide=open("vpngate-jp-wide.yaml").read()
prox=wide.split("proxies:\n",1)[1].split("\nproxy-groups:",1)[0]
blocks=[b.rstrip("\n") for b in re.split(r"(?m)(?=^  - name: )",prox) if b.strip()]
ISP_SHORT=[("Internet Initiative Japan","IIJ"),("BIGLOBE","BIGLOBE"),("Chubu Telecommunications","Chubu"),("OPTAGE","OPTAGE"),("SoftBank","SoftBank"),("Sony Network","Sony"),("JCOM","JCOM"),("NTT","NTT"),("KDDI","KDDI"),("ARTERIA","ARTERIA"),("Asahi Net","AsahiNet")]
def isp_short(isp):
    for k,v in ISP_SHORT:
        if k.lower() in (isp or "").lower(): return v
    return re.sub(r"[^A-Za-z0-9]","",(isp or "ISP").split()[0])[:10]
info={x["ip"]:r for x,r in zip(keep,isps)} if len(isps)==len(keep) else {}
def purity(x):
    r=info.get(x["ip"],{})
    bonus={"IIJ":8,"NTT":7,"BIGLOBE":6,"Chubu":6,"Sony":6,"OPTAGE":5,"JCOM":5,"AsahiNet":5,"KDDI":3,"SoftBank":0}.get(isp_short(r.get("isp")),2)
    return 90+bonus-(10 if r.get("mobile") else 0)
keep.sort(key=purity,reverse=True)
rename={}
for i,x in enumerate(keep,1):
    r=info.get(x["ip"],{}); city=re.sub(r"[^A-Za-z]","",r.get("city") or "") or "JP"
    rename[x["name"]]=f"JP-{i:02d}-{purity(x)}-{isp_short(r.get('isp'))}-{city}"
home=[]
for b in blocks:
    m=re.search(r'- name: "([^"]+)"',b)
    if m and m.group(1) in rename:
        b=b.replace(f'- name: "{m.group(1)}"',f'- name: "{rename[m.group(1)]}"',1)
        home.append(b+'\n    dialer-proxy: "前置"')
home.sort(key=lambda b:re.search(r'- name: "([^"]+)"',b).group(1))
if len(home)!=len(keep): print("assemble mismatch",len(home),len(keep)); sys.exit(1)
d=yaml.safe_load("proxies:\n"+"\n".join(home))
def alive(p):
    try:
        with socket.create_connection((p["server"],int(p["port"])),timeout=4): return True
    except Exception: return False
new_nodes=d["proxies"]
prev=[]
try: prev=yaml.safe_load(open("jp-home-pool.yaml"))["proxies"]
except Exception: pass
alln=prev+[p for p in new_nodes if p["server"] not in {q["server"] for q in prev}]
with ThreadPoolExecutor(40) as ex: flags=list(ex.map(alive,alln))
kept=[p for p,f in zip(alln,flags) if f and p["server"] not in DENY_SERVERS][:30]
# egress test: node must actually open https sites, purity alone is not enough
import gzip,urllib.request as u
try:
    if not os.path.exists("mihomo"):
        data=u.urlopen("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-v1.19.35.gz",timeout=60).read()
        open("mihomo","wb").write(gzip.decompress(data)); os.chmod("mihomo",0o755)
    def egress_ok(p):
        q={k:v for k,v in p.items() if k!="dialer-proxy"}
        # NOTE: mode must be rule+MATCH,G. mode=global leaves GLOBAL on DIRECT,
        # so curl tests the runner's own IP instead of the node (found 2026-12-25).
        cfg={"mixed-port":17890,"mode":"rule","rules":["MATCH,G"],"log-level":"error","dns":{"enable":True,"ipv6":False,"nameserver":["https://8.8.8.8/dns-query","https://1.1.1.1/dns-query"],"default-nameserver":["1.1.1.1","8.8.8.8"]},"proxies":[q],"proxy-groups":[{"name":"G","type":"select","proxies":[q["name"]]}]}
        yaml.safe_dump(cfg,open("test-cfg.yaml","w"),allow_unicode=True)
        proc=subprocess.Popen(["./mihomo","-d",".","-f","test-cfg.yaml"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            # wait for the OpenVPN tunnel, and prove traffic really exits via
            # this node (exit IP must be the node server, not the runner)
            exit_ip=None
            for _ in range(8):
                time.sleep(4)
                r=subprocess.run(["curl","-s","--max-time","10","-x","http://127.0.0.1:17890","https://api.ipify.org?format=json"],capture_output=True,text=True)
                m=re.search(r'"ip":\s*"([\d.]+)"',r.stdout)
                if m: exit_ip=m.group(1); break
            if exit_ip!=p["server"]:
                print("egress exit mismatch",p["name"],"exit",exit_ip,"server",p["server"]); return False
            # muse.ai must really open: 403/restricted page is a block, not a pass.
            # Caveat: this only catches homepage-level blocks. Login-layer
            # restrictions return an identical 200 homepage (verified
            # 2026-12-25, KDDI Ichibancho) and can only be caught by a
            # logged-in test on the user's PC, then added to DENY_SERVERS.
            r=subprocess.run(["curl","-s","-w","\n%{http_code}","--max-time","12","-x","http://127.0.0.1:17890","https://muse.ai/"],capture_output=True,text=True)
            body,_,code=r.stdout.rpartition("\n")
            if any(s in body for s in ("アクセスできません","アクセスが制限","提供範囲を拡大","not available in your region","access is restricted")): return False
            return code.strip() in ("200","204","301","302")
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except Exception: proc.kill()
            time.sleep(1)
    tested=[p for p in kept if egress_ok(p)]
    print("egress tested pass",len(tested),"of",len(kept))
    if tested: kept=tested
except Exception as e:
    print("egress test skipped",e)
if not kept: kept=new_nodes[:30]
yaml.safe_dump({"proxies":kept},open("jp-home-pool.yaml","w"),allow_unicode=True,sort_keys=False)
print(json.dumps({"ok":True,"nodes":len(kept),"kept_prev":sum(1 for p in kept if p in prev)}))
