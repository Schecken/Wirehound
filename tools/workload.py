"""Linux development-only synthetic loopback workload. No household sources."""
import argparse
import datetime
import http.client
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse

APP = Path(__file__).resolve().parents[1] / "bin/wirehound"


def check_capacity(root):
    available = next(int(row.split()[1]) for row in Path("/proc/meminfo").read_text().splitlines()
                     if row.startswith("MemAvailable:"))
    if available < 3 * 1024**2 or shutil.disk_usage(root).free < 4 * 1024**3:
        raise RuntimeError("Stopping workload to reserve 3 GiB available RAM and 4 GiB free disk")


def batch(seq, count, devices):
    fields = [(8,4),(12,4),(1,4),(2,4),(4,1),(22,4),(21,4)]
    template = struct.pack("!4H",0,36,256,7) + b"".join(struct.pack("!HH",*x) for x in fields)
    up = 65000 + seq * 1000
    records = bytearray()
    for i in range(count):
        a = 0xc0000201 + i % devices
        b = 0xc6336401 + (seq+i) % 250
        if (i+seq)%2:
            a,b = b,a
        records.extend(struct.pack("!IIIIBII",a,b,1500,3,17,up-(60000 if i%3 else 100),up))
    records.extend(bytes(-len(records)%4))
    return (struct.pack("!HHIIII",9,count+1,up,int(time.time()),seq,12)
            + template + struct.pack("!HH",256,len(records)+4) + records)


def trial(profile, rate, devices, seconds, view):
    with tempfile.TemporaryDirectory() as root, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
        check_capacity(root)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1",0))
            addr = probe.getsockname()
        proc = subprocess.Popen([APP,"receive","--profile",profile,"--listen","127.0.0.1:0",
             "--data-dir","data","--udp",f"127.0.0.1:{addr[1]}","--exporter","127.0.0.1",
             "--source-id","12","--local-cidr","192.0.2.0/24","--dataset","load"],
             cwd=root,stdout=subprocess.PIPE,text=True)
        stop = threading.Event()
        times, failures = [], []
        durations = {}
        peak_wal = 0
        wal = Path(root, "data/wirehound.db-wal")
        def fail(kind):
            failures.append(kind)
            if len(failures) <= 10:
                print(profile, "view failure", kind, "elapsed", round(time.monotonic()-start,1), flush=True)
        def viewer():
            while not stop.wait(5):
                since = datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=15)
                before = time.monotonic()
                try:
                    endpoint = "/api/v1/local?dataset=load&layout="+("wires","devices","services")[(len(times)+len(failures))%3] if view=="local" else "/?dataset=load&from="+since.strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.request("GET",endpoint,
                                 headers={"Cookie":cookie})
                    response = conn.getresponse()
                    body = response.read()
                    layout = endpoint.split("layout=")[-1] if view=="local" else "overview"
                    ms = round((time.monotonic()-before)*1000,1)
                    durations.setdefault(layout,[]).append(ms)
                    if ms>3000:
                        print(profile, layout, "slow read ms", ms, response.status, flush=True)
                    if response.status != 200:
                        fail(str(response.status))
                    elif view=="local" and (not json.loads(body).get("Flows") or not json.loads(body).get("Hosts")):
                        fail("empty local board")
                    elif view=="local" and "layout=services" in endpoint and not json.loads(body).get("Usage",{}).get("Sites"):
                        fail("empty service totals")
                    elif view=="local" and "layout=devices" in endpoint and not json.loads(body)["Hosts"][0].get("Usage"):
                        fail("empty device totals")
                    elif view=="overview" and b'data-counter="total"' not in body:
                        fail("missing dashboard")
                    else:
                        times.append(time.monotonic()-before)
                except (OSError, http.client.HTTPException, ValueError) as error:
                    fail(type(error).__name__)
                    conn.close()
        try:
            origin = proc.stdout.readline().split()[-1].rstrip("/")
            code = proc.stdout.readline().split()[-1]
            conn = http.client.HTTPConnection(urllib.parse.urlsplit(origin).netloc,timeout=9)
            conn.request("POST","/session",urllib.parse.urlencode({"code":code}),
                         {"Origin":origin,"Content-Type":"application/x-www-form-urlencoded"})
            response = conn.getresponse()
            assert response.status == 303
            cookie = response.getheader("Set-Cookie").split(";")[0]
            response.read()
            thread = threading.Thread(target=viewer)
            start=time.monotonic()
            thread.start()
            path=Path(f"/proc/{proc.pid}")
            for i in range(seconds):
                check_capacity(root)
                if proc.poll() is not None:
                    raise RuntimeError(profile+" stopped")
                sender.sendto(batch(i,rate,devices),addr)
                time.sleep(max(0,start+i+1-time.monotonic()))
                try:
                    peak_wal=max(peak_wal,wal.stat().st_size)
                except FileNotFoundError:
                    pass
                if (i+1)%300==0:
                    print(profile,i+1,"seconds",len(times),"views",len(failures),"failures","peak WAL bytes",peak_wal,flush=True)
            stop.set()
            thread.join()
            if not times or len(times)+len(failures) < seconds//15:
                failures.append("viewer stopped early")
            mem = int((path/"status").read_text().split("VmHWM:")[1].split()[0])
            cpu = sum(map(int,(path/"stat").read_text().split()[13:15]))/os.sysconf("SC_CLK_TCK")
            writes = int((path/"io").read_text().split("write_bytes:")[1].split()[0])
        finally:
            stop.set()
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        dbpath=Path(root,"data/wirehound.db")
        db=sqlite3.connect(dbpath)
        rows,total,oldest=db.execute("SELECT count(*),sum(CAST(bytes_decimal AS INTEGER)),min(end_ns) FROM contribution").fetchone()
        db.close()
        result=dict(profile=profile,view=view,max_ms={k:max(v) for k,v in durations.items()},peak_wal_bytes=peak_wal,seconds=seconds,rate=rate,devices=devices,expected=seconds*rate,
                    accepted=rows,total_bytes=total,oldest_ns=oldest,peak_kib=mem,cpu_seconds=cpu,
                    written_bytes=writes,db_bytes=dbpath.stat().st_size,views=len(times),failed=len(failures),error_types=sorted(set(map(str,failures))),
                    p95_ms=round(sorted(times)[math.ceil(.95*len(times))-1]*1000,1) if times else None)
        print(json.dumps(result),flush=True)
        return proc.returncode==0 and rows==seconds*rate and total==rows*1500 and times and not failures


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--seconds",type=int,default=60,choices=range(10,3601),metavar="10..3600")
    profiles = {"lite": (10, 10), "medium": (100, 50), "heavy": (500, 100)}
    parser.add_argument("--profile", choices=[*profiles, "all"], default="all",
                        help="Run one profile or all sequentially. Duration is per profile.")
    parser.add_argument("--compare", action="store_true", help="Use 50 records/s across 25 devices for every preset.")
    parser.add_argument("--view", choices=["overview","local"], default="overview")
    args = parser.parse_args()
    for name, params in profiles.items():
        if args.compare:
            params = (50, 25)
        if args.profile in (name, "all") and not trial(name, *params, args.seconds, args.view):
            raise SystemExit("Check lost records, viewer failures or process exit")
