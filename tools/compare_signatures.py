"""Development-only differential check using an existing Suricata installation."""
from collections import Counter
import struct
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
engine = os.environ.get("SURICATA", "suricata")
config = Path(os.environ.get("SURICATA_CONFIG", "/etc/suricata/suricata.yaml")).resolve()
def application_fixture():
    # Synthetic offline Ethernet records only. The reference run disables checksum checks.
    pack = struct.pack
    client, server = bytes([192,168,1,9]), bytes([198,51,100,10])
    frames = []
    def frame(proto, body, reverse=False):
        src,dst = (server,client) if reverse else (client,server)
        ip = pack("!BBHHHBBH4s4s",69,0,len(body)+20,1,0,64,proto,0,src,dst)
        frames.append(bytes(12)+bytes([8,0])+ip+body)
    def tcp(seq,ack,flags,data=b"",reverse=False):
        ports = (80,40222) if reverse else (40222,80)
        frame(6,pack("!HHIIBBHHH",*ports,seq,ack,80,flags,16384,0,0)+data,reverse)
    tcp(100,0,2)
    tcp(200,101,18,reverse=True)
    tcp(101,201,16)
    request = b"GET /hello HTTP/1.1\r\nHost: fixture.test\r\nUser-Agent: DemoBrowser\r\nAccept: text/plain\r\nAccept-Encoding: identity\r\nAccept-Language: en-AU\r\nReferer: http://fixture.test/one\r\nConnection: keep-alive\r\n\r\n"
    tcp(101,201,24,request[:10])
    tcp(111,201,24,request[10:])
    tcp(201,101+len(request),16,reverse=True)
    response = b"HTTP/1.1 200 OK\r\nServer: Sample\r\nLocation: /two\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
    tcp(201,101+len(request),24,response,reverse=True)
    tcp(101+len(request),201+len(response),16)
    query = pack("!6H",42,256,1,0,0,0)+b"\x07fixture\x04test\0"+pack("!HH",1,1)
    frame(17,pack("!HHHH",45111,53,len(query)+8,0)+query)
    return pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)+b"".join(
        pack("<IIII",1750000000,i*10000,len(b),len(b))+b for i,b in enumerate(frames))

def compare(tmp, application):
    rules = root/"contracts"/("application-test.rules" if application else "packet-test.rules")
    folder = Path(tmp)
    capture = folder/"sample.pcap"
    with capture.open("wb") as out:
        if application:
            out.write(application_fixture())
        else:
            subprocess.run([root/"bin/signaturedemo", "--pcap"], stdout=out, check=True)
    local = json.loads(subprocess.check_output([root/"bin/wirehound-dev", "check-rules",
        "--local-cidr", "192.168.1.0/24", rules, capture]))
    cmd = [engine, "--runmode", "single", "-k", "none", "-c", config, "-S", rules,
           "-r", capture, "-l", folder, "--set", "unix-command.enabled=no",
           "--set", "vars.address-groups.HOME_NET=[192.168.1.0/24]",
           "--set", "vars.address-groups.EXTERNAL_NET=!$HOME_NET",
           "--set", "detect.sgh-mpm-caching=no"]
    for key,name in [("classification-file","classification.config"),
                     ("reference-config-file","reference.config"),
                     ("threshold-file","threshold.config")]:
        cmd.extend(["--set",f"{key}={config.parent/name}"])
    subprocess.run(cmd,check=True,cwd=folder)
    counts = Counter()
    with (folder/"eve.json").open() as f:
        for line in f:
            event = json.loads(line)
            if event["event_type"]=="alert":
                counts[str(event["alert"]["signature_id"])] += 1
    expected = ({"9900021":1,"9900022":1,"9900023":1,"9900024":1,"9900026":1,"9900027":1,"9900028":1,"9900029":1,"9900030":1,"9900031":1} if application
                else {"9900001":2,"9900002":4,"9900003":4,"9900005":2})
    assert local["Rules"]==(11 if application else 5) and local["Inspected"]==(9 if application else 12) and local["Skipped"]==0
    assert local["BySID"]==counts==expected,(counts,local)
    print("PASS",local["Inspected"],"packets and", local["Rules"], "rule counts",dict(counts))

if __name__ == "__main__":
    for application in (False,True):
        with tempfile.TemporaryDirectory() as tmp:
            compare(tmp,application)
