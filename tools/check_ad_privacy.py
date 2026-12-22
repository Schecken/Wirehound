"""Offline Suricata replay. Requires Scapy, the Wirehound engine config and Suricata 8."""
from collections import Counter
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

from scapy.all import Ether, IP, TCP, wrpcap

contracts = Path(__file__).resolve().parents[1] / "contracts"
names = [row["Value"] for row in json.loads((contracts / "ad-privacy.json").read_text())["Rules"]]


def hello(host):
    outgoing = ssl.MemoryBIO()
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
        ssl.MemoryBIO(), outgoing, server_hostname=host)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def http(host, query="", body=""):
    return (f"POST /event{query} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n{body}").encode()


def exercise(engine):
    packets = []
    expected = Counter()

    def conversation(data, sid=None, source=1):
        port = 10000 + len(packets)
        client, server = f"10.0.0.{source}", "203.0.113.1"
        service = 80 if data.startswith(b"POST") else 443

        def packet(reverse, flags, seq, ack, payload=b""):
            a, b = (server, client) if reverse else (client, server)
            x, y = (service, port) if reverse else (port, service)
            frame = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                     IP(src=a, dst=b) / TCP(sport=x, dport=y, flags=flags, seq=seq, ack=ack) / payload)
            frame.time = 1700000000 + len(packets) / 100
            packets.append(frame)

        packet(False, "S", 10, 0)
        packet(True, "SA", 20, 11)
        packet(False, "A", 11, 21)
        packet(False, "PA", 11, 21, data)
        packet(True, "FA", 21, 11 + len(data))
        packet(False, "FA", 11 + len(data), 22)
        if sid:
            expected[port, sid] += 1

    for index, name in enumerate(names):
        conversation(hello("bad" + name))
        conversation(hello(name + ".example.org"))
        conversation(hello(name.upper()), 9911101 + index)
        conversation(hello(name))  # same client, same hour
    conversation(hello(names[0]), 9911101, source=2)
    uid = "11111111-2222-4333-8444-555555555555"
    q = "?lng=-2.45&lat=40.0"
    for query in ("?lat=3", "?lat=900&lon=4", "?flat=2&lon=4", "?aaid=unset",
                  "?gaid=00000000-0000-0000-0000-000000000000"):
        conversation(http(names[0], query))
    conversation(http("weather.example.org", q))
    conversation(http("bad" + names[0], q))
    conversation(http(names[0], body='{"lat":4}'))
    conversation(http(names[0], body='{"lat":4,"lon":181}'))
    conversation(http(names[0], q), 9911121)
    conversation(http(names[5], "?idfa=" + uid), 9911122)
    conversation(http(names[0], body='{"lat":"1.03","lon":"-4.02"}'), 9911123)
    conversation(http(names[1], body='{"longitude":4, "latitude":-2.2}'), 9911123, source=2)
    conversation(http(names[0], body=json.dumps({"advertisingTrackingId": uid})), 9911124)

    with tempfile.TemporaryDirectory() as work:
        capture = Path(work) / "sample.pcap"
        wrpcap(str(capture), packets)
        result = subprocess.run([*engine, "-S", contracts / "ad-privacy.rules", "-r", capture],
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            sys.exit(result.stderr[-1200:] + result.stdout[-1200:])
        actual = Counter()
        for line in result.stdout.splitlines():
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event.get("event_type") == "alert":
                actual[event["src_port"], event["alert"]["signature_id"]] += 1
        if actual != expected:
            sys.exit(f"Missing {expected - actual}, unexpected {actual - expected}")
        print(f"PASS {len(packets)//6} sessions, {actual.total()} alerts, all 12 signatures")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Pass a Suricata command configured for EVE alerts on stdout")
    exercise(sys.argv[1:])
