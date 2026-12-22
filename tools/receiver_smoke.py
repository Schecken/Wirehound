"""Exercise only synthetic datagrams and disposable loopback destinations."""
import http.server
import json
from pathlib import Path
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "bin/wirehound"


def datagram():
    fields = [(8, 4), (12, 4), (1, 4), (2, 4), (4, 1), (22, 4), (21, 4)]
    template = struct.pack("!4H", 0, 36, 256, 7)
    template += b"".join(struct.pack("!HH", *pair) for pair in fields)
    record = struct.pack("!4s4sIIBII", socket.inet_aton("192.0.2.10"),
                         socket.inet_aton("198.51.100.7"), 1500, 3, 17, 1000, 5000)
    return (struct.pack("!HHIIII", 9, 2, 5000, int(time.time()), 1, 12)
            + template + struct.pack("!HH", 256, 32) + record + bytes(3))


def main():
    received = []

    class Sink(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            assert b"192.0.2." not in body and b"198.51." not in body
            assert self.headers.get("Idempotency-Key")
            received.append((self.command, json.loads(body)))
            self.send_response(200)
            self.end_headers()

        do_PUT = do_POST

    with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Sink) as server:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            address = probe.getsockname()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = {"Rules": [{"ID": "test", "Revision": 1, "Enabled": True, "Kind": "upload",
                             "Threshold": 1000, "Severity": 2, "WindowMinutes": 5,
                             "Routes": ["webhook", "matrix"]}],
                  "Routes": [{"ID": channel, "Channel": channel, "Mode": "immediate", "Zone": "UTC",
                              "URL": f"http://127.0.0.1:{server.server_port}/test"}
                             for channel in ("webhook", "matrix")]}
        Path(tmp, "policy.json").write_text(json.dumps(config))
        proc = subprocess.Popen([APP, "receive", "--listen", "127.0.0.1:0", "--data-dir", "data",
                                 "--udp", f"127.0.0.1:{address[1]}", "--exporter", "127.0.0.1",
                                 "--source-id", "12", "--local-cidr", "192.0.2.0/24",
                                 "--dataset", "live", "--policy", "policy.json", "--deliver"],
                                cwd=tmp, stdout=subprocess.PIPE, text=True)
        try:
            assert proc.stdout.readline().startswith("Open ")
            raw = datagram()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                for _ in range(3):
                    time.sleep(.1)
                    sender.sendto(raw, address)
            for _ in range(100):
                if len(received) >= 2:
                    break
                time.sleep(.1)
            assert sorted(method for method, _ in received) == ["POST", "PUT"], received
        finally:
            proc.send_signal(signal.SIGINT)
            assert proc.wait(timeout=12) == 0
            server.shutdown()
        db = sqlite3.connect(Path(tmp, "data/wirehound.db"))
        assert db.execute("SELECT count(*) FROM receipt").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM outbox WHERE state='sent'").fetchone() == (2,)
        db.close()
        print("Passed loopback NetFlow v9, replay, one finding and two redacted deliveries")


if __name__ == "__main__":
    main()
