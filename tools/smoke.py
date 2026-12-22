"""Optional development-only compiled binary smoke test (requires jsonschema)."""
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "bin/wirehound").resolve()
SCHEMAS = json.loads((CONTRACTS / "openapi.json").read_text())["components"]["schemas"]
FLOW = CONTRACTS / "flow.ndjson"
ENV = {"PATH": "", "HOME": ".", "XDG_CONFIG_HOME": ""}


def execute(root, *args):
    return subprocess.check_output([BINARY, *args], cwd=root, env=ENV, timeout=15)


def rss(pid):
    path = Path(f"/proc/{pid}/status")
    if path.exists():
        return next(line.split()[1] for line in path.read_text().splitlines()
                    if line.startswith("VmRSS:"))
    return "unavailable"


@contextlib.contextmanager
def serve(root, profile):
    start = time.monotonic()
    proc = subprocess.Popen([BINARY, "serve", "--profile", profile, "--data-dir", "data",
                             "--listen", "127.0.0.1:0"], cwd=root, env=ENV,
                            stdout=subprocess.PIPE, text=True)
    try:
        url = proc.stdout.readline().split()[-1].rstrip("/")
        code = proc.stdout.readline().split()[-1]
        elapsed = (time.monotonic() - start) * 1000
        time.sleep(1)
        print(f"{profile} startup {elapsed:.1f} ms, idle RSS {rss(proc.pid)} KiB")
        conn = http.client.HTTPConnection(urllib.parse.urlsplit(url).netloc, timeout=5)
        cookie = {}

        def get(path, schema=None, status=200):
            conn.request("GET", path, headers=cookie)
            response = conn.getresponse()
            raw = response.read().decode()
            assert response.status == status, (path, response.status)
            if schema:
                data = json.loads(raw)
                Draft202012Validator(SCHEMAS[schema]).validate(data)
                return data
            return raw

        get("/api/v1/health", "Error", 401)
        conn.request("POST", "/session", urllib.parse.urlencode({"code": code}),
                     {"Origin": url, "Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        assert response.status == 303
        cookie["Cookie"] = response.getheader("Set-Cookie").split(";")[0]
        response.read()
        assert get("/api/v1/health", "Health")["state"] == "ready"
        caps = get("/api/v1/capabilities", "Capabilities")
        assert caps["profile"] == profile and caps["features"]["tshark"] == "missing"
        assert caps["features"]["offline"] == "available"
        for asset in ["/style.css", "/hound.svg", "/world.svg"]:
            assert get(asset)
        yield get
        conn.close()
    finally:
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=10) == 0


def resume_third_line():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with serve(root, "lite"):
            pass
        (root / "batch.toml").write_text("[limits]\nqueue_records = 2\n")
        args = ["import", "--data-dir", "data", "--config", "batch.toml",
                "--dataset", "demo", "--local-cidr", "192.168.1.0/24", FLOW]
        dbpath = root / "data/wirehound.db"
        with contextlib.closing(sqlite3.connect(dbpath)) as db:
            db.execute("""CREATE TRIGGER stop BEFORE INSERT ON receipt WHEN NEW.obs='3'
                          BEGIN SELECT RAISE(ABORT,'forced rollback'); END""")
        attempt = subprocess.run([BINARY, *args], cwd=root, env=ENV, timeout=15,
                                 capture_output=True, text=True)
        assert attempt.returncode != 0 and "line 4" in attempt.stderr
        with contextlib.closing(sqlite3.connect(dbpath)) as db:
            assert db.execute("SELECT next_line FROM checkpoint").fetchone() == (3,)
            db.execute("DROP TRIGGER stop")
        result = json.loads(execute(root, *args))
        assert (result["Accepted"], result["Duplicates"], result["Provisional"]) == (2, 1, 1)
        with serve(root, "lite") as get:
            assert get("/api/v1/overview?dataset=demo", "Overview")["total_bytes"] == "5500"
        print("Fresh-process resume from row 3 passed")


def main():
    validator = Draft202012Validator(json.loads((CONTRACTS / "flow.schema.json").read_text()))
    for line in FLOW.read_text().splitlines():
        validator.validate(json.loads(line))
    print("Build", BINARY.stat().st_size, "bytes", hashlib.sha256(BINARY.read_bytes()).hexdigest())
    for profile in ("lite", "medium", "heavy"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = json.loads(execute(root, "doctor", "--profile", profile, "--data-dir", "data"))
            print(profile, info["settings"]["Limits"], info["settings"]["History"])
            assert not list(root.iterdir())
            with serve(root, profile) as get:
                assert "No history yet" in get("/")
                get("/api/v1/overview?dataset=demo", "Error", 404)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        shutil.copyfile(FLOW, root / "fixture.ndjson")
        for profile in ("lite", "medium"):
            out = execute(root, "import", "--dataset", "demo", "--local-cidr",
                          "192.168.1.0/24", "--data-dir", "data", "fixture.ndjson")
            print("Import", out.decode().strip())
            with serve(root, profile) as get:
                overview = get("/api/v1/overview?dataset=demo", "Overview")
                assert overview == json.loads((CONTRACTS / "overview.json").read_text())
                assert "5,500" in get("/")
                usage = get("/api/v1/usage?dataset=demo", "Usage")
                report = get("/api/v1/report?dataset=demo", "Report")
                assert report["Rankings"] == usage and len(usage) == 7
                assert get("/api/v1/report?dataset=demo&direction=download", "Report")["total_bytes"] == "4000"
                get("/api/v1/report?dataset=demo&direction=invalid", "Error", 400)
                for group in usage:
                    assert sum(int(row["Total"]) for row in group["Rows"]) == 5500
                print(overview)
                window = get("/api/v1/overview?dataset=demo&from=2026-01-01T00:00:02Z"
                             "&to=2026-01-01T00:00:05Z", "Overview")
                assert window["total_bytes"] == "900"
            dbpath = root / "data/wirehound.db"
            with contextlib.closing(sqlite3.connect(dbpath)) as db:
                counts = db.execute("SELECT (SELECT count(*) FROM receipt),"
                                    "(SELECT count(*) FROM contribution),"
                                    "(SELECT next_line FROM checkpoint),revision FROM dataset").fetchone()
                print("Receipts, contributions, next line, revision", counts, "DB bytes", dbpath.stat().st_size)
                assert counts == (5, 4, 7, 1)
    resume_third_line()
    print("Compiled smoke checks passed")


if __name__ == "__main__":
    main()
