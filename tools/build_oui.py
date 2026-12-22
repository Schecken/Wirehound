"""Compile the offline IEEE MA-L CSV into a sorted prefix and name table."""
import csv
import sys
from pathlib import Path

def build(source):
    prefixes = {}
    with open(source, encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            key = bytes.fromhex(row["Assignment"])
            name = " ".join(row["Organization Name"].split())[:60]
            if len(key) == 3 and not key[0] & 3 and name and name.lower() != "private":
                prefixes[key] = name
    names = bytearray()
    offsets = {}
    table = bytearray()
    for prefix, name in sorted(prefixes.items()):
        if name not in offsets:
            offsets[name] = len(names)
            names.extend(name.encode() + b"\0")
        table.extend(prefix + offsets[name].to_bytes(3, "big"))
    return len(table).to_bytes(4, "big") + table + names

if __name__ == "__main__":
    Path("internal/store/oui.dat").write_bytes(build(sys.argv[1]))
