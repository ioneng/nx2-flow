#!/usr/bin/env python3
"""Decode the v2 little-endian circular trace; arguments/results are hex."""
import argparse
import struct
from pathlib import Path
from collections import Counter

FMT = struct.Struct("<IIIIQII8Q")
NAMES = {0x01:"SetHeapSize", 0x04:"MapMemory", 0x2c:"MapPhysicalMemory",
         0x29:"GetInfo", 0x07:"ExitProcess"}

def decode(data):
    rows = [r for r in FMT.iter_unpack(data[:len(data)//FMT.size*FMT.size])
            if r[0] == 0x5254584e]
    if not rows or rows[0][1:4] != (0,0,2) or rows[0][7] != 2:
        raise ValueError("not a v2 trace")
    header = rows[0]
    print("header: version=%d sites=%s title=%016x slots=%d" %
          (header[7], header[8:13], header[13], header[14]))
    records = sorted(rows[1:], key=lambda r:r[1])
    counts = Counter()
    for r in records:
        _,seq,svc,phase,thread,dropped,_,*x = r
        name = NAMES.get(svc, hex(svc))
        prefix = f"{seq:8d} {name:20s} thread={thread:016x} drops={dropped}"
        if phase == 0:
            print(prefix, "ENTRY", " ".join(f"{v:#x}" for v in x))
        elif phase == 3:
            rc = x[4] & 0xffffffff
            counts[(name, "failure" if rc else "success")] += 1
            print(prefix, "FAILED" if rc else "RETURN",
                  "in=" + ",".join(f"{v:#x}" for v in x[:4]),
                  "out=" + ",".join(f"{v:#x}" for v in x[4:]))
        elif phase == 4:
            print(prefix, "SUMMARY",
                  f"small physical: {x[0]} calls {x[1]} bytes max {x[2]}; "
                  f"small map: {x[3]} calls {x[4]} bytes max {x[5]}; "
                  f"GetInfo: {x[6]}; failures: {x[7]}")
        else:
            print(prefix, "phase", phase, x)
    print("retained result records:", dict(counts))
    if records:
        print("sequence range:", records[0][1], records[-1][1])
        print("last reported dropped records:", records[-1][5])

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("file", type=Path)
    args = p.parse_args()
    decode(args.file.read_bytes())
