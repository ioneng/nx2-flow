#!/usr/bin/env python3
"""Decode the v8 little-endian circular trace; arguments/results are hex."""
import argparse
import struct
from pathlib import Path
from collections import Counter

FMT = struct.Struct("<IIIIQII8Q")
NAMES = {0x01:"SetHeapSize", 0x04:"MapMemory", 0x2c:"MapPhysicalMemory",
         0x29:"GetInfo", 0x07:"ExitProcess", 0x26:"Break", 0x21:"SendSyncRequest", 0x22:"SendSyncRequestWithUserBuffer"}

def decode(data):
    rows = [r for r in FMT.iter_unpack(data[:len(data)//FMT.size*FMT.size])
            if r[0] == 0x5254584e]
    if not rows or rows[0][1:4] != (0,0,2) or rows[0][7] != 8:
        raise ValueError("not a v8 trace")
    header = rows[0]
    print("header: version=%d sites=%s title=%016x slots=%d" %
          (header[7], header[8:13], header[13], header[14]))
    records = sorted(rows[1:], key=lambda r:r[1])
    counts = Counter()
    names = {}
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
        elif phase == 5:
            route = x[5] & 255
            fmt = (x[5] >> 8) & 255
            print(prefix, "IPC", f"handle={x[0]:#x} cmd={x[1]:#x} type={x[2]:#x}",
                  f"transport={x[3]:#x} service={x[4]:#x} format={fmt} route={route}",
                  f"site={x[6]:#x} caller={x[7]:#x}", f"service_candidate={names.get(x[0], 'unknown')}")
        elif phase == 6:
            name = x[2].to_bytes(8, "little").rstrip(b"\x00").decode("ascii", "replace")
            print(prefix, "FALLBACK", name, f"handle={x[0]:#x} fake={x[1]:#x} original={x[3]:#x}")
        elif phase == 7:
            print(prefix, "BREAK", f"reason={x[0]:#x} pointer={x[1]:#x} size={x[2]:#x}",
                  f"site={x[4]:#x} caller={x[5]:#x}")
        elif phase == 8:
            print(prefix, "BREAK HOOK SITES", x[0])
        elif phase == 9:
            print(prefix, "IPC SUMMARY", f"calls={x[0]} transport_errors={x[1]}",
                  f"CMIF_errors={x[2]} TIPC_candidates={x[3]}")
        elif phase == 10:
            print(prefix, "PANIC WORD", f"read_status={x[0]} value={x[1]:#010x}",
                  f"SDK={x[2]:#x} size={x[3]:#x} site_offset={x[4]:#x}",
                  f"caller_offset={x[5]:#x} frame={x[6]:#x} arg_size={x[7]}")
        elif phase == 11:
            print(prefix, "FRAME", f"depth={x[0]} fp={x[1]:#x} next={x[2]:#x}",
                  f"LR={x[3]:#x} SDK_offset={x[4]:#x} region={x[5]:#x} offset={x[7]:#x}")
        elif phase == 12:
            name = x[2].to_bytes(8, "little").rstrip(b"\x00").decode("ascii", "replace")
            names[x[1]] = name
            print(prefix, "ACQUISITION CANDIDATE", name, f"source={x[0]:#x} handle={x[1]:#x}")
        elif phase == 13:
            print(prefix, "CLOSE ATTEMPT", f"handle={x[0]:#x}", names.pop(x[0], "unknown"))
        elif phase in (14, 16):
            print(prefix, "FS ENTRY" if phase == 14 else "FS ARGS",
                  f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x} arg0={x[3]:#x} arg1={x[4]:#x} flags={x[5]:#x} type={x[6]} kind={x[7]}")
        elif phase == 15:
            print(prefix, "FS RESULT", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}",
                  f"transport={x[3]:#x} service={x[4]:#x} returned_candidate={x[5]:#x}",
                  f"kind={x[6]&255} route={(x[6]>>8)&255} returned_kind={(x[6]>>16)&255} type={x[7]}")
        elif phase == 17:
            print(prefix, "FS SUMMARY", f"calls={x[0]} errors={x[1]}")
        elif phase == 18:
            print(prefix, "SAVE OPEN RESULT", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}",
                  f"transport={x[3]:#x} service={x[4]:#x} space={x[5]:#x} application={x[6]:#x} route={x[7]}")
        elif phase == 19:
            print(prefix, "SAVE ATTRIBUTE", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}",
                  f"space={x[3]} type={x[4]} rank={x[5]} index={x[6]} application={x[7]:#x}")
        elif phase == 20:
            print(prefix, "ACCOUNT PROFILE", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}",
                  f"uid_state={['unavailable','zero','nonzero'][min(x[3],2)]} transport={x[4]:#x} result={x[5]:#x} route={x[6]} type={x[7]}")
        elif phase == 21:
            print(prefix, "POP CANDIDATE", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}",
                  f"kind2={x[3]} transport={x[4]:#x} result={x[5]:#x} service_kind={x[6]} type={x[7]}")
        elif phase == 22:
            print(prefix, "TEMP MOUNT", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}",
                  f"directory_ready={x[3]} slot_ready={x[4]} result={x[5]:#x} save_state={x[6]} domain={x[7]}")
        elif phase == 23:
            print(prefix, "APPLET ACQUISITION CANDIDATE", f"handle={x[0]:#x} cmd={x[1]} object={x[2]:#x}")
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
