from pathlib import Path
import sys

root = Path(sys.argv[1])
p = root / "standin/source/standin.c"
s = p.read_text()
def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

replace("extern u32 standinTrampolines[];", "extern void standinEntry26(void);\nextern void traceRaw26(u64* r);\nextern u32 standinTrampolines[];")
replace("static u32 trace_counts[5];", "static u32 trace_counts[6];")
replace("0x16, 0x12, 0x17, 0x18, 0x01, 0x04, 0x2c, 0x29, 0x07};",
        "0x16, 0x12, 0x17, 0x18, 0x01, 0x04, 0x2c, 0x29, 0x07, 0x26};")
replace("standinEntry2c, standinEntry29, standinEntry07};",
        "standinEntry2c, standinEntry29, standinEntry07, standinEntry26};")
replace("while (which < 11 && numbers[which] != n) which++;", "while (which < 12 && numbers[which] != n) which++;")
replace("if (which == 11) continue;", "if (which == 12) continue;")
replace("static int traceDispatch(u64* r, u32 n);",
r"""static int traceDispatch(u64* r, u32 n, u64 tramp_return, u64 caller);
typedef struct { u64 command, type, format; } TraceIpc;
static TraceIpc traceIpcBefore(const u8* m, u64 size);
static void traceIpcAfter(TraceIpc before, const u8* m, u64 size, u32 h,
                          u32 n, u32 rc, u32 route, u64 tramp_return, u64 caller);
""")
replace("void standinSvc(u64* r, u32 n) {\n    if (traceDispatch(r, n)) return;",
        "void standinSvc(u64* r, u32 n, u64 tramp_return, u64 caller) {\n    if (traceDispatch(r, n, tramp_return, caller)) return;")
replace(r"""        u32 saved = 0;
        if (STOOD_HANDLE(h)) r[0] = standinAnswer(tls(), h);
        else if (savesTry(tls(), 0x100, h, 0, &saved)) r[0] = saved;
        else r[0] = sendReal(tls(), 0x100, h, 0);
        return;""",
r"""        const TraceIpc before = traceIpcBefore(tls(), 0x100);
        u32 saved = 0, route = 0;
        if (STOOD_HANDLE(h)) { route = 1; r[0] = standinAnswer(tls(), h); }
        else if (savesTry(tls(), 0x100, h, 0, &saved)) { route = 2; r[0] = saved; }
        else r[0] = sendReal(tls(), 0x100, h, 0);
        traceIpcAfter(before, tls(), 0x100, h, n, (u32)r[0], route, tramp_return, caller);
        return;""")
replace(r"""        u32 saved = 0;
        if (STOOD_HANDLE(h)) r[0] = standinAnswer(m, h);
        else if (r[1] >= 0x100 && savesTry(m, r[1], h, 1, &saved)) r[0] = saved;
        else r[0] = sendReal(m, r[1], h, 1);
        return;""",
r"""        const u64 size = r[1];
        const TraceIpc before = traceIpcBefore(m, size);
        u32 saved = 0, route = 0;
        if (STOOD_HANDLE(h)) { route = 1; r[0] = standinAnswer(m, h); }
        else if (size >= 0x100 && savesTry(m, size, h, 1, &saved)) { route = 2; r[0] = saved; }
        else r[0] = sendReal(m, size, h, 1);
        traceIpcAfter(before, m, size, h, n, (u32)r[0], route, tramp_return, caller);
        return;""")
# Record only the actual fallback decision and its service name, not arbitrary IPC payloads.
replace("static u32 sendReal(u8* m, u64 size, u32 h, int user_buffer) {",
        "static void traceFallback(u32 h, u32 mine, const char* name, int user_buffer);\nstatic u32 sendReal(u8* m, u64 size, u32 h, int user_buffer) {")
replace("    stoodSet(mine, 'n', index);\n    // SM's answer", "    stoodSet(mine, 'n', index);\n    traceFallback(h, mine, name, user_buffer);\n    // SM's answer")
replace("// Binary trace v2:", "// Binary trace v3:")
replace("/nx2/standin-runtime-v2.bin", "/nx2/standin-runtime-v3.bin")
replace("const u64 header[8] = {2, trace_counts[0]", "const u64 header[8] = {3, trace_counts[0]")
replace("        traceEvent(0, 2, header);", r"""        traceEvent(0, 2, header);
        const u64 extra[8] = {trace_counts[5], 0, 0, 0, 0, 0, 0, 0};
        traceEvent(0, 8, extra);""")
replace("static int traceDispatch(u64* r, u32 n) {", r"""
// Metadata only. Bound all inspection to the first 256 bytes, and require
// CMIF magic at the aligned raw-data start (or after a domain header).
// TIPC results are labelled separately as candidates.
static u64 traceSite(u64 ret) {
    const u64 base = (u64)(uintptr_t)standinTrampolines;
    if (ret < base + 8 || ret >= base + 16 * MAX_SITES || (ret - base - 8) % 16)
        return 0;
    return work.sites[(ret - base - 8) / 16];
}
static const u8* traceRawData(const u8* m, u64 size, u32* start, u32* end) {
    if (!m || size < 8) return 0;
    if (size > 0x100) size = 0x100;
    const u32 h0 = rd32(m), h1 = rd32(m + 4);
    u32 o = 8;
    if (h1 >> 31) {
        if (size < 12) return 0;
        const u32 special = rd32(m + 8);
        o += 4 + ((special & 1) ? 8 : 0) +
             4 * (((special >> 1) & 15) + ((special >> 5) & 15));
    }
    o += 8 * ((h0 >> 16) & 15) +
         12 * (((h0 >> 20) & 15) + ((h0 >> 24) & 15) + ((h0 >> 28) & 15));
    const u32 raw_size = 4 * (h1 & 0x3ff);
    if (o > size || raw_size > size - o || raw_size < 4) return 0;
    *start = o;
    *end = o + raw_size;
    return m + o;
}
static const u8* traceCmif(const u8* m, u32 start, u32 end, u32 magic) {
    const u32 aligned = (start + 15) & ~15u;
    for (u32 i = 0; i < 2; i++) {
        const u32 at = aligned + 16*i;
        if (at <= end && end - at >= 16 && rd32(m + at) == magic)
            return m + at;
    }
    return 0;
}
static TraceIpc traceIpcBefore(const u8* m, u64 size) {
    TraceIpc b = {~0ull, ~0ull, 0};
    if (!__atomic_load_n(&trace_ready, __ATOMIC_ACQUIRE) || !m || size < 8) return b;
    b.type = rd32(m) & 0xffff;
    u32 start, end;
    if (!traceRawData(m, size, &start, &end)) return b;
    const u8* q = traceCmif(m, start, end, 0x49434653);
    if (q) { b.command = rd32(q + 8); b.format = 1; }
    else if (b.type >= 16) { b.command = b.type - 16; b.format = 2; }
    return b;
}
static u64 trace_ipc_calls, trace_ipc_transport_errors, trace_ipc_cmif_errors, trace_ipc_tipc_errors;
static void traceIpcAfter(TraceIpc b, const u8* m, u64 size, u32 h,
                          u32 n, u32 rc, u32 route, u64 tramp_return, u64 caller) {
    if (!__atomic_load_n(&trace_ready, __ATOMIC_ACQUIRE)) return;
    u64 result = ~0ull, format = 0;
    u32 start, end;
    if (!rc && traceRawData(m, size, &start, &end)) {
        const u8* q = traceCmif(m, start, end, 0x4f434653);
        if (q) { result = rd32(q + 8); format = 1; }
        else if (b.format == 2) { result = rd32(m + start); format = 2; }
    }
    const u64 count = __atomic_add_fetch(&trace_ipc_calls, 1, __ATOMIC_RELAXED);
    const int error = result != ~0ull && result != 0;
    if (rc) __atomic_add_fetch(&trace_ipc_transport_errors, 1, __ATOMIC_RELAXED);
    if (error && format == 1) __atomic_add_fetch(&trace_ipc_cmif_errors, 1, __ATOMIC_RELAXED);
    if (error && format == 2) __atomic_add_fetch(&trace_ipc_tipc_errors, 1, __ATOMIC_RELAXED);
    // Record errors, fallback responses, and an initial / periodic sample.
    // route 0=real, 1=stand-in, 2=save redirection; format 0=unknown.
    if (rc || error || route == 1 || count <= 32 || !(count & 255)) {
        const u64 row[8] = {h, b.command, b.type, rc, result,
                             route | (format << 8) | (b.format << 16),
                             traceSite(tramp_return), caller};
        traceEvent(n, 5, row);
    }
    if (!(count & 255)) {
        const u64 row[8] = {count,
            __atomic_load_n(&trace_ipc_transport_errors, __ATOMIC_RELAXED),
            __atomic_load_n(&trace_ipc_cmif_errors, __ATOMIC_RELAXED),
            __atomic_load_n(&trace_ipc_tipc_errors, __ATOMIC_RELAXED), 0, 0, 0, 0};
        traceEvent(n, 9, row);
    }
}
static void traceFallback(u32 h, u32 mine, const char* name, int user_buffer) {
    if (!__atomic_load_n(&trace_ready, __ATOMIC_ACQUIRE)) return;
    u64 packed = 0;
    for (u32 k = 0; k < 8; k++) packed |= (u64)(u8)name[k] << (8*k);
    const u64 row[8] = {h, mine, packed, 0x1015, 0, 0, 0, 0};
    traceEvent(user_buffer ? 0x22 : 0x21, 6, row);
}
static int traceDispatch(u64* r, u32 n, u64 tramp_return, u64 caller) {""")
replace("    case 0x01: case 0x04: case 0x2c: case 0x29: case 0x07: break;",
r"""    case 0x26: {
        // Break is not necessarily fatal (debug notifications may return).
        // Log its arguments, not the potentially sensitive pointed-to data.
        const u64 row[8] = {r[0], r[1], r[2], r[3],
                             traceSite(tramp_return), caller, 0, 0};
        traceEvent(n, 7, row);
        traceRaw26(r);
        return 1;
    }
    case 0x01: case 0x04: case 0x2c: case 0x29: case 0x07: break;""")
replace('    probeHex("trace ExitProcess sites: ", trace_counts[4]);',
        '    probeHex("trace ExitProcess sites: ", trace_counts[4]);\n    probeHex("trace Break sites: ", trace_counts[5]);')
p.write_text(s)

p = root / "standin/source/hooks.s"
a = p.read_text()
for old, new in [
    ("    ENTRY standinEntry07, 0x07", "    ENTRY standinEntry07, 0x07\n    ENTRY standinEntry26, 0x26"),
    ("    bl standinSvc", "    ldr x2, [sp, #0x98]\n    ldr x3, [sp, #0x2c8]\n    bl standinSvc"),
    ("    TRACE_RAW traceRaw07, 0x07", "    TRACE_RAW traceRaw07, 0x07\n    TRACE_RAW traceRaw26, 0x26"),
]:
    assert a.count(old) == 1, old
    a = a.replace(old, new, 1)
p.write_text(a)
