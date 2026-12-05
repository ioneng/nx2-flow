from pathlib import Path
import sys

root = Path(sys.argv[1])
p = root / "standin/source/standin.c"
s = p.read_text()
def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

calls = [("01", "SetHeapSize"), ("04", "MapMemory"), ("2c", "MapPhysicalMemory"), ("29", "GetInfo"), ("07", "ExitProcess")]
replace("extern u32 standinTrampolines[];", "\n".join(
    f"extern void standinEntry{n}(void);\nextern void traceRaw{n}(u64* r);" for n, _ in calls
) + "\nextern u32 standinTrampolines[];")
replace("/// A patched system call: r holds x0-x7 in, and x0-x7 out.",
        "static int traceDispatch(u64* r, u32 n);\n/// A patched system call: r holds x0-x7 in, and x0-x7 out.")
replace("void standinSvc(u64* r, u32 n) {", "void standinSvc(u64* r, u32 n) {\n    if (traceDispatch(r, n)) return;")
replace("static int install(void) {", "static u32 trace_counts[5];\nstatic int install(void) {")
replace("0x21, 0x22, 0x16, 0x12, 0x17, 0x18};",
        "0x21, 0x22, 0x16, 0x12, 0x17, 0x18, " + ", ".join("0x"+n for n,_ in calls) + "};")
replace("standinEntry12, standinEntry17, standinEntry18};",
        "standinEntry12, standinEntry17, standinEntry18, " + ", ".join("standinEntry"+n for n,_ in calls) + "};")
replace("    const u64 tramp = (u64)(uintptr_t)standinTrampolines;\n",
r"""    const u64 tramp = (u64)(uintptr_t)standinTrampolines;
    // Preserve every original service hook. Only add trace sites in the
    // remaining slots, and only where the existing trampoline can reach.
    for (u64 k = 0; k < words && found < MAX_SITES; k++) {
        const u32 word = code[k];
        if ((word & 0xFFE0001Fu) != 0xD4000001u) continue;
        const u32 n = (word >> 5) & 0xFFFF;
        u32 which = 6;
        while (which < 11 && numbers[which] != n) which++;
        if (which == 11) continue;
        const u64 site = info.addr + k * 4, t = tramp + 16 * found;
        if (!branchFits(site, t) || !branchFits(t + 12, site + 4) ||
            !branchFits(t + 4, (u64)(uintptr_t)entries[which])) continue;
        work.sites[found] = site;
        work.numbers[found++] = which;
        trace_counts[which - 6]++;
    }
""")
helper = r'''
// Binary trace v1. Each little-endian 96-byte record has:
// u32 magic ('NXTR'), sequence, svc, phase (0 entry, 1 return, 2 header),
// u64 TLS address, u32 dropped, u32 reserved, u64 x0..x7.
// Trace is bounded, non-blocking between callers, and flushed per record.
static Service trace_file;
static u32 trace_ready, trace_lock, trace_seq, trace_dropped, trace_info_calls;
static u64 trace_offset;
static void traceEvent(u32 n, u32 phase, const u64* r) {
    if (!__atomic_load_n(&trace_ready, __ATOMIC_ACQUIRE)) return;
    if (__atomic_exchange_n(&trace_lock, 1, __ATOMIC_ACQUIRE)) {
        __atomic_add_fetch(&trace_dropped, 1, __ATOMIC_RELAXED);
        return;
    }
    if (trace_seq >= 256) goto done;
    struct {
        u32 magic, seq, svc, phase;
        u64 thread;
        u32 dropped, reserved;
        u64 regs[8];
    } rec = {0x5254584e, trace_seq++, n, phase, (u64)(uintptr_t)tls(),
             __atomic_load_n(&trace_dropped, __ATOMIC_RELAXED), 0, {0}};
    _Static_assert(sizeof(rec) == 96, "trace record layout");
    for (u32 i = 0; i < 8; ++i) rec.regs[i] = r[i];
    // Preserve the game's IPC command buffer around our own FS request.
    u8 saved_tls[0x100];
    for (u32 i = 0; i < sizeof saved_tls; i++) saved_tls[i] = tls()[i];
    const struct { u32 option, pad; s64 offset; u64 size; } write =
        {FsWriteOption_Flush, 0, (s64)trace_offset, sizeof rec};
    Result rc = serviceDispatchIn(&trace_file, 1, write,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In | SfBufferAttr_HipcMapTransferAllowsNonSecure},
        .buffers = {{&rec, sizeof rec}});
    for (u32 i = 0; i < sizeof saved_tls; i++) tls()[i] = saved_tls[i];
    if (R_SUCCEEDED(rc)) trace_offset += sizeof rec;
    else __atomic_store_n(&trace_ready, 0, __ATOMIC_RELEASE);
done:
    __atomic_store_n(&trace_lock, 0, __ATOMIC_RELEASE);
}

static Result traceOpen(void) {
    static const char path[0x301] = "/nx2/standin-runtime.bin";
    const struct { u32 option; u64 size; } make = {0, 0};
    serviceDispatch(&diag_sd, 1, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
        .buffers = {{path, sizeof path}});
    Result rc = serviceDispatchIn(&diag_sd, 0, make,
        .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{path, sizeof path}});
    if (R_FAILED(rc)) return rc;
    const u32 mode = FsOpenMode_Write | FsOpenMode_Append;
    rc = serviceDispatchIn(&diag_sd, 8, mode,
        .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{path, sizeof path}},
        .out_num_objects = 1, .out_objects = &trace_file);
    if (R_SUCCEEDED(rc)) {
        const u64 header[8] = {1, trace_counts[0], trace_counts[1], trace_counts[2],
            trace_counts[3], trace_counts[4], standinSaves.title, 256};
        __atomic_store_n(&trace_ready, 1, __ATOMIC_RELEASE);
        traceEvent(0, 2, header);
    }
    return rc;
}

static int traceDispatch(u64* r, u32 n) {
    switch (n) {
    case 0x01: case 0x04: case 0x2c: case 0x29: case 0x07: break;
    default: return 0;
    }
    // GetInfo can dominate startup: limit it to the first 24 calls.
    const int record = n != 0x29 || __atomic_fetch_add(&trace_info_calls, 1, __ATOMIC_RELAXED) < 24;
    if (record) traceEvent(n, 0, r);
    switch (n) {
    case 0x01: traceRaw01(r); break;
    case 0x04: traceRaw04(r); break;
    case 0x2c: traceRaw2c(r); break;
    case 0x29: traceRaw29(r); break;
    case 0x07: traceRaw07(r); break;
    }
    if (record) traceEvent(n, 1, r);
    return 1;
}
'''
replace("/// rtld runs this (DT_INIT) after it relocated the game's modules, before the", helper + "\n/// rtld runs this (DT_INIT) after it relocated the game's modules, before the")
replace('    memoryProbeSnapshot("stage 3: savesOpen returned");\n    if (R_SUCCEEDED(probe_rc)) {',
r'''    memoryProbeSnapshot("stage 3: savesOpen returned");
    probeHex("trace SetHeapSize sites: ", trace_counts[0]);
    probeHex("trace MapMemory sites: ", trace_counts[1]);
    probeHex("trace MapPhysicalMemory sites: ", trace_counts[2]);
    probeHex("trace GetInfo sites: ", trace_counts[3]);
    probeHex("trace ExitProcess sites: ", trace_counts[4]);
    if (R_SUCCEEDED(probe_rc)) {
        if (patched) probeHex("trace file open: ", traceOpen());''')
p.write_text(s)

p = root / "standin/source/hooks.s"
a = p.read_text()
marker = "    ENTRY standinEntry22, 0x22"
assert a.count(marker) == 1
a = a.replace(marker, marker + "\n" + "\n".join(f"    ENTRY standinEntry{n}, 0x{n}" for n,_ in calls))
# Keep the original flags across C instrumentation as well.
assert a.count("    mov x0, sp\n") == 1
a = a.replace("    mov x0, sp\n", "    mrs x9, nzcv\n    str x9, [sp, #0x240]\n    mov x0, sp\n")
assert a.count("    ldp q0, q1, [sp, #0xa0]\n") == 1
a = a.replace("    ldp q0, q1, [sp, #0xa0]\n", "    ldr x9, [sp, #0x240]\n    msr nzcv, x9\n    ldp q0, q1, [sp, #0xa0]\n")
# Use actual kernel register ABI, not C wrappers which would rearrange x0/x1.
# The game's x0..x7 inputs/outputs are copied exactly.
raw = r'''
.macro TRACE_RAW name, number
.global \name
.hidden \name
.type \name, %function
\name:
    stp x19, x30, [sp, #-16]!
    mov x19, x0
    ldp x0, x1, [x19, #0x00]
    ldp x2, x3, [x19, #0x10]
    ldp x4, x5, [x19, #0x20]
    ldp x6, x7, [x19, #0x30]
    svc #\number
    stp x0, x1, [x19, #0x00]
    stp x2, x3, [x19, #0x10]
    stp x4, x5, [x19, #0x20]
    stp x6, x7, [x19, #0x30]
    ldp x19, x30, [sp], #16
    ret
.endm
'''
marker = '// The trampolines, written at start:'
assert a.count(marker) == 1
a = a.replace(marker, raw + "\n" + "\n".join(f"    TRACE_RAW traceRaw{n}, 0x{n}" for n,_ in calls) + "\n\n" + marker)
p.write_text(a)
