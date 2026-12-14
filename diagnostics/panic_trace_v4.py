from pathlib import Path
import sys

root = Path(sys.argv[1])
p = root / "standin/source/standin.c"
s = p.read_text()

def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

replace("// Binary trace v3:", "// Binary trace v4:")
replace("/nx2/standin-runtime-v3.bin", "/nx2/standin-runtime-v4.bin")
replace("const u64 header[8] = {3, trace_counts[0]", "const u64 header[8] = {4, trace_counts[0]")
replace("static int traceDispatch(u64* r, u32 n, u64 tramp_return, u64 caller);",
        "static int traceDispatch(u64* r, u32 n, u64 tramp_return, u64 caller, u64 fp);")
replace("void standinSvc(u64* r, u32 n, u64 tramp_return, u64 caller) {\n    if (traceDispatch(r, n, tramp_return, caller)) return;",
        "void standinSvc(u64* r, u32 n, u64 tramp_return, u64 caller, u64 fp) {\n    if (traceDispatch(r, n, tramp_return, caller, fp)) return;")

# Remember plausible service-manager acquisitions for offline correlation.
# These are explicitly candidates: cmd 1 is also used by other interfaces.
replace("typedef struct { u64 command, type, format; } TraceIpc;",
        "typedef struct { u64 command, type, format, name; } TraceIpc;\nstatic void traceClosed(u32 handle);")
replace("    case 0x16:\n        if (SAVE_HANDLE(r[0]))", "    case 0x16:\n        traceClosed((u32)r[0]);\n        if (SAVE_HANDLE(r[0]))")
replace("static TraceIpc traceIpcBefore(const u8* m, u64 size) {\n    TraceIpc b = {~0ull, ~0ull, 0};",
r"""static u64 traceName(const u8* p) {
    u64 name = 0;
    u32 n = 0;
    for (u32 i = 0; i < 8; i++) {
        const u8 c = p[i];
        if (!c) {
            for (u32 j = i; j < 8; j++) if (p[j]) return 0;
            break;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == ':' || c == '_' || c == '-')) return 0;
        name |= (u64)c << (8*i);
        n++;
    }
    return n >= 2 && p[0] >= 'a' && p[0] <= 'z' ? name : 0;
}
static TraceIpc traceIpcBefore(const u8* m, u64 size) {
    TraceIpc b = {~0ull, ~0ull, 0, 0};""")
replace("    if (q) { b.command = rd32(q + 8); b.format = 1; }\n    else if (b.type >= 16) { b.command = b.type - 16; b.format = 2; }",
r"""    if (q) {
        b.command = rd32(q + 8); b.format = 1;
        if ((b.type == 4 || b.type == 6) && b.command == 1 &&
            (u64)(q - m) + 24 <= end) b.name = traceName(q + 16);
    } else if (b.type >= 16) {
        b.command = b.type - 16; b.format = 2;
        if (b.type == 17 && end - start >= 8) b.name = traceName(m + start);
    }""")
replace("static u64 trace_ipc_calls, trace_ipc_transport_errors, trace_ipc_cmif_errors, trace_ipc_tipc_errors;",
r"""static u64 trace_ipc_calls, trace_ipc_transport_errors, trace_ipc_cmif_errors, trace_ipc_tipc_errors;
// A bounded collision-tolerant handle set; names live in journal records.
static u32 trace_handles[512];
static void traceClosed(u32 h) {
    if (!h || !__atomic_load_n(&trace_ready, __ATOMIC_ACQUIRE)) return;
    u32 expected = h;
    if (__atomic_compare_exchange_n(&trace_handles[h % 512], &expected, 0,
                                     0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        const u64 row[8] = {h, 0, 0, 0, 0, 0, 0, 0};
        traceEvent(0x16, 13, row);  // close attempt, not proof of success
    }
}
static void traceAcquisition(TraceIpc b, const u8* m, u64 size, u32 h,
                             u32 n, u64 result, u32 rc) {
    if (!b.name || rc || result || !m || size < 16 || !(rd32(m+4) >> 31)) return;
    const u32 special = rd32(m+8);
    const u32 copies = (special >> 1) & 15, moves = (special >> 5) & 15;
    const u32 at = 12 + ((special & 1) ? 8 : 0);
    if (copies || moves != 1 || at + 4 > size) return;
    const u32 acquired = rd32(m + at);
    if (!acquired) return;
    __atomic_store_n(&trace_handles[acquired % 512], acquired, __ATOMIC_RELAXED);
    const u64 row[8] = {h, acquired, b.name, b.command, b.type, b.format, 0, 0};
    traceEvent(n, 12, row);
}""")
replace("    const u64 count = __atomic_add_fetch(&trace_ipc_calls, 1, __ATOMIC_RELAXED);",
        "    traceAcquisition(b, m, size, h, n, result, rc);\n    const u64 count = __atomic_add_fetch(&trace_ipc_calls, 1, __ATOMIC_RELAXED);")

# Snapshot only the reported four-byte panic word, not arbitrary memory.
# QueryMemory is a best-effort permission check, not a guarantee against races.
replace("static int traceDispatch(u64* r, u32 n, u64 tramp_return, u64 caller) {",
r"""static int traceRegion(u64 at, u64 size, u32 perm, MemoryInfo* info) {
    u32 page = 0;
    if (!at || !size || at > ~0ull - (size - 1) ||
        R_FAILED(svcQueryMemory(info, &page, at)) ||
        (info->perm & perm) != perm || at < info->addr ||
        size > info->size || at - info->addr > info->size - size)
        return 0;
    return 1;
}
static u64 traceRelative(u64 address, u64 base, u64 size) {
    return size && address >= base && address - base < size ? address - base : ~0ull;
}
static void tracePanic(const u64* r, u64 tramp_return, u64 caller, u64 fp) {
    if (!__atomic_load_n(&trace_ready, __ATOMIC_ACQUIRE)) return;
    // Record the original Break before attempting any additional reads.
    const u64 site = traceSite(tramp_return);
    const u64 entry[8] = {r[0], r[1], r[2], r[3], site, caller, 0, 0};
    traceEvent(0x26, 7, entry);
    if ((u32)r[0] != 0) return;  // only BreakReason_Panic
    MemoryInfo region = {0}, sdk = {0};
    u64 status = 0, word = 0;
    if (r[2] == 4) {
        status = 2;
        if (traceRegion(r[1], 4, 1, &region)) {
            word = rd32((const volatile u8*)(uintptr_t)r[1]);
            status = 1;
        }
    }
    if (!traceRegion(site, 4, 5, &sdk)) sdk.addr = sdk.size = 0;
    const u64 row[8] = {status, word, sdk.addr, sdk.size,
                         traceRelative(site, sdk.addr, sdk.size),
                         traceRelative(caller, sdk.addr, sdk.size), fp, r[2]};
    traceEvent(0x26, 10, row);

    // Walk the original AArch64 frame chain, never scan arbitrary stack bytes.
    // Stay in the first readable region, advance monotonically, and cap at 12.
    MemoryInfo stack = {0};
    if ((fp & 15) || !traceRegion(fp, 16, 1, &stack)) return;
    const u64 stack_base = stack.addr, stack_size = stack.size;
    for (u32 depth = 0; depth < 12; depth++) {
        if ((fp & 15) || fp < stack_base || stack_size < 16 ||
            fp - stack_base > stack_size - 16 ||
            !traceRegion(fp, 16, 1, &region)) break;
        const volatile u64* frame = (const volatile u64*)(uintptr_t)fp;
        const u64 next = frame[0], lr = frame[1];
        MemoryInfo executable = {0};
        if ((lr & 3) || !traceRegion(lr, 4, 5, &executable)) break;
        const u64 record[8] = {depth, fp, next, lr,
            traceRelative(lr, sdk.addr, sdk.size), executable.addr,
            executable.size, lr - executable.addr};
        traceEvent(0x26, 11, record);
        if (next <= fp || next - fp > (1ull << 20)) break;
        fp = next;
    }
}
static int traceDispatch(u64* r, u32 n, u64 tramp_return, u64 caller, u64 fp) {""")
replace(r"""        // Break is not necessarily fatal (debug notifications may return).
        // Log its arguments, not the potentially sensitive pointed-to data.
        const u64 row[8] = {r[0], r[1], r[2], r[3],
                             traceSite(tramp_return), caller, 0, 0};
        traceEvent(n, 7, row);""",
        "        tracePanic(r, tramp_return, caller, fp);")
p.write_text(s)

p = root / "standin/source/hooks.s"
a = p.read_text()
old = "    ldr x3, [sp, #0x2c8]\n    bl standinSvc"
assert a.count(old) == 1
a = a.replace(old, "    ldr x3, [sp, #0x2c8]\n    ldr x4, [sp, #0x2c0]\n    bl standinSvc")
p.write_text(a)
