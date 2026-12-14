from pathlib import Path
import sys
root = Path(sys.argv[1])
p = root / "standin/source/standin.c"
s = p.read_text()
def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

replace("// Binary trace v4:", "// Binary trace v5:")
replace("/nx2/standin-runtime-v4.bin", "/nx2/standin-runtime-v5.bin")
replace("const u64 header[8] = {4, trace_counts[0]", "const u64 header[8] = {5, trace_counts[0]")
replace("typedef struct { u64 command, type, format, name; } TraceIpc;",
r"""typedef struct {
    u64 command, type, format, name;
    u64 fs_kind, fs_object, fs_arg0, fs_arg1, fs_flags;
} TraceIpc;""")
replace("static TraceIpc traceIpcBefore(const u8* m, u64 size);",
        "static TraceIpc traceIpcBefore(const u8* m, u64 size, u32 h);")
replace("traceIpcBefore(tls(), 0x100)", "traceIpcBefore(tls(), 0x100, h)")
replace("traceIpcBefore(m, size)", "traceIpcBefore(m, size, h)")
replace("static TraceIpc traceIpcBefore(const u8* m, u64 size) {\n    TraceIpc b = {~0ull, ~0ull, 0, 0};",
r"""// Exact handle comparison prevents stale table collisions from being treated
// as a match. The root object id is a candidate from ConvertCurrentObjectToDomain.
static u64 trace_fs_handles[1024];
static u32 trace_fs_roots[1024];
static u64 trace_fs_count, trace_fs_errors;
static u32 traceFsKind(u32 h) {
    const u64 v = __atomic_load_n(&trace_fs_handles[h % 1024], __ATOMIC_ACQUIRE);
    return (u32)(v >> 32) == h ? (u32)v : 0;
}
static void traceFsMark(u32 h, u32 kind) {
    if (!h) return;
    __atomic_store_n(&trace_fs_roots[h % 1024], 0, __ATOMIC_RELAXED);
    __atomic_store_n(&trace_fs_handles[h % 1024], ((u64)h << 32) | kind, __ATOMIC_RELEASE);
}
static u64 traceFsWord(const u8* p) {
    return (u64)rd32(p) | ((u64)rd32(p + 4) << 32);
}
// No arbitrary IPC payloads, account UIDs, paths, or file data are captured.
static void traceFsInput(TraceIpc* b, const u8* m, const u8* q, u32 start, u32 end, u32 h) {
    if (!b->fs_kind || !q) return;
    const u32 aligned = (start + 15) & ~15u;
    if ((u64)(q - m) == aligned + 16 && end - aligned >= 16 &&
        (m[aligned] == 1 || m[aligned] == 2)) {
        b->fs_object = rd32(m + aligned + 4);
        b->fs_flags |= 1;
    }
    const u32 root = __atomic_load_n(&trace_fs_roots[h % 1024], __ATOMIC_RELAXED);
    if (b->fs_kind == 1 && (b->fs_flags & 1) && root && b->fs_object != root)
        b->fs_kind = 2;  // child domain object
    if (b->fs_kind != 1 || (b->type != 4 && b->type != 6)) return;
    const u64 avail = end - (u64)(q - m) - 16;
    const u8* a = q + 16;
    // Numeric fields only on known IFileSystemProxy commands.
    switch (b->command) {
    case 9: case 201: case 211:  // program id
        if (avail >= 8) { b->fs_arg0 = traceFsWord(a); b->fs_flags |= 2; }
        break;
    case 202:  // storage id and data id
        if (avail >= 16) { b->fs_arg0 = a[0]; b->fs_arg1 = traceFsWord(a+8); b->fs_flags |= 6; }
        break;
    case 51: case 52: case 53:  // save space and application id, not user id
        if (avail >= 16) { b->fs_arg0 = a[0]; b->fs_arg1 = traceFsWord(a+8); b->fs_flags |= 6; }
        break;
    case 205: case 212:  // program index
        if (avail >= 1) { b->fs_arg0 = a[0]; b->fs_flags |= 2; }
        break;
    case 213:  // content attributes and fs type, not path
        if (avail >= 8) { b->fs_arg0 = a[0]; b->fs_arg1 = rd32(a+4); b->fs_flags |= 6; }
        break;
    }
}
static int traceFsMount(u64 cmd) {
    return cmd == 0 || cmd == 2 || cmd == 7 || cmd == 8 || cmd == 9 ||
        (cmd >= 51 && cmd <= 53) || (cmd >= 200 && cmd <= 205) ||
        (cmd >= 210 && cmd <= 213);
}
static TraceIpc traceIpcBefore(const u8* m, u64 size, u32 h) {
    TraceIpc b = {.command=~0ull, .type=~0ull, .fs_object=~0ull,
                  .fs_arg0=~0ull, .fs_arg1=~0ull};""")
replace("    b.type = rd32(m) & 0xffff;",
        "    b.fs_kind = traceFsKind(h);\n    b.type = rd32(m) & 0xffff;")
replace("    return b;\n}\nstatic u64 trace_ipc_calls",
r"""    traceFsInput(&b, m, q, start, end, h);
    if (b.fs_kind == 1 && traceFsMount(b.command)) {
        const u64 row[8] = {h, b.command, b.fs_object, b.fs_arg0, b.fs_arg1,
                             b.fs_flags, b.type, b.fs_kind};
        traceEvent(0x21, 14, row);
    }
    return b;
}
static u64 trace_ipc_calls""")
replace("    u32 expected = h;",
r"""    u64 old = __atomic_load_n(&trace_fs_handles[h % 1024], __ATOMIC_ACQUIRE);
    if ((u32)(old >> 32) == h)
        (void)__atomic_compare_exchange_n(&trace_fs_handles[h % 1024], &old, 0,
                                          0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    u32 expected = h;""")
replace("    __atomic_store_n(&trace_handles[acquired % 512], acquired, __ATOMIC_RELAXED);",
r"""    __atomic_store_n(&trace_handles[acquired % 512], acquired, __ATOMIC_RELAXED);
    // fsp-srv from a candidate SM GetService request with one moved handle.
    if (b.name == 0x007672732d707366ull) traceFsMark(acquired, 1);""")
replace("static void traceIpcAfter(TraceIpc b, const u8* m, u64 size, u32 h,\n                          u32 n, u32 rc, u32 route, u64 tramp_return, u64 caller) {",
r"""static void traceFsAfter(TraceIpc b, const u8* m, u64 size, u32 h,
                         u32 n, u32 rc, u32 route, u64 result) {
    if (!b.fs_kind) return;
    u64 out = ~0ull, out_kind = 0;
    if (!rc && !result && m && size >= 8) {
        u32 start, end;
        if (traceRawData(m, size, &start, &end)) {
            const u8* q = traceCmif(m, start, end, 0x4f434653);
            // ConvertCurrentObjectToDomain returns the root object id.
            if (q && (b.type == 5 || b.type == 7) && b.command == 0 &&
                (u64)(q-m) + 20 <= end) {
                out = rd32(q+16); out_kind = 1;
                if (b.fs_kind == 1)
                    __atomic_store_n(&trace_fs_roots[h % 1024], (u32)out, __ATOMIC_RELAXED);
            } else if (q && (b.fs_flags & 1) && b.fs_kind == 1 &&
                       traceFsMount(b.command)) {
                const u32 aligned = (start+15)&~15u;
                // Mount methods have no scalar output in the known ABI.
                // The returned domain object is therefore a candidate.
                if ((u64)(q-m) == aligned+16 && rd32(m+aligned) == 1 &&
                    (u64)(q-m)+20 <= end) {
                    out = rd32(q+16); out_kind = 2;
                }
            }
        }
        if (size >= 16 && (rd32(m+4) >> 31)) {
            const u32 special = rd32(m+8), at = 12 + ((special&1)?8:0);
            if (((special>>1)&15)==0 && ((special>>5)&15)==1 && at+4<=size) {
                out = rd32(m+at); out_kind = 3;
                const int clone = (b.type == 5 || b.type == 7) &&
                    (b.command == 2 || b.command == 4);
                traceFsMark((u32)out, clone ? (u32)b.fs_kind : 2);
            }
        }
    }
    const u64 count = __atomic_add_fetch(&trace_fs_count, 1, __ATOMIC_RELAXED);
    const int error = rc || (result != ~0ull && result);
    if (error) __atomic_add_fetch(&trace_fs_errors, 1, __ATOMIC_RELAXED);
    // Root operations, failures, and object creation always get a record.
    // Successful child traffic is sampled to avoid flooding on RomFS reads.
    if (error || b.fs_kind == 1 || out_kind || count <= 64 || !(count & 127)) {
        const u64 row[8] = {h, b.command, b.fs_object, rc, result, out,
            b.fs_kind | ((u64)route << 8) | (out_kind << 16), b.type};
        traceEvent(n, 15, row);
        if (b.fs_kind == 1 && (b.fs_flags & 6)) {
            const u64 args[8] = {h,b.command,b.fs_object,b.fs_arg0,b.fs_arg1,
                                 b.fs_flags,b.type,b.fs_kind};
            traceEvent(n, 16, args);
        }
    }
    if (!(count & 127)) {
        const u64 row[8] = {count,__atomic_load_n(&trace_fs_errors,__ATOMIC_RELAXED),0,0,0,0,0,0};
        traceEvent(n,17,row);
    }
}
static void traceIpcAfter(TraceIpc b, const u8* m, u64 size, u32 h,
                          u32 n, u32 rc, u32 route, u64 tramp_return, u64 caller) {""")
replace("    traceAcquisition(b, m, size, h, n, result, rc);",
        "    traceAcquisition(b, m, size, h, n, result, rc);\n    traceFsAfter(b, m, size, h, n, rc, route, result);")
p.write_text(s)
