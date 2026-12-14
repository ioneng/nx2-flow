from pathlib import Path
import sys

p = Path(sys.argv[1]) / "standin/source/standin.c"
s = p.read_text()

def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

replace("// Binary trace v7:", "// Binary trace v8:")
replace("/nx2/standin-runtime-v7.bin", "/nx2/standin-runtime-v8.bin")
replace("const u64 header[8] = {7, trace_counts[0]", "const u64 header[8] = {8, trace_counts[0]")
replace("    const int panic = phase == 7 || phase == 10 || phase == 11;",
        "    const int panic = phase == 7 || phase == 10 || phase == 11;\n    const int targeted = phase >= 19 && phase <= 23;")
replace("    const int critical = panic || fs_error || ipc_error || phase == 14 ||",
        "    const int critical = panic || targeted || fs_error || ipc_error || phase == 14 ||")
replace("    const u32 limit = panic ? 128 : 32;",
        "    const u32 limit = (panic || targeted || phase == 18) ? 128 : 32;")
replace("    u64 fs_kind, fs_object, fs_arg0, fs_arg1, fs_flags;",
        "    u64 fs_kind, fs_object, fs_arg0, fs_arg1, fs_flags;\n    u64 user_kind, user_object, uid_state, pop_candidate;")
replace("static u64 traceName(const u8* p) {",
r"""static u64 traceName(const u8* p) {
    // The only mixed-case service name needed by this diagnostic.
    const char applet[] = "appletOE";
    u32 same = 1;
    for (u32 i = 0; i < 8; i++) if (p[i] != (u8)applet[i]) same = 0;
    if (same) return 0x454f74656c707061ull;""")
replace("static u64 trace_fs_handles[1024];",
r"""static u64 trace_fs_handles[1024];
// Candidate service identities, keyed by the complete handle. No user IDs.
static u64 trace_user_handles[128];
static u32 traceUserKind(u32 h) {
    const u64 v = __atomic_load_n(&trace_user_handles[h % 128], __ATOMIC_ACQUIRE);
    return (u32)(v >> 32) == h ? (u32)v : 0;
}
static void traceUserMark(u32 h, u32 kind) {
    if (h && kind) __atomic_store_n(&trace_user_handles[h % 128],
                                    ((u64)h << 32) | kind, __ATOMIC_RELEASE);
}
static void traceUserInput(TraceIpc* b, const u8* m, const u8* q,
                           u32 start, u32 end, u32 h) {
    if (!q || (b->type != 4 && b->type != 6)) return;
    const u32 aligned = (start + 15) & ~15u;
    b->user_kind = traceUserKind(h);
    b->user_object = ~0ull;
    if ((u64)(q-m) == aligned + 16 && m[aligned] == 1)
        b->user_object = rd32(m+aligned+4);
    const u64 avail = end - (u64)(q-m) - 16;
    // Record only zero/nonzero for an acc:u0 GetProfile argument.
    if (b->user_kind == 1 && b->command == 5 && avail >= 16) {
        const u8* a = q+16;
        u32 nonzero = 0;
        for (u32 i=0; i<16; i++) nonzero |= a[i];
        b->uid_state = nonzero ? 2 : 1;
    }
    // A bare CMIF cmd 1 with kind 2 can be PopLaunchParameter.
    // It is a candidate, not proof of applet service identity.
    if (!b->fs_kind && b->user_kind != 1 && b->command == 1 &&
        avail >= 4 && !(rd32(m)>>16) && !(rd32(m+4)>>31) &&
        rd32(q+16) == 2) {
        b->pop_candidate = 1;
    }
}""")
replace("    traceFsInput(&b, m, q, start, end, h);",
        "    traceFsInput(&b, m, q, start, end, h);\n    traceUserInput(&b, m, q, start, end, h);")
replace("    u32 expected = h;",
r"""    u64 user_old = __atomic_load_n(&trace_user_handles[h % 128], __ATOMIC_ACQUIRE);
    if ((u32)(user_old >> 32) == h)
        (void)__atomic_compare_exchange_n(&trace_user_handles[h % 128], &user_old, 0,
                                          0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    u32 expected = h;""")
replace("    if (b.name == 0x007672732d707366ull) traceFsMark(acquired, 1);",
r"""    if (b.name == 0x007672732d707366ull) traceFsMark(acquired, 1);
    if (b.name == 0x000030753a636361ull) traceUserMark(acquired, 1);
    if (b.name == 0x454f74656c707061ull) traceUserMark(acquired, 2);""")
replace("    traceFsAfter(b, m, size, h, n, rc, route, result);",
r"""    traceFsAfter(b, m, size, h, n, rc, route, result);
    if (b.user_kind == 1 && b.command == 5 && (b.type == 4 || b.type == 6)) {
        const u64 row[8] = {h,b.command,b.user_object,b.uid_state,rc,result,route,b.type};
        traceEvent(n,20,row);
    }
    if (b.pop_candidate || (b.command == 1 && result == 0x480)) {
        const u64 row[8] = {h,b.command,b.user_object,b.pop_candidate,
                             rc,result,b.user_kind,b.type};
        traceEvent(n,21,row);
    }
    // For applet service identification, observe successful proxy and
    // application-functions acquisition on known appletOE sessions.
    if (b.user_kind == 2 && (b.command == 0 || b.command == 10 || b.command == 20)
        && !rc && !result) {
        const u64 row[8] = {h,b.command,b.user_object,0,rc,result,b.user_kind,b.type};
        traceEvent(n,23,row);
    }""")
# A dedicated record from the temporary mount implementation, independent of
# generic filesystem handle classification. No paths or account IDs recorded.
replace("/// A request the SDK sends, looked at for the saves.",
        "static void traceEvent(u32 n, u32 phase, const u64* r);\n/// A request the SDK sends, looked at for the saves.")
old = "        if (slot < 0) saveAnswerPlain(m, SAVE_NONE, 0);\n        else saveAnswerPlain(m, 0, 0x50000000u | (u32)slot);\n        *out = 0;\n        return 1;"
new = """        if (slot < 0) saveAnswerPlain(m, SAVE_NONE, 0);
        else saveAnswerPlain(m, 0, 0x50000000u | (u32)slot);
        if (temporary) {
            const u64 row[8] = {h,cmd,0,user >= 0,slot >= 0,slot < 0 ? SAVE_NONE : 0,save_state,0};
            traceEvent(user_buffer ? 0x22 : 0x21,22,row);
        }
        *out = 0;
        return 1;"""
replace(old,new)
old = "    if (slot < 0) saveAnswerDomain(m, SAVE_NONE, 0, 0, 0);\n    else saveAnswerDomain(m, 0, 0, 0, 0x4E580000u | (u32)slot);\n    *out = 0;\n    return 1;"
new = """    if (slot < 0) saveAnswerDomain(m, SAVE_NONE, 0, 0, 0);
    else saveAnswerDomain(m, 0, 0, 0, 0x4E580000u | (u32)slot);
    if (temporary) {
        const u64 row[8] = {h,cmd,object,user >= 0,slot >= 0,slot < 0 ? SAVE_NONE : 0,save_state,1};
        traceEvent(user_buffer ? 0x22 : 0x21,22,row);
    }
    *out = 0;
    return 1;"""
replace(old,new)
p.write_text(s)
