from pathlib import Path
import sys

root = Path(sys.argv[1])
p = root / "standin/source/standin.c"
s = p.read_text()

def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

replace("// Binary trace v5:", "// Binary trace v6:")
replace("/nx2/standin-runtime-v5.bin", "/nx2/standin-runtime-v6.bin")
replace("const u64 header[8] = {5, trace_counts[0]", "const u64 header[8] = {6, trace_counts[0]}")
# Do not wait on the SD writer for routine samples. Give panic records and
# errors more bounded retries, while keeping the original syscall semantics.
replace("    const int critical = phase != 4;\n    u32 tries = 0;",
r"""    const int fs_error = phase == 15 && (r[3] || (r[4] != ~0ull && r[4]));
    const int ipc_error = phase == 5 && (r[3] || (r[4] != ~0ull && r[4]));
    const int panic = phase == 7 || phase == 10 || phase == 11;
    const int critical = panic || fs_error || ipc_error || phase == 14 ||
                         phase == 18 || phase == 2 || phase == 8 ||
                         phase == 12 || phase == 6 || n == 0x07 ||
                         (phase == 3 && r[4]) || phase == 16;
    const u32 limit = panic ? 128 : 32;
    u32 tries = 0;""")
replace("        if (!critical || ++tries >= 32) {",
        "        if (!critical || ++tries >= limit) {")
# Use root ID on each clone, rather than resetting to unknown. Only treat
# domain objects as proxy root when the known root matches.
replace("static void traceFsMark(u32 h, u32 kind) {",
        "static void traceFsMarkRoot(u32 h, u32 kind, u32 root) {")
replace("    __atomic_store_n(&trace_fs_roots[h % 1024], 0, __ATOMIC_RELAXED);",
        "    __atomic_store_n(&trace_fs_roots[h % 1024], root, __ATOMIC_RELAXED);")
replace("static u64 traceFsWord(const u8* p) {",
r"""static void traceFsMark(u32 h, u32 kind) {
    traceFsMarkRoot(h, kind, 0);
}
static u64 traceFsWord(const u8* p) {""")
replace("    if (b->fs_kind == 1 && (b->fs_flags & 1) && root && b->fs_object != root)\n        b->fs_kind = 2;  // child domain object",
r"""    if (b->fs_kind == 1 && (b->fs_flags & 1)) {
        if (!root) b->fs_kind = 3;  // unknown domain identity, not proxy
        else if (b->fs_object != root) b->fs_kind = 2;
    }""")
replace("    if (b.fs_kind == 1 && traceFsMount(b.command)) {",
        "    if (b.fs_kind == 1 && (b.type == 4 || b.type == 6) && traceFsMount(b.command)) {")
replace("                traceFsMark((u32)out, clone ? (u32)b.fs_kind : 2);",
r"""                const u32 inherited = clone && b.fs_kind == 1 ?
                    __atomic_load_n(&trace_fs_roots[h % 1024], __ATOMIC_RELAXED) : 0;
                traceFsMarkRoot((u32)out, clone ? (u32)b.fs_kind : 2, inherited);""")
# Capture an independent save result even if the generic journal is busy.
# This remains a synchronous bounded write, not a change to the save route.
replace("    // Root operations, failures, and object creation always get a record.\n    // Successful child traffic is sampled to avoid flooding on RomFS reads.\n    if (error || b.fs_kind == 1 || out_kind || count <= 64 || !(count & 127)) {",
r"""    const int save = b.fs_kind == 1 && (b.type == 4 || b.type == 6) &&
                     b.command >= 51 && b.command <= 53;
    const int mount = b.fs_kind == 1 && (b.type == 4 || b.type == 6) &&
                      traceFsMount(b.command);
    if (save) {
        const u64 row[8] = {h, b.command, b.fs_object, rc, result,
                             b.fs_arg0, b.fs_arg1, route};
        traceEvent(n, 18, row);
    }
    // Never log every successful child read, including unknown-root clones.
    // Record all errors, all mounts, control replies and object creation.
    if (error || mount || out_kind ||
        (b.fs_kind == 1 && (b.type == 5 || b.type == 7)) ||
        count <= 16 || !(count & 1023)) {""")
replace("    if (!(count & 127)) {\n        const u64 row[8] = {count,__atomic_load_n(&trace_fs_errors",
        "    if (!(count & 1023)) {\n        const u64 row[8] = {count,__atomic_load_n(&trace_fs_errors")
replace("    if (rc || error || route == 1 || count <= 32 || !(count & 255)) {",
        "    if (rc || error || route == 1 || count <= 32 || (!(count & 1023) && b.fs_kind != 2 && b.fs_kind != 3)) {")
replace("    if (!(count & 255)) {\n        const u64 row[8] = {count,",
        "    if (!(count & 1023)) {\n        const u64 row[8] = {count,")
# Allow parsing a CMIF header in a long raw section without reading beyond the
# inspected prefix; all argument/handle reads still use explicit bounds.
replace("    if (o > size || raw_size > size - o || raw_size < 4) return 0;\n    *start = o;\n    *end = o + raw_size;",
r"""    if (o > size || size - o < 4 || raw_size < 4) return 0;
    *start = o;
    *end = o + (raw_size > size - o ? (u32)(size - o) : raw_size);""")
p.write_text(s)
