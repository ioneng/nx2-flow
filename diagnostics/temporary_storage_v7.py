from pathlib import Path
import sys

p = Path(sys.argv[1]) / "standin/source/standin.c"
s = p.read_text()
def replace(old, new):
    global s
    assert s.count(old) == 1, repr(old)
    s = s.replace(old, new, 1)

replace("// Binary trace v6:", "// Binary trace v7:")
replace("/nx2/standin-runtime-v6.bin", "/nx2/standin-runtime-v7.bin")
replace("const u64 header[8] = {6, trace_counts[0]", "const u64 header[8] = {7, trace_counts[0]")
# Keep all eight existing account slots and reserve an independent slot.
replace("#define SAVE_USERS 8", "#define SAVE_ACCOUNT_USERS 8\n#define SAVE_TEMP_USER SAVE_ACCOUNT_USERS\n#define SAVE_USERS (SAVE_ACCOUNT_USERS + 1)")
replace("save_user_count < SAVE_USERS", "save_user_count < SAVE_ACCOUNT_USERS")
replace("static int saveSlot(u8 kind, u8 user, Handle real) {",
r"""// The temporary filesystem has its own prefix and never borrows a user's
// account slot. Keep it between launches for this experiment; no deletion.
static int saveTemporaryUser(void) {
    const u32 at = SAVE_TEMP_USER;
    saveTake();
    if (!save_users[at].ready) {
        char* p = save_users[at].prefix;
        u32 n = 0;
        for (; n < sizeof standinSaves.dir - 1 && standinSaves.dir[n]; n++)
            p[n] = standinSaves.dir[n];
        if (!n || standinSaves.dir[n]) { saveGive(); return -1; }
        const char suffix[] = "/temporary";
        for (u32 k = 0; k < sizeof suffix; k++) p[n+k] = suffix[k];
        const Result rc = saveMkdir(p);
        if (R_FAILED(rc) && rc != 0x402) { saveGive(); return -1; }
        save_users[at].ready = 1;
    }
    saveGive();
    return at;
}
static int saveSlot(u8 kind, u8 user, Handle real) {""")
replace("static u32 saveSend(u8* m, u64 size, Handle to, int user_buffer) {",
r"""// Narrow experimental match: OOT, current/own application, temporary
// space and type, no account UID, no system save id, no rank or index.
static int saveTemporaryAsked(const u8* raw) {
    const u8* attr = raw + 8;
    const u64 program = rd64(attr);
    return standinSaves.title == 0x0400486024dec000ull &&
           raw[0] == 3 && attr[0x20] == 4 &&
           (!program || program == standinSaves.title) &&
           !rd64(attr+8) && !rd64(attr+16) && !rd64(attr+24) &&
           !attr[0x21] && !attr[0x22] && !attr[0x23];
}
// Validate temporary filesystem paths before reusing the existing prefix
// rewriting. Refuse unknown operations, missing path descriptors and paths
// that could leave the temporary directory. Existing account routing unchanged.
static int saveTempPathsAllowed(const HipcParsedRequest* req, u32 cmd) {
    u32 expected;
    switch (cmd) {
    case 0: case 1: case 2: case 3: case 4: case 7: case 8: case 9:
    case 11: case 12: case 13: case 14: expected = 1; break;
    case 5: case 6: expected = 2; break;
    case 10: case 16: expected = 0; break;
    default: return 0;
    }
    if (req->meta.num_send_statics != expected) return 0;
    for (u32 k = 0; k < expected; k++) {
        const HipcStaticDescriptor* desc = &req->data.send_statics[k];
        const char* path = hipcGetStaticAddress(desc);
        const u64 size = hipcGetStaticSize(desc);
        if (!path || size < 2 || path[0] != '/') return 0;
        u64 i = 1, start = 1;
        for (; i < size && i < 0x301; i++) {
            const char c = path[i];
            if (c == ':' || c == '\\') return 0;
            if (!c || c == '/') {
                if (i-start == 2 && path[start] == '.' && path[start+1] == '.')
                    return 0;
                if (i-start == 1 && path[start] == '.') return 0;
                if (c == '/' && i == start) return 0;
                if (!c) break;
                start = i+1;
            }
        }
        if (i >= size || i >= 0x301 || path[i]) return 0;
        // Do not delete or rename the temporary directory itself.
        if (i == 1 && (cmd == 1 || cmd == 3 || cmd == 4 || cmd == 5 || cmd == 6))
            return 0;
    }
    return 1;
}
static u32 saveSend(u8* m, u64 size, Handle to, int user_buffer) {""")
replace("        (fs && !savePaths(req, save_users[save_slots[at].user % SAVE_USERS].prefix, paths))) {",
r"""        (fs && save_slots[at].user == SAVE_TEMP_USER &&
         !saveTempPathsAllowed(req, rd32(d + 24))) ||
        (fs && !savePaths(req, save_users[save_slots[at].user % SAVE_USERS].prefix, paths))) {""")
replace("    if (!savePaths(&req, save_users[save_slots[at].user % SAVE_USERS].prefix, paths)) {",
r"""    const u8* d = saveData(m, &req);
    if (save_slots[at].user == SAVE_TEMP_USER &&
        (d + 16 > m + (user_buffer ? size : 0x100) || rd32(d) != SFCI ||
         !saveTempPathsAllowed(&req, rd32(d + 8)))) {
        saveAnswerPlain(m, SAVE_NONE, 0);
        return 0;
    }
    if (!savePaths(&req, save_users[save_slots[at].user % SAVE_USERS].prefix, paths)) {""")
replace("        if ((cmd != 51 && cmd != 53) || !bare || d + 16 + 0x48 > end || d + 16 + 0x48 + 16 < end || !saveAsked(d + 16, &lo, &hi)) return 0;\n        const int user = save_state == 1 ? saveUser(lo, hi) : -1;",
r"""        if ((cmd != 51 && cmd != 53) || !bare || d + 16 + 0x48 > end || d + 16 + 0x48 + 16 < end) return 0;
        const int temporary = cmd == 51 && saveTemporaryAsked(d + 16);
        if (!temporary && !saveAsked(d + 16, &lo, &hi)) return 0;
        const int user = save_state == 1 ? (temporary ? saveTemporaryUser() : saveUser(lo, hi)) : -1;""")
replace("    if ((cmd != 51 && cmd != 53) || !bare || d[1] || (d[2] | d[3] << 8) != 0x58 || d + 32 + 0x48 > end || !saveAsked(d + 32, &lo, &hi)) return 0;\n    const int user = save_state == 1 ? saveUser(lo, hi) : -1;",
r"""    if ((cmd != 51 && cmd != 53) || !bare || d[1] || (d[2] | d[3] << 8) != 0x58 || d + 32 + 0x48 > end) return 0;
    const int temporary = cmd == 51 && saveTemporaryAsked(d + 32);
    if (!temporary && !saveAsked(d + 32, &lo, &hi)) return 0;
    const int user = save_state == 1 ? (temporary ? saveTemporaryUser() : saveUser(lo, hi)) : -1;""")
# Record the type/rank/index of save opens, without recording UIDs.
replace("    case 51: case 52: case 53:  // save space and application id, not user id\n        if (avail >= 16) { b->fs_arg0 = a[0]; b->fs_arg1 = traceFsWord(a+8); b->fs_flags |= 6; }\n        break;",
r"""    case 51: case 52: case 53:  // save space and application id, not user id
        if (avail >= 16) { b->fs_arg0 = a[0]; b->fs_arg1 = traceFsWord(a+8); b->fs_flags |= 6; }
        if (avail >= 44) {
            const u64 row[8] = {h,b->command,b->fs_object,a[0],a[40],a[41],
                                (u64)a[42] | ((u64)a[43]<<8),b->fs_arg1};
            traceEvent(0x21,19,row);
        }
        break;""")
replace("phase == 18 || phase == 2 || phase == 8 ||", "phase == 18 || phase == 19 || phase == 2 || phase == 8 ||")
p.write_text(s)
