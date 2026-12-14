// SPDX-License-Identifier: GPL-2.0-only
// (nx2 fork) The stand-in module: a fallback for services the console
// refuses a game. A game started over another title's description (its
// main.npdm, as tools that run a game from SD card files do) may only open
// that title's services. When it asks SM for one it may not open, SM answers
// "not allowed" (0x1015) and the game's SDK ends the game. With this module,
// only then, the game is given a session of the module's own, which answers
// every request with "done, nothing" (or what such a service says when it
// has nothing). What the game does with that service doesn't work; the game
// goes on. Every other request goes to the kernel as before.
//
// The game's kernel capabilities give it no system call to make sessions or
// events of its own, so the module's sessions are handles the kernel never
// sees: rtld runs the module's initializer before the game's main, and it
// patches the system calls in the game's SDK that take a handle (send a
// request, close, wait, clear, reset) to branch to the module first. Each
// patched call goes through a trampoline in this module (hooks.s) and
// standinSvc below. Handles that aren't the module's go to the kernel.
//
// The patches are written through RO (kaihenWriteCode), on an ldr:ro session
// attached to the game (kaihenAttachProcess), and checked: a call is
// patched only where its instruction is the one expected. When anything is
// missing (no SDK SM client, no RO session, too many calls to patch), the
// module does nothing and the game runs as it would without it.
//
// Not stood in for: services without which nothing works (graphics, input,
// file system, applets, audio and other core ones). Their refusal stays as
// SM gives it.
#include <switch.h>
#include <kaihen.h>

/// rtld keeps its record of this module here; MOD0 points at it.
__attribute__((visibility("hidden"), aligned(16))) u8 kaihenModuleObject[0x400];

// The game SDK's SM client, as in the attach module.
extern Result nnSmInitialize(void) __asm__("_ZN2nn2sm10InitializeEv")
    __attribute__((weak));
extern void nnSmFinalize(void) __asm__("_ZN2nn2sm8FinalizeEv")
    __attribute__((weak));
extern Result nnSmGetServiceHandle(Handle* out, const char* name, size_t length)
    __asm__("_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm") __attribute__((weak));

// hooks.s
extern void standinEntry16(void);
extern void standinEntry12(void);
extern void standinEntry17(void);
extern void standinEntry18(void);
extern void standinEntry21(void);
extern void standinEntry22(void);
extern u32 standinTrampolines[];
#define MAX_SITES 64

/// The services the game's description lets it open, written into this
/// module's file by the tool that installs it (its data segment is stored
/// uncompressed for that): names of up to 8 bytes, zero-padded. With a list,
/// a refused service is stood in for only when no other form of it (the
/// same name with another suffix: "nifm:u" for "nifm:a") is on it, since the
/// SDK then asks for that form next. Without one, the forms SDKs ask for
/// first (":a", ":s", ":sys", ":m", ":r") are left refused.
__attribute__((used, visibility("hidden"))) volatile struct {
    char magic[16];
    u32 count;
    u32 reserved;
    char names[192][8];
} standinAllowed = {"NX2STANDIN-SAC1", 0, 0, {{0}}};

static u32 rd32(const volatile u8* p) {
    return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}
static void put32(u8* p, u32 v) {
    p[0] = (u8)v, p[1] = (u8)(v >> 8), p[2] = (u8)(v >> 16), p[3] = (u8)(v >> 24);
}
static void zero(u8* p, u32 n) {
    for (u32 k = 0; k < n; k++) p[k] = 0;
}
static int starts(const char* n, const char* with) {
    for (; *with; n++, with++)
        if (*n != *with) return 0;
    return 1;
}
static int same8(const char* a, const volatile char* b) {
    for (u32 k = 0; k < 8; k++) {
        if (a[k] != b[k]) return 0;
        if (!a[k]) return 1;
    }
    return 1;
}

// ---- the game's added content (its DLC) on the SD card ---------------------
// A game asks aoc:u which added contents it has (how many, their indexes, the
// base their ids count from), then opens each one's RomFS with fsp-srv's
// OpenDataStorageByDataId. Run in another title's place it would get that
// title's, or none. With a list written here by the tool that installs the
// module (standinAoc: a folder of the SD card, and the ids), aoc:u is the
// module's own and answers with that list, and a storage asked for one of
// those ids is the module's, read from "<dir>/<id>.bin" on the card (an image
// of the added content's RomFS) through HEN's file system (savesOpen).
#define AOC_MOST 64
__attribute__((used, visibility("hidden"))) volatile struct {
    char magic[16];
    char dir[0x200];  // an SD path, without "sdmc:"
    u32 count;
    u32 reserved;
    u64 ids[AOC_MOST];
} standinAoc = {"NX2STANDIN-AOC1", {0}, 0, 0, {0}};

static u32 aocCount(void) {
    return standinAoc.dir[0] ? (standinAoc.count < AOC_MOST ? standinAoc.count : AOC_MOST) : 0;
}
/// Whether the added content of this id is one of the list.
static int aocHas(u64 id) {
    for (u32 k = 0; k < aocCount(); k++)
        if (standinAoc.ids[k] == id) return 1;
    return 0;
}
// ---- what the module saw, in a log on the card -----------------------------
// The services the game asked SM for and what SM said, the requests the
// module answered, its added content's, and every wait without end on the
// module's handles (which never signal: a game waiting so is held for good).
// Written to standinLog.path, an SD file the installing tool names.
// logFlush writes it with the thread's message buffer, kept aside meanwhile
// and put back: it may be called anywhere, even with an answer in it.
__attribute__((used, visibility("hidden"))) volatile struct {
    char magic[16];
    char path[0x200];  // an SD path, without "sdmc:"
} standinLog = {"NX2STANDIN-LOG1", {0}};
static void logSay(const char* s);
static void logHex(u64 v);
static void logFlush(void);

/// A request to the module's aoc:u (its first object, IAddOnContentManager),
/// answered from the list: 1 when it is (out0 and out1, the words the answer
/// carries), 0 for the rest (objects, events: as any stood-in service's).
/// m: the request; q: its "SFCI".
static int aocAnswer(u8* m, const u8* q, u32 cmd, u32* out0, u32* out1) {
    static u8 told[512];
    const u32 count = aocCount();
    const u64 base = count ? standinAoc.ids[0] & ~0xFFFull : 0;
    int handled = 1;
    switch (cmd) {
    case 0: case 2:  // CountAddOnContent(ByApplicationId)
        *out0 = count;
        break;
    case 1: case 3: {  // ListAddOnContent(ByApplicationId): from, how many; the indexes into a buffer
        const u32 from = q ? rd32(q + 16) : 0, most = q ? rd32(q + 20) : 0;
        const HipcParsedRequest req = hipcParseRequest(m);
        u32* to = req.meta.num_recv_buffers ? (u32*)hipcGetBufferAddress(&req.data.recv_buffers[0]) : 0;
        const u64 room = req.meta.num_recv_buffers ? hipcGetBufferSize(&req.data.recv_buffers[0]) / 4 : 0;
        u32 n = 0;
        for (u32 k = from; to && k < count && n < most && n < room; k++) to[n++] = (u32)(standinAoc.ids[k] & 0xFFF);
        *out0 = n;
        break;
    }
    case 4: case 5:  // GetAddOnContentBaseId(ByApplicationId)
        *out0 = (u32)base, *out1 = (u32)(base >> 32);
        break;
    case 6: case 7: case 11: case 12: case 50:  // Prepare, NotifyMount, NotifyUnmount, CheckAddOnContentMountStatus: done
    case 9:  // GetAddOnContentLostErrorCode: none
        break;
    default:
        handled = 0;
    }
    if (told[cmd & 511] < 3) {  // (each command told a few times: some games ask every frame)
        told[cmd & 511]++;
        logSay("aoc:u command "), logHex(cmd);
        logSay(handled ? ": answered from the list, " : ": answered as a stood-in service's (nothing), ");
        logHex((u64)*out1 << 32 | *out0), logSay("\n");
    }
    return handled;
}

// ---- the module's sessions ------------------------------------------------

/// A handle of the module's: a bit set that no kernel handle has.
#define STOOD_HANDLE(h) (((u32)(h) & 0xF0000000u) == 0x40000000u)
#define STOOD 24
static struct {
    char name[9];
    u8 calls[256];  // answers to each command (its low byte), see standinAnswer
} stood[STOOD];
static u32 stood_count, stood_objects, stood_handles;
/// What each handle is: the service (its index) and the session's kind:
/// 'n' the session SM gave, 'd' that session made a domain, 's' one a
/// session handed back. Looked up by the handle's low bits.
static struct {
    u8 kind;
    u8 index;
} stood_of[1024];

static u32 stoodHandle(void) {
    return 0x40000000u | (1 + (__atomic_fetch_add(&stood_handles, 1, __ATOMIC_RELAXED) & 0x0FFFFFFFu));
}
static void stoodSet(u32 h, char kind, u32 index) {
    stood_of[h & 1023].kind = (u8)kind;
    stood_of[h & 1023].index = (u8)index;
}

static u8* tls(void) {
    u8* p;
    __asm__("mrs %0, tpidrro_el0" : "=r"(p));
    return p;
}

/// The data of a message: after "SFCI" (a request) or "SFCO" (an answer).
static const u8* payload(const u8* m, const char* magic) {
    for (u32 o = 8; o < 0xF0; o += 4)
        if (m[o] == magic[0] && m[o + 1] == magic[1] && m[o + 2] == magic[2] && m[o + 3] == magic[3]) return m + o;
    return 0;
}
/// The result of an answer in the shorter (TIPC) form: the first word after
/// the header and its handles.
static u32 shortResult(const u8* m) {
    u32 at = 8;
    if (rd32(m + 4) >> 31) {
        const u32 d = rd32(m + 8);
        at = 12 + ((d & 1) ? 8 : 0) + 4 * ((d >> 1 & 15) + (d >> 5 & 15));
    }
    return at + 4 <= 0x100 ? rd32(m + at) : 0;
}

/// The services no stand-in is of use for: with nothing behind them there is
/// no picture, no pad, no file.
static int neverStood(const char* n) {
    static const char* const core[] = {"nv", "vi:", "dispdrv", "gsv", "hid", "fsp", "applet", "aud",
                                       "ldr", "sm:", "lm", "apm", "set", "time", "pl:", "ro:", "pm:"};
    for (u32 k = 0; k < sizeof core / sizeof *core; k++)
        if (starts(n, core[k])) return 1;
    return 0;
}

static int allowed(const char* name) {
    const u32 count = standinAllowed.count < 192 ? standinAllowed.count : 192;
    for (u32 k = 0; k < count; k++)
        if (same8(name, standinAllowed.names[k])) return 1;
    return 0;
}

/// Whether the SDK may still be given the service in another form, so that
/// the refusal is left as SM gave it.
static int otherFormLikely(const char* name) {
    u32 stem = 0;
    while (stem < 8 && name[stem] && name[stem] != ':') stem++;
    if (standinAllowed.count) {
        static const char* const ends[] = {"", ":u", ":user", ":a", ":s", ":r", ":m", ":su", ":sc",
                                           ":c", ":e", ":app", ":u0", ":u1", ":sys", ":t", ":d", ":p"};
        for (u32 e = 0; e < sizeof ends / sizeof *ends; e++) {
            char other[9] = {0};
            u32 n = 0;
            for (; n < stem; n++) other[n] = name[n];
            const char* end = ends[e];
            for (; *end && n < 9; end++) other[n++] = *end;
            if (n > 8) continue;
            u32 same = 1;
            for (u32 k = 0; k < 9 && same; k++) same = other[k] == name[k];
            if (!same && allowed(other)) return 1;
        }
        return 0;
    }
    const char* suffix = name + stem;
    return !__builtin_strcmp(suffix, ":a") || !__builtin_strcmp(suffix, ":s") ||
           !__builtin_strcmp(suffix, ":sys") || !__builtin_strcmp(suffix, ":m") ||
           !__builtin_strcmp(suffix, ":r");
}

/// What such a service says when it has nothing, where "done" is wrong:
/// bcat's file or folder isn't there.
static u32 stoodResult(const char* service, int first, u32 in_bytes, int reads) {
    if (starts(service, "bcat") && !first && in_bytes >= 0x40 && !reads) return 0x147a;
    return 0;
}
/// Services that answer numbers and never objects: sockets (the network is
/// down, except what needs none), name lookups (no such host), nsd.
static int stoodPlain(const char* service, u32 cmd, u32* out0, u32* out1) {
    *out0 = *out1 = 0;
    if (starts(service, "bsd")) {
        static u32 events;
        switch (cmd) {
        case 0: case 1: case 28: case 32: case 33: case 36:
        case 19: case 20: case 21: case 22: case 23: case 26:
            break;
        case 31: *out0 = 100 + (__atomic_fetch_add(&events, 1, __ATOMIC_RELAXED) & 0xFFF); break;
        case 24: *out0 = 8; break;
        case 25: *out0 = 0xFFFFFFFFu, *out1 = 35; break;
        case 5: case 6: svcSleepThread(20000000); break;
        default: *out0 = 0xFFFFFFFFu, *out1 = 50;
        }
        return 1;
    }
    if (starts(service, "sfdnsres")) {
        *out0 = 1;
        return 1;
    }
    return starts(service, "nsd");
}

/// A request on one of the module's sessions, answered in place. As in
/// nx2-relink: the first four answers to each command carry a handle of
/// either kind (a command that hands back a session or an event is asked
/// once or a few times; an SDK that expects none leaves them be), a domain
/// is given a new object's number, and a request that reads is answered
/// with nothing read.
static u32 standinAnswer(u8* m, u32 h) {
    const u32 kind = stood_of[h & 1023].kind, index = stood_of[h & 1023].index % STOOD;
    const char* service = stood[index].name;
    const u32 type = rd32(m) & 0xFFFF;
    const u8* q = payload(m, "SFCI");
    const int tipc = !q && type >= 16;
    const int domain = !tipc && kind == 'd', control = !tipc && (type == 5 || type == 7);
    const u32 cmd = q ? rd32(q + 8) : tipc ? type - 16 : ~0u;
    if (type == 2 || type == 15) return 0xF601;  // closed
    u32 copy = 0, move = 0, word = 0, object = 0, result = 0, out0 = 0, out1 = 0;
    int plain = !control && stoodPlain(service, cmd, &out0, &out1);
    if (!control && !plain && aocCount() && starts(service, "aoc:")) {
        // (its first object: the session SM gave, or the domain's first; the module's objects of it answer as any service's)
        const u8* dom = domain && q && q - m >= 16 ? q - 16 : 0;
        if (dom ? rd32(dom + 4) == 0x100 : kind == 'n') plain = aocAnswer(m, q, cmd, &out0, &out1);
    }
    if (control) {
        if (cmd == 0) word = 0x100, stoodSet(h, 'd', index);
        else if (cmd == 1 || cmd == 2 || cmd == 4) move = stoodHandle();
        else if (cmd == 3) word = 0xFFFF;
    } else {
        u8* calls = &stood[index].calls[cmd & 255];
        const u32 w0 = rd32(m), w1 = rd32(m + 4);
        const int reads = (w0 >> 24 & 15) || (w0 >> 28 & 15) || (w1 >> 10 & 15);
        const u8* dom = domain && q && q - m >= 16 ? q - 16 : 0;
        const int first = dom ? rd32(dom + 4) == 0x100 : kind == 'n';
        const u32 in_bytes = dom ? (u32)dom[2] | (u32)dom[3] << 8
                           : q ? (w1 & 0x3FF) * 4 - (u32)(q - m - 8)
                           : tipc ? (w1 & 0x3FF) * 4 : 0;
        result = stoodResult(service, first, in_bytes, reads);
        if (domain && !reads && !result && !plain)
            object = 0x100 * (2 + (__atomic_fetch_add(&stood_objects, 1, __ATOMIC_RELAXED) & 0x3FFF));
        if (*calls < 4 && !reads && !result && !plain) {
            (*calls)++;
            copy = stoodHandle();
            if (!domain) move = stoodHandle();
        }
    }
    if (copy) stoodSet(copy, 's', index);
    if (move) stoodSet(move, control ? (domain ? 'd' : 'n') : 's', index);
    static u8 told[STOOD][64];
    if (!control && told[index][cmd & 63] < 2) {
        told[index][cmd & 63]++;
        logSay("  "), logSay(service), logSay(" command "), logHex(cmd), logSay(copy || move ? ": answered with a handle\n" :
                                                                           object ? ": answered with an object\n" :
                                                                           plain ? ": answered with numbers\n" : ": answered done\n");
    }
    logFlush();  // (the request read, the answer not yet written)
    zero(m, 0x100);
    u32 o = 8;
    if (copy || move) {
        put32(m + 8, (copy ? 1u : 0) << 1 | (move ? 1u : 0) << 5);
        o = 12;
        if (copy) put32(m + o, copy), o += 4;
        if (move) put32(m + o, move), o += 4;
    }
    if (tipc) {
        put32(m + o, result);
        if (plain) put32(m + o + 4, out0), put32(m + o + 8, out1);
    } else {
        u8* d = m + ((o + 15) & ~15u);
        if (domain && !control) put32(d, object ? 1 : 0), d += 16;
        put32(d, 0x4F434653), put32(d + 8, result), put32(d + 16, control ? word : plain ? out0 : object);
        if (plain) put32(d + 20, out1);
    }
    put32(m + 4, ((copy || move) ? 0x80000000u : 0) | (0xF0 - o) / 4);
    return 0;
}

static void saveAnswerPlain(u8* m, u32 result, u32 session);
// The cache storages the game asked AM to create, by index: their sizes, for fsp-srv's GetCacheStorageSize.
static int save_state;  // (below, with the saves)
static void saveTake(void);
static void saveGive(void);
#define CACHE_MOST 8
static struct {
    u16 index;
    u8 used;
    s64 size, journal;
} cache_made[CACHE_MOST];
static void saveAnswerDomain(u8* m, u32 result, const u8* raw, u32 raw_size, u32 object);

/// A request sent to the kernel. When it asked SM for a service (in either
/// form) and SM refused it, the answer is made over into a session of the
/// module's, if the service is one to stand in for.
static u32 sendReal(u8* m, u64 size, u32 h, int user_buffer) {
    const u32 type = rd32(m) & 0xFFFF;
    const u8* q = payload(m, "SFCI");
    char name[9] = {0};
    int asks = 0;
    if (!q && type == 17) {  // TIPC: sm's GetServiceHandle, the name at the eighth byte
        asks = 1;
        for (u32 k = 0; k < 8; k++) name[k] = (char)m[8 + k];
    } else if (q && (type == 4 || type == 6) && rd32(q + 8) == 1 && q + 24 <= m + 0x100 && rd32(q + 16) != 0x49434653 &&
               rd32(q + 16) != 0x4F434653) {
        // (SM's GetServiceHandle: the name after the header. A command 1 of another service, with nothing after its header,
        // left the message buffer's old bytes there: an earlier message's "SFCI" or "SFCO", taken for a name and told of a
        // hundred times in a run of Pokémon Pokopia. No service is named so.)
        asks = 1;
        for (u32 k = 0; k < 8; k++) name[k] = (char)q[16 + k];
    }
    // (the request's command and domain object, kept for the log: the answer takes the message's place)
    const u32 cmd = q ? rd32(q + 8) : type >= 16 ? type - 16 : ~0u;
    const u32 object = q && q - m >= 16 && (q[-16] == 1) ? rd32(q - 12) : 0;
    // (a save asked for, OpenSaveDataFileSystem or its read-only form: the program of its attribute, after the space's 8 bytes)
    const u64 save_program = q && (cmd == 51 || cmd == 53) && q + 16 + 0x48 <= m + 0x100 ? ((u64)rd32(q + 24) | (u64)rd32(q + 28) << 32) : 0;
    u32 raw_in[6] = {0};  // (the request's first words: the answer takes their place)
    if (q && q + 16 + sizeof raw_in <= m + 0x100)
        for (u32 k = 0; k < 6; k++) raw_in[k] = rd32(q + 16 + 4 * k);
    const u32 rc = user_buffer ? svcSendSyncRequestWithUserBuffer(m, size, h) : svcSendSyncRequest(h);
    if (rc) return rc;
    const u8* answer = payload(m, "SFCO");
    const u32 said = q ? (answer ? rd32(answer + 8) : 0) : shortResult(m);
    // (every request the system refused, of any session: what a game that ends with a result of another service asked)
    static u32 refused_told;
    if (said && !(asks && said == 0x1015) && (q || type >= 16) && refused_told < 96) {
        refused_told++;
        logSay("refused: session "), logHex(h);
        if (object) logSay(" object "), logHex(object);
        logSay(" command "), logHex(cmd), logSay(": "), logHex(said);
        // (as the console shows it: 2000 + the module, then the description, four digits)
        const u32 module = 2000 + (said & 0x1FF), desc = said >> 9 & 0x1FFF;
        char code[11] = {(char)('0' + module / 1000 % 10), (char)('0' + module / 100 % 10), (char)('0' + module / 10 % 10),
                         (char)('0' + module % 10), '-', (char)('0' + desc / 1000 % 10), (char)('0' + desc / 100 % 10),
                         (char)('0' + desc / 10 % 10), (char)('0' + desc % 10), 0, 0};
        logSay(" ("), logSay(code), logSay(")\n");
        logFlush();
    }
    // A game may ask AM how much its user played some titles (IApplicationFunctions' QueryApplicationPlayStatistics, 110,
    // and ...ByUid, 111) only of those the running title's control data names. Run in another title's place, it is refused
    // (2128-0500) for the titles the game names, and a game that doesn't expect that ends (a Switch 2 Edition asking of its
    // Switch 1 game). Answered instead as the system does for titles never played: done, no statistics.
    if (said == 0x3E880 && q && (cmd == 110 || cmd == 111)) {
        static const u8 none[4] = {0};
        if (object) saveAnswerDomain(m, 0, none, 4, 0);
        else saveAnswerPlain(m, 0, 0), put32(m + 4, 7);  // (the count of statistics after the result: 0)
        logSay("  answered instead: done, no play statistics\n");
        logFlush();
        return rc;
    }
    // A game may keep a cache storage, a second kind of saved data that it creates through AM (IApplicationFunctions'
    // CreateCacheStorage, 27: an index, then its size and its journal's) and mounts as a save of type Cache. The system sizes
    // it by the running title's control data: run in another title's place that declares none, AM refuses it with a file
    // system result (2002-6069) and a game that needs it ends (Cyberpunk 2077 as it opens the user's saves). With the saves
    // served from the card it is served there too (saveAsked): answered here as created, on the console's storage (1), with
    // nothing more needed, and its sizes kept for GetCacheStorageSize.
    if (save_state == 1 && q && cmd == 27 && (said & 0x1FF) == 2) {
        const u16 index = (u16)raw_in[0];
        saveTake();
        int at = -1;
        for (int k = 0; k < CACHE_MOST; k++)
            if (cache_made[k].used && cache_made[k].index == index) at = k;
        for (int k = 0; k < CACHE_MOST && at < 0; k++)
            if (!cache_made[k].used) at = k;
        if (at >= 0) {
            cache_made[at].used = 1, cache_made[at].index = index;
            cache_made[at].size = (s64)((u64)raw_in[2] | (u64)raw_in[3] << 32);
            cache_made[at].journal = (s64)((u64)raw_in[4] | (u64)raw_in[5] << 32);
        }
        saveGive();
        static const u8 made[16] = {1};  // (the target media, 1: the console's own storage; then the size still needed: 0)
        if (object) saveAnswerDomain(m, 0, made, sizeof made, 0);
        else saveAnswerPlain(m, 0, 0), put32(m + 4, 10), put32(m + 32, 1);
        logSay("  answered instead: cache storage "), logHex(index), logSay(" made, on the card\n");
        logFlush();
        return rc;
    }
    // And fsp-srv's GetCacheStorageSize (34, an index): the system knows none for the title. The sizes the game created it
    // with, or as much as a game could ask (2 GB of data and as much of journal), as the game loader answers.
    if (save_state == 1 && q && cmd == 34 && (said & 0x1FF) == 2) {
        const u16 index = (u16)raw_in[0];
        s64 sizes[2] = {0x80000000ll, 0x80000000ll};
        saveTake();
        for (int k = 0; k < CACHE_MOST; k++)
            if (cache_made[k].used && cache_made[k].index == index) sizes[0] = cache_made[k].size, sizes[1] = cache_made[k].journal;
        saveGive();
        if (object) saveAnswerDomain(m, 0, (const u8*)sizes, sizeof sizes, 0);
        else {
            saveAnswerPlain(m, 0, 0), put32(m + 4, 10);
            for (u32 k = 0; k < sizeof sizes; k++) m[32 + k] = ((const u8*)sizes)[k];
        }
        logSay("  answered instead: cache storage "), logHex(index), logSay("'s size\n");
        logFlush();
        return rc;
    }
    // A game may open the saves of other programs, its main.npdm's list (Pokémon Pokopia: thirteen Pokémon games, read-only,
    // for what the user did in them). Run in another title's place it has that title's permissions, and the system refuses
    // the save of a program it isn't permitted (2002-6400), where it says "not there" (2002-1002) of the ones the user hasn't
    // played: a game that doesn't expect the refusal ends. Answered instead as for a game never played: not there. (Only the
    // system's refusal is changed: what it permits, the game's own saves among them, is as it answered.)
    if ((said & 0x3FFFFF) == 0x320002 && save_program) {
        if (object) saveAnswerDomain(m, 0x7D402u, 0, 0, 0);  // (2002-1002, SAVE_NONE below)
        else saveAnswerPlain(m, 0x7D402u, 0);
        logSay("  another program's save ("), logHex(save_program), logSay("): answered instead: not there\n");
        logFlush();
        return rc;
    }
    if (!asks) return rc;
    int printable = name[0] != 0;
    for (u32 k = 0; k < 8 && name[k]; k++) printable &= name[k] >= 0x20 && name[k] < 0x7F;
    static u32 asked_told;
    if (printable && asked_told < 160) {
        asked_told++;
        logSay("service "), logSay(name), logSay(": SM said "), logHex(said);
        logSay(said == 0x1015 ? " (not allowed)\n" : "\n");
        logFlush();
    }
    // (aoc:u, with added content on the card: the module's own, whatever SM said; the session SM gave closed)
    const int aoc = aocCount() && name[0] == 'a' && name[1] == 'o' && name[2] == 'c' && name[3] == ':';
    if (!aoc && said != 0x1015) return rc;
    for (u32 k = 0; k < 8; k++)
        if (name[k] && (name[k] < 0x20 || name[k] >= 0x7F)) return rc;
    if (!name[0] || (!aoc && (neverStood(name) || otherFormLikely(name)))) return rc;

    u32 index = __atomic_load_n(&stood_count, __ATOMIC_RELAXED);
    int claimed = 0;
    while (index < STOOD) {
        if (__atomic_compare_exchange_n(&stood_count, &index, index + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            claimed = 1;
            break;
        }
    }
    if (!claimed) return rc;
    if (aoc) {
        if (!said && (rd32(m + 4) >> 31)) {
            const u32 d = rd32(m + 8);
            const u32 at = 12 + ((d & 1) ? 8 : 0) + 4 * (d >> 1 & 15);
            if (d >> 5 & 15) svcCloseHandle(rd32(m + at));
        }
        logSay("aoc service asked: "), logSay(name), logSay(", SM said "), logHex(said), logSay(": the module's own\n");
        logFlush();  // (SM's answer read: the module's is written next)
    }
    for (u32 k = 0; k < 9; k++) stood[index].name[k] = name[k];
    logSay("  "), logSay(stood[index].name), logSay(": the module stands in for it\n");
    const u32 mine = stoodHandle();
    stoodSet(mine, 'n', index);
    // SM's answer as the SDK asked: a handle, and "done".
    zero(m, 0x100);
    put32(m + 8, 1u << 5), put32(m + 12, mine);
    if (q) put32(m + 4, 0x80000000u | 8), put32(m + 16, 0x4F434653);
    else put32(m + 4, 0x80000000u | 1);
    return rc;
}

// ---- the game's saves on the SD card ---------------------------------------
// A game run in another title's place saves into that title's saves, which a
// tool then has to swap with the game's own at every start. With a folder
// written here by the tool that installs the module (standinSaves.dir, an SD
// path: the game's slot of saves, one folder per user in it), the game's own
// account saves are served from that folder instead, and the title's saves
// are never touched.
//
// The SD card is opened at start through HEN (a game's description has no SD
// permission; RO gives an attached module a HEN session, and HEN a clone of
// its file system root). Then a request to open the account save of a user
// (fsp-srv OpenSaveDataFileSystem, 51, or its read-only form, 53) is answered
// here with a file system of the module's own. What the game asks of it is
// sent on to the SD card's file system with "<dir>/<user id>" put before each
// path; the files and directories the card hands back are the card's own, so
// reads and writes go straight to it. Whether the SDK speaks to fsp-srv as a
// domain (objects are numbers in one session) or not (objects are sessions) is
// told from each request, and both are served.
//
// The game's device save is served the same way, from "<dir>/device" (saveAsked).
// Cache and temporary storage are served too (saveAsked). Other save data (BCAT, another program's) and
// everything else go to fsp-srv as before. The tool no longer swaps the
// saves when it sets a folder, so the module must not let the game reach the
// title's own: when a folder is set and the SDK's calls couldn't be patched,
// the game is ended as it starts (standinInit); when the card can't be
// opened, the account save is answered "not there".
__attribute__((used, visibility("hidden"))) volatile struct {
    char magic[16];
    char dir[0x200];
    u64 title;  // the game's own id, for a save asked by id (0: not told)
} standinSaves = {"NX2STANDIN-SAV1", {0}, 0};

#define SAVE_HANDLE(h) (((u32)(h) & 0xF0000000u) == 0x50000000u)
#define SAVE_OBJECT(id) (((u32)(id) & 0xFFFF0000u) == 0x4E580000u)
#define SAVE_SLOTS 192
#define SAVE_USERS 16
#define SAVE_TEMPORARY (-2)  // (saveUser's cache for the temporary storage)
#define SAVE_NONE 0x7D402u  // 2002-1002, the file system's "not there"
#define SFCI 0x49434653u
#define SFCO 0x4F434653u
enum { SaveFree, SaveFs, SaveObject, SaveStorage };  // (SaveStorage: an added content's, real its image's file: aocStorage)
static struct {
    u8 kind;
    u8 user;
    Handle real;  // SaveObject: the card's file or directory
} save_slots[SAVE_SLOTS];
static struct {
    u64 lo, hi;
    int cache;           // a cache storage's index; -1: a user's save or the device's
    u8 ready;            // its folder is on the card
    char prefix[0x230];  // "<dir>/<user id>"
} save_users[SAVE_USERS];
static u32 save_user_count;
static Handle save_sd;  // the SD card's file system
static int sd_open;     // save_sd is open (for the saves, the added content, or both)
// save_state (declared above, for sendReal) 0: no folder set; 1: served; 2: a folder set, and the card not reached
static u8 save_lock;

static void saveTake(void) {
    // (a moment's sleep after a few tries: a yield alone never lets a thread of lower priority on the same core go on)
    for (u32 tries = 0; __atomic_test_and_set(&save_lock, __ATOMIC_ACQUIRE); tries++) svcSleepThread(tries < 4 ? 0 : 100000);
}
static void saveGive(void) { __atomic_clear(&save_lock, __ATOMIC_RELEASE); }
static u64 rd64(const u8* p) { return (u64)rd32(p) | (u64)rd32(p + 4) << 32; }

/// A directory made on the card; its result (there already: 2002-0002). Uses
/// the thread's message buffer: only called when the game's request in it has
/// been read.
__attribute__((noinline)) static Result saveMkdir(const char* path) {
    char p[0x301];
    u32 n = 0;
    for (; path[n] && n < sizeof p - 1; n++) p[n] = path[n];
    for (u32 k = n; k < sizeof p; k++) p[k] = 0;
    Service sd;
    serviceCreate(&sd, save_sd);
    return serviceDispatch(&sd, 2, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{p, sizeof p}});
}

/// The user's folder: its place in save_users, or -1. Made on the card; a
/// folder that can't be made isn't served (and is tried again when asked).
/// No user (0, 0): the game's device save, the one of every user on the
/// console, in "<dir>/device". A cache storage (cache, its index; else -1): in
/// "<dir>/cache/<index, four hex digits>".
static int saveUser(u64 lo, u64 hi, int cache) {
    saveTake();
    int at = -1;
    for (u32 k = 0; k < save_user_count; k++)
        if (save_users[k].lo == lo && save_users[k].hi == hi && save_users[k].cache == cache) at = (int)k;
    if (at < 0 && save_user_count < SAVE_USERS) {
        at = (int)save_user_count++;
        char* p = save_users[at].prefix;
        u32 n = 0;
        for (; standinSaves.dir[n] && n < sizeof standinSaves.dir - 1; n++) p[n] = standinSaves.dir[n];
        p[n++] = '/';
        if (cache == SAVE_TEMPORARY) {
            for (const char* s = "temporary"; *s; s++) p[n++] = *s;
        } else if (cache >= 0) {
            for (const char* s = "cache/"; *s; s++) p[n++] = *s;
            for (int shift = 12; shift >= 0; shift -= 4) p[n++] = "0123456789abcdef"[(cache >> shift) & 15];
        } else if (!(lo | hi)) {
            for (const char* s = "device"; *s; s++) p[n++] = *s;
        } else {
            for (int half = 0; half < 2; half++)
                for (int shift = 60; shift >= 0; shift -= 4) p[n++] = "0123456789abcdef"[((half ? lo : hi) >> shift) & 15];
        }
        p[n] = 0;
        save_users[at].lo = lo, save_users[at].hi = hi, save_users[at].cache = cache, save_users[at].ready = 0;
    }
    const int ready = at >= 0 && save_users[at].ready;
    saveGive();
    if (at < 0) return -1;
    if (!ready) {
        if (cache >= 0) {  // (its parent first, "<dir>/cache")
            char parent[0x230];
            u32 n = 0;
            for (; save_users[at].prefix[n]; n++) parent[n] = save_users[at].prefix[n];
            parent[n - 5] = 0;
            const Result rc = saveMkdir(parent);
            if (R_FAILED(rc) && rc != 0x402) return -1;
        }
        const Result rc = saveMkdir(save_users[at].prefix);
        if (R_FAILED(rc) && rc != 0x402) return -1;
        save_users[at].ready = 1;
    }
    return at;
}

static int saveSlot(u8 kind, u8 user, Handle real) {
    saveTake();
    int at = -1;
    for (int k = 0; k < SAVE_SLOTS && at < 0; k++)
        if (save_slots[k].kind == SaveFree) at = k;
    if (at >= 0) save_slots[at].kind = kind, save_slots[at].user = user, save_slots[at].real = real;
    saveGive();
    return at;
}

/// The data of a request: where it starts (16-aligned from the message).
static u8* saveData(u8* m, const HipcParsedRequest* req) {
    const u8* d = (const u8*)req->data.data_words;
    return m + (((u64)(d - m) + 15) & ~15ull);
}

/// The paths of a request to the save's file system (its pointer buffers),
/// given the user's folder before them. At most two (a rename's). 0 when one
/// doesn't fit: the request is then not sent on (cut short, it would name
/// another file).
static int savePaths(HipcParsedRequest* req, const char* prefix, char (*paths)[0x301]) {
    const u32 count = req->meta.num_send_statics < 2 ? req->meta.num_send_statics : 2;
    for (u32 k = 0; k < count; k++) {
        HipcStaticDescriptor* desc = &req->data.send_statics[k];
        const char* said = hipcGetStaticAddress(desc);
        const u64 size = hipcGetStaticSize(desc);
        char* p = paths[k];
        u32 n = 0;
        for (; prefix[n] && n < 0x300; n++) p[n] = prefix[n];
        // (the save's root, "/", is the user's folder itself)
        const int root = said && size >= 2 && said[0] == '/' && !said[1];
        for (u64 j = 0; said && !root && j < size && said[j]; j++) {
            if (n >= 0x300) return 0;
            p[n++] = said[j];
        }
        for (u32 j = n; j < 0x301; j++) p[j] = 0;
        *desc = hipcMakeSendStatic(p, 0x301, (u8)desc->index);
    }
    return 1;
}

/// An answer with no domain: a result, and a session when there is one.
static void saveAnswerPlain(u8* m, u32 result, u32 session) {
    zero(m, 0x100);
    if (session) {
        put32(m + 4, 0x80000000u | 8), put32(m + 8, 1u << 5), put32(m + 12, session);
    } else {
        put32(m + 4, 6);
    }
    put32(m + 16, SFCO), put32(m + 24, result);
}
/// An answer in a domain: a result, what it carries, and an object's number
/// when there is one (right after the answer's header).
static void saveAnswerDomain(u8* m, u32 result, const u8* raw, u32 raw_size, u32 object) {
    zero(m, 0x100);
    if (raw_size > 0xD0) raw_size = 0xD0;
    put32(m + 16, object ? 1 : 0);
    put32(m + 32, SFCO), put32(m + 40, result);
    for (u32 k = 0; k < raw_size && !object; k++) m[48 + k] = raw[k];
    if (object) put32(m + 48, object);
    put32(m + 4, (8 + 16 + 16 + (object ? 4 : raw_size) + 3) / 4);
}

/// Whether what follows a request's header opens the account save of a user,
/// or the game's device save: the space (1, the user's), then the save's
/// attribute: the program at 0 (the game itself: none, or its own id), the
/// user at 8, its kind at 0x20 (1, an account's, with a user; 3, the device's,
/// with none), its rank and index at 0x21 and 0x22 (none).
/// (The device save is served too: the game runs with the title's permissions,
/// and a title without the device save's permission has the system refuse the
/// game its own (2002-6400, the SDK then ends the game). From the card the
/// permission isn't asked, and the title's own device save isn't touched.)
/// A cache storage (its kind 5, with no user, its index at 0x22; on the console's
/// storage, space 1, or the SD card's, 4): served from "<dir>/cache/<index>",
/// *cache its index (else -1). It is created through AM (sendReal).
/// The temporary storage (its kind 4, in space 3, with no user and no index):
/// served from "<dir>/temporary", *cache SAVE_TEMPORARY. The system makes it
/// from the running title's control data, so in another title's place it may
/// not be there (2002-1002, and the game ends). Unlike the console's, it is
/// kept between starts.
static int saveAsked(const u8* raw, u64* lo, u64* hi, int* cache) {
    const u8* attr = raw + 8;
    const u64 program = rd64(attr);
    *lo = rd64(attr + 8), *hi = rd64(attr + 16);
    const u32 index = attr[0x22] | (u32)attr[0x23] << 8;
    const int account = attr[0x20] == 1 && (*lo | *hi) && !index;
    const int device = attr[0x20] == 3 && !(*lo | *hi) && !index;
    const int cached = attr[0x20] == 5 && !(*lo | *hi);
    // (the game's temporary storage: kind 4, space 3, no user, no index; *cache SAVE_TEMPORARY)
    const int temporary = attr[0x20] == 4 && !(*lo | *hi) && !index && !rd64(attr + 24);
    *cache = cached ? (int)index : temporary ? SAVE_TEMPORARY : -1;
    return (raw[0] == 1 || (cached && raw[0] == 4) || (temporary && raw[0] == 3)) && (account || device || cached || temporary) && !attr[0x21] &&
           (!program || !standinSaves.title || program == standinSaves.title);
}

static u32 saveSend(u8* m, u64 size, Handle to, int user_buffer) {
    return user_buffer ? svcSendSyncRequestWithUserBuffer(m, size, to) : svcSendSyncRequest(to);
}

/// A request to one of the module's objects in the game's fsp-srv domain,
/// sent to the card's own object without the domain's header, and its answer
/// made a domain's again.
__attribute__((noinline)) static u32 saveDomain(u8* m, u64 size, int user_buffer, HipcParsedRequest* req, u8* d, u32 object) {
    const u32 at = object & 0xFFFF;
    if (at >= SAVE_SLOTS || save_slots[at].kind == SaveFree) {
        saveAnswerDomain(m, SAVE_NONE, 0, 0, 0);
        return 0;
    }
    char paths[2][0x301];
    const int fs = save_slots[at].kind == SaveFs;
    const Handle real = fs ? save_sd : save_slots[at].real;
    // the domain's 16 bytes out: what follows them moved down, four words fewer
    u32 lists = req->meta.num_recv_statics;
    if (lists == HIPC_AUTO_RECV_STATIC) lists = 1;
    u8* end = (u8*)req->data.data_words + 4 * req->meta.num_data_words + 8 * lists;
    const u64 limit = user_buffer ? size : 0x100;
    if (end > m + limit || d + 32 > end || req->meta.num_data_words < 8 ||
        (fs && !savePaths(req, save_users[save_slots[at].user % SAVE_USERS].prefix, paths))) {
        saveAnswerDomain(m, SAVE_NONE, 0, 0, 0);
        return 0;
    }
    const u32 token = rd32(d + 12);  // (a request with a context: its token goes with it)
    for (u8* p = d; p + 16 < end; p++) p[0] = p[16];
    put32(d + 12, token);
    u32 w1 = rd32(m + 4);
    const u32 list_at = w1 >> 20 & 0x7FF;  // (where the receive list is, in words, when the SDK says so)
    w1 = (w1 & ~0x3FFu) | ((req->meta.num_data_words - 4) & 0x3FF);
    if (list_at >= 4) w1 = (w1 & ~(0x7FFu << 20)) | (list_at - 4) << 20;
    put32(m + 4, w1);
    const u32 rc = saveSend(m, size, real, user_buffer);
    if (rc) return rc;
    const HipcResponse answer = hipcParseResponse(m);
    const u8* words = (const u8*)answer.data_words;
    const u8* s = m + (((u64)(words - m) + 15) & ~15ull);
    u8 raw[0xD0];
    u32 result = SAVE_NONE, made = 0, raw_size = 0;
    if (s + 16 <= m + limit && rd32(s) == SFCO) {
        result = rd32(s + 8);
        const s64 had = (s64)answer.num_data_words * 4 - (s64)(s - words) - 16;
        raw_size = had < 0 ? 0 : had > (s64)sizeof raw ? (u32)sizeof raw : (u32)had;
        if (s + 16 + raw_size > m + limit) raw_size = 0;
        for (u32 k = 0; k < raw_size; k++) raw[k] = s[16 + k];
    }
    if (answer.num_move_handles) {
        const Handle given = answer.move_handles[0];
        const int slot = result ? -1 : saveSlot(SaveObject, 0, given);
        if (slot < 0) {
            svcCloseHandle(given);
            if (!result) result = SAVE_NONE;
        } else {
            made = 0x4E580000u | (u32)slot;
        }
    }
    saveAnswerDomain(m, result, raw, raw_size, made);
    return 0;
}

/// A request to the save's file system as a session of its own: its paths
/// given the user's folder, and sent to the card's file system as it is.
/// The session's own commands are answered here, since the card's file system
/// is one session shared by every user's save: a copy of the session is
/// another of the module's (the same user), how large a buffer it takes is
/// the card's to say, and it is never made a domain.
/// (Apart, as saveDomain is, so that the room for the paths is taken from the
/// stack only when a save is really asked of.)
__attribute__((noinline)) static u32 saveSession(u8* m, u64 size, int user_buffer, u32 at) {
    HipcParsedRequest req = hipcParseRequest(m);
    const u32 type = req.meta.type;
    if (type == 5 || type == 7) {
        const u8* d = saveData(m, &req);
        const u32 cmd = d + 16 <= m + (user_buffer ? size : 0x100) && rd32(d) == SFCI ? rd32(d + 8) : ~0u;
        if (cmd == 3) return saveSend(m, size, save_sd, user_buffer);
        if (cmd == 2 || cmd == 4) {
            const int slot = saveSlot(SaveFs, save_slots[at].user, 0);
            if (slot < 0) saveAnswerPlain(m, SAVE_NONE, 0);
            else saveAnswerPlain(m, 0, 0x50000000u | (u32)slot);
            return 0;
        }
        saveAnswerPlain(m, SAVE_NONE, 0);
        return 0;
    }
    char paths[2][0x301];
    if (!savePaths(&req, save_users[save_slots[at].user % SAVE_USERS].prefix, paths)) {
        saveAnswerPlain(m, SAVE_NONE, 0);
        return 0;
    }
    return saveSend(m, size, save_sd, user_buffer);
}

// ---- the added content's storages, and the log -----------------------------

static char stand_log[8192];
static u32 stand_log_used, stand_log_written;

static void logSay(const char* s) {
    saveTake();
    for (; *s && stand_log_used < sizeof stand_log - 1; s++) stand_log[stand_log_used++] = *s;
    saveGive();
}
static void logHex(u64 v) {
    char text[19] = "0x";
    int n = 2, on = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        const u32 digit = (u32)(v >> shift) & 15;
        if (digit || on || !shift) text[n++] = "0123456789abcdef"[digit], on = 1;
    }
    text[n] = 0;
    logSay(text);
}

/// "<the added content's folder>/<name>" for the card's file system.
static void aocPath(char* p, const char* name) {
    u32 n = 0;
    for (; standinAoc.dir[n] && n < 0x200 - 1; n++) p[n] = standinAoc.dir[n];
    p[n++] = '/';
    for (; *name && n < 0x300; name++) p[n++] = *name;
    for (u32 k = n; k < 0x301; k++) p[k] = 0;
}

/// A file of the card opened (mode: 1 read, 6 write and grow); its handle, or 0.
static Handle aocOpen(const char* path, u32 mode) {
    Service sd, file;
    serviceCreate(&sd, save_sd);
    const Result rc = serviceDispatchIn(&sd, 8, mode, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
                                        .buffers = {{path, 0x301}}, .out_num_objects = 1, .out_objects = &file);
    return R_SUCCEEDED(rc) ? file.session : 0;
}

static void logWrite(void);
/// What is new in the log written to standinLog.path, the thread's message
/// buffer kept as it was.
static void logFlush(void) {
    if (!sd_open || !standinLog.path[0] || stand_log_written == stand_log_used) return;
    u8 kept[0x100];
    u8* m = tls();
    for (u32 k = 0; k < sizeof kept; k++) kept[k] = m[k];
    logWrite();
    for (u32 k = 0; k < sizeof kept; k++) m[k] = kept[k];
}
__attribute__((noinline)) static void logWrite(void) {
    char p[0x301];
    u32 n = 0;
    for (; standinLog.path[n] && n < 0x200 - 1; n++) p[n] = standinLog.path[n];
    for (u32 k = n; k < sizeof p; k++) p[k] = 0;
    Service sd, file;
    serviceCreate(&sd, save_sd);
    if (!stand_log_written) {  // (the first time: the file made anew)
        serviceDispatch(&sd, 1, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{p, sizeof p}});
        const struct { u32 option, pad; s64 size; } made = {0, 0, 0};
        serviceDispatchIn(&sd, 0, made, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{p, sizeof p}});
    }
    const Handle h = aocOpen(p, 6);
    if (!h) return;
    serviceCreate(&file, h);
    saveTake();
    const u32 from = stand_log_written, to = stand_log_used;
    saveGive();
    const struct { u32 option, pad; s64 offset; u64 size; } in = {0, 0, from, to - from};
    if (R_SUCCEEDED(serviceDispatchIn(&file, 1, in,
                                      .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In | SfBufferAttr_HipcMapTransferAllowsNonSecure},
                                      .buffers = {{stand_log + from, to - from}})))
        stand_log_written = to;
    svcCloseHandle(h);
}

/// The buffer a request reads into: its first buffer of the mapped kind, else
/// its first of the pointer kind (where the receive list is, when the SDK says).
static void* aocBuffer(const u8* m, const HipcParsedRequest* req, u64* size) {
    if (req->meta.num_recv_buffers) {
        void* at = hipcGetBufferAddress(&req->data.recv_buffers[0]);
        *size = hipcGetBufferSize(&req->data.recv_buffers[0]);
        if (at && *size) return at;
    }
    if (req->meta.num_recv_statics && req->meta.num_recv_statics != HIPC_AUTO_RECV_STATIC) {
        const u32 list_at = rd32(m + 4) >> 20 & 0x7FF;
        const HipcRecvListEntry* e = list_at ? (const HipcRecvListEntry*)(m + 4 * list_at) : req->data.recv_list;
        if (e) {
            *size = e->size;
            return (void*)(uintptr_t)(e->address_low | (u64)e->address_high << 32);
        }
    }
    *size = 0;
    return 0;
}

/// A request to an added content's storage (IStorage), answered from its
/// image's file on the card: Read (0) and GetSize (4) are the file's (its Read
/// takes an option word before the storage's offset and size); Flush (2) and
/// OperateRange (5) are done with nothing; the rest is refused, the storage
/// being read-only. raw: the request's arguments; out: what the answer
/// carries, *out_size its size. Uses the thread's message buffer: the request
/// is read first.
__attribute__((noinline)) static u32 aocStorage(const u8* m, const HipcParsedRequest* req, Handle real, u32 cmd, const u8* raw, u8* out,
                                                u32* out_size) {
    static u8 told;
    *out_size = 0;
    Service file;
    serviceCreate(&file, real);
    if (cmd == 0) {
        const u64 offset = rd64(raw), size = rd64(raw + 8);
        u64 room = 0;
        void* to = aocBuffer(m, req, &room);
        if (!to || room < size) {
            logSay("a storage's Read with no buffer for it\n"), logFlush();
            return 0x2EE202;  // (2002-6001, as the file system says of an invalid argument)
        }
        const struct { u32 option, pad; s64 offset; u64 size; } in = {0, 0, (s64)offset, size};
        u64 got = 0;
        const Result rc = serviceDispatchInOut(&file, 0, in, got,
                                               .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out | SfBufferAttr_HipcMapTransferAllowsNonSecure},
                                               .buffers = {{to, size}});
        if (told < 2 || R_FAILED(rc) || got != size) {
            if (told < 2) told++;
            logSay("a storage's Read at "), logHex(offset), logSay(", "), logHex(size), logSay(" bytes: "), logHex(rc);
            logSay(", "), logHex(got), logSay(" read\n"), logFlush();
        }
        if (R_SUCCEEDED(rc) && got < size) {  // (past the image's end: nothing, as a storage reads)
            u8* rest = (u8*)to + got;
            for (u64 k = 0; k < size - got; k++) rest[k] = 0;
        }
        return rc;
    }
    if (cmd == 4) {
        u64 size = 0;
        const Result rc = serviceDispatchOut(&file, 4, size);
        for (u32 k = 0; k < 8; k++) out[k] = (u8)(size >> 8 * k);
        *out_size = 8;
        return rc;
    }
    if (cmd == 2) return 0;
    if (cmd == 5) {  // (QueryRange and the like: nothing to say of the range)
        for (u32 k = 0; k < 0x40; k++) out[k] = 0;
        *out_size = 0x40;
        return 0;
    }
    logSay("a storage's command "), logHex(cmd), logSay(": refused\n"), logFlush();
    return 0x2EE202;
}

/// A storage asked of fsp-srv by its data id (OpenDataStorageByDataId, 202:
/// the storage's kind, then the id): when the id is one of the added contents,
/// its image opened; the slot it is in, -1 when it isn't one of them (the
/// request goes to fsp-srv), or -2 when its image couldn't be opened.
static int aocOpenStorage(u64 id) {
    if (!aocHas(id)) return -1;
    char name[24];
    for (int k = 0; k < 16; k++) name[k] = "0123456789abcdef"[(id >> (60 - 4 * k)) & 15];
    name[16] = '.', name[17] = 'b', name[18] = 'i', name[19] = 'n', name[20] = 0;
    char p[0x301];
    aocPath(p, name);
    const Handle h = sd_open ? aocOpen(p, 1) : 0;
    const int slot = h ? saveSlot(SaveStorage, 0, h) : -1;
    if (h && slot < 0) svcCloseHandle(h);
    logSay("OpenDataStorageByDataId "), logHex(id), logSay(slot >= 0 ? ": served from the card\n" : ": its image couldn't be opened\n");
    logFlush();
    return slot >= 0 ? slot : -2;
}

/// A request to an added content's storage as a session of its own.
__attribute__((noinline)) static u32 aocSession(u8* m, u64 size, int user_buffer, u32 at) {
    HipcParsedRequest req = hipcParseRequest(m);
    const u8* d = saveData(m, &req);
    const u8* limit = m + (user_buffer ? size : 0x100);
    const u32 cmd = d + 16 <= limit && rd32(d) == SFCI ? rd32(d + 8) : ~0u;
    if (req.meta.type == 5 || req.meta.type == 7) {
        if (cmd == 3) return saveSend(m, size, save_slots[at].real, user_buffer);  // (how large a buffer: the file's to say)
        saveAnswerPlain(m, SAVE_NONE, 0);
        return 0;
    }
    u8 raw[16] = {0}, out[0x40];
    for (u32 k = 0; k < 16 && d + 16 + k < limit; k++) raw[k] = d[16 + k];
    u32 out_size = 0;
    const u32 result = aocStorage(m, &req, save_slots[at].real, cmd, raw, out, &out_size);
    saveAnswerPlain(m, result, 0);
    if (out_size) {  // (what the answer carries, after its result)
        for (u32 k = 0; k < out_size; k++) m[32 + k] = out[k];
        put32(m + 4, 6 + out_size / 4);
    }
    return 0;
}

/// A request to an added content's storage, an object in the game's fsp-srv domain.
__attribute__((noinline)) static u32 aocDomain(u8* m, const HipcParsedRequest* req, const u8* d, const u8* end, u32 at) {
    const u32 cmd = rd32(d + 24);
    u8 raw[16] = {0}, out[0x40];
    for (u32 k = 0; k < 16 && d + 32 + k < end; k++) raw[k] = d[32 + k];
    u32 out_size = 0;
    const u32 result = aocStorage(m, req, save_slots[at].real, cmd, raw, out, &out_size);
    saveAnswerDomain(m, result, out, out_size, 0);
    return 0;
}

/// A request the SDK sends, looked at for the saves. 1: answered here (*out is
/// what the system call returns); 0: not the module's.
__attribute__((noinline)) static int savesTry(u8* m, u64 size, u32 h, int user_buffer, u32* out) {
    if (!save_state && !aocCount()) return 0;
    const u32 type = rd32(m) & 0xFFFF;
    if (SAVE_HANDLE(h)) {  // the save's file system, or an added content's storage, as a session of its own
        const u32 at = h & 0xFFFF;
        if (type != 2 && at < SAVE_SLOTS && save_slots[at].kind == SaveStorage) {
            *out = aocSession(m, size, user_buffer, at);
            return 1;
        }
        if (type == 2 || at >= SAVE_SLOTS || save_slots[at].kind != SaveFs) {
            *out = 0xF601;
            return 1;
        }
        *out = saveSession(m, size, user_buffer, at);
        return 1;
    }
    if (type != 4 && type != 6) return 0;
    HipcParsedRequest req = hipcParseRequest(m);
    u8* d = saveData(m, &req);
    const u8* end = (const u8*)req.data.data_words + 4 * req.meta.num_data_words;
    if (end > m + (user_buffer ? size : 0x100) || d + 16 > end) return 0;
    // (a request to open a save brings nothing but its numbers: no buffer, no handle, no process id)
    const int bare = !(rd32(m) >> 16) && !(rd32(m + 4) >> 31);
    u64 lo, hi;
    int cache;
    if (rd32(d) == SFCI) {  // no domain
        const u32 cmd = rd32(d + 8);
        if (cmd == 202 && bare && d + 32 <= end && aocCount()) {  // OpenDataStorageByDataId: the kind, then the id
            const int slot = aocOpenStorage(rd64(d + 24));
            if (slot == -1) return 0;
            if (slot < 0) saveAnswerPlain(m, SAVE_NONE, 0);
            else saveAnswerPlain(m, 0, 0x50000000u | (u32)slot);
            *out = 0;
            return 1;
        }
        if (!save_state) return 0;
        if ((cmd != 51 && cmd != 53) || !bare || d + 16 + 0x48 > end || d + 16 + 0x48 + 16 < end || !saveAsked(d + 16, &lo, &hi, &cache)) return 0;
        const int user = save_state == 1 ? saveUser(lo, hi, cache) : -1;
        const int slot = user < 0 ? -1 : saveSlot(SaveFs, (u8)user, 0);
        if (slot < 0) saveAnswerPlain(m, SAVE_NONE, 0);
        else saveAnswerPlain(m, 0, 0x50000000u | (u32)slot);
        *out = 0;
        return 1;
    }
    if (d[0] == 2 && SAVE_OBJECT(rd32(d + 4))) {  // an object of the module's closed
        const u32 at = rd32(d + 4) & 0xFFFF;
        if (at < SAVE_SLOTS) {
            saveTake();
            const u8 kind = save_slots[at].kind;
            const Handle real = save_slots[at].real;
            save_slots[at].kind = SaveFree;
            saveGive();
            if (kind == SaveObject || kind == SaveStorage) svcCloseHandle(real);
        }
        zero(m, 0x100);
        *out = 0;
        return 1;
    }
    if (d[0] != 1 || d + 32 > end || rd32(d + 16) != SFCI) return 0;
    const u32 object = rd32(d + 4);
    if (SAVE_OBJECT(object)) {
        const u32 at = object & 0xFFFF;
        *out = at < SAVE_SLOTS && save_slots[at].kind == SaveStorage ? aocDomain(m, &req, d, end, at)
                                                                     : saveDomain(m, size, user_buffer, &req, d, object);
        return 1;
    }
    const u32 cmd = rd32(d + 24);
    if (cmd == 202 && bare && !d[1] && d + 48 <= end && aocCount()) {  // OpenDataStorageByDataId, in a domain
        const int slot = aocOpenStorage(rd64(d + 40));
        if (slot == -1) return 0;
        if (slot < 0) saveAnswerDomain(m, SAVE_NONE, 0, 0, 0);
        else saveAnswerDomain(m, 0, 0, 0, 0x4E580000u | (u32)slot);
        *out = 0;
        return 1;
    }
    if (!save_state) return 0;
    // (in a domain: no object brought, and the header's own count of what follows it: the request's 16 bytes and the 0x48)
    if ((cmd != 51 && cmd != 53) || !bare || d[1] || (d[2] | d[3] << 8) != 0x58 || d + 32 + 0x48 > end || !saveAsked(d + 32, &lo, &hi, &cache)) return 0;
    const int user = save_state == 1 ? saveUser(lo, hi, cache) : -1;
    const int slot = user < 0 ? -1 : saveSlot(SaveFs, (u8)user, 0);
    if (slot < 0) saveAnswerDomain(m, SAVE_NONE, 0, 0, 0);
    else saveAnswerDomain(m, 0, 0, 0, 0x4E580000u | (u32)slot);
    *out = 0;
    return 1;
}

#if defined(STANDIN_DIAG) && (STANDIN_DIAG == 7 || STANDIN_DIAG == 8 || STANDIN_DIAG == 9)
// (builds 7 to 9: build 6 without hooks.s. Its entries and trampolines are these, never run)
void standinEntry16(void) {}
void standinEntry12(void) {}
void standinEntry17(void) {}
void standinEntry18(void) {}
void standinEntry21(void) {}
void standinEntry22(void) {}
u32 standinTrampolines[64 * 4];
#if STANDIN_DIAG == 8
// (build 8: build 7 with its code made longer than a page, by instructions that do nothing and are never run)
__asm__(".section .text.pad8, \"ax\"\n"
        ".global standinPad8\n"
        ".hidden standinPad8\n"
        "standinPad8:\n"
        ".fill 1200, 4, 0xd503201f\n"
        ".previous\n");
extern const u32 standinPad8[];
#endif
#if STANDIN_DIAG == 9
// (build 9: build 7 with a few brk instructions in its code, never run, as the trampolines are before they are written)
__asm__(".section .text.pad9, \"ax\"\n"
        ".global standinPad9\n"
        ".hidden standinPad9\n"
        "standinPad9:\n"
        ".fill 16, 4, 0xd4200000\n"
        ".previous\n");
extern const u32 standinPad9[];
#endif
#endif
/// A patched system call: r holds x0-x7 in, and x0-x7 out.
__attribute__((visibility("hidden"))) void standinSvc(u64* r, u32 n) {
#if defined(STANDIN_DIAG) && (STANDIN_DIAG == 2 || STANDIN_DIAG >= 4)
    // (a test build: the calls are patched, and every one goes to the kernel as it came)
    switch (n) {
    case 0x21: r[0] = svcSendSyncRequest((Handle)r[0]); return;
    case 0x22: r[0] = svcSendSyncRequestWithUserBuffer((void*)r[0], r[1], (Handle)r[2]); return;
    case 0x16: r[0] = svcCloseHandle((Handle)r[0]); return;
    case 0x12: r[0] = svcClearEvent((Handle)r[0]); return;
    case 0x17: r[0] = svcResetSignal((Handle)r[0]); return;
    case 0x18: {
        s32 index = -1;
        r[0] = svcWaitSynchronization(&index, (const Handle*)r[1], (s32)r[2], r[3]);
        r[1] = (u64)(s64)index;
        return;
    }
    }
    return;
#endif
    switch (n) {
    case 0x21: {
        const u32 h = (u32)r[0];
        u32 saved = 0;
        if (STOOD_HANDLE(h)) r[0] = standinAnswer(tls(), h);
        else if (savesTry(tls(), 0x100, h, 0, &saved)) r[0] = saved;
        else r[0] = sendReal(tls(), 0x100, h, 0);
        return;
    }
    case 0x22: {
        const u32 h = (u32)r[2];
        u8* m = (u8*)r[0];
        u32 saved = 0;
        if (STOOD_HANDLE(h)) r[0] = standinAnswer(m, h);
        else if (r[1] >= 0x100 && savesTry(m, r[1], h, 1, &saved)) r[0] = saved;
        else r[0] = sendReal(m, r[1], h, 1);
        return;
    }
    case 0x16:
        if (SAVE_HANDLE(r[0])) {  // the save's file system closed: its place free again
            const u32 at = (u32)r[0] & 0xFFFF;
            if (at < SAVE_SLOTS) {
                saveTake();
                const u8 kind = save_slots[at].kind;
                const Handle real = save_slots[at].real;
                if (kind == SaveFs || kind == SaveStorage) save_slots[at].kind = SaveFree;
                saveGive();
                if (kind == SaveStorage) svcCloseHandle(real);
            }
            r[0] = 0;
            return;
        }
        r[0] = STOOD_HANDLE(r[0]) ? 0 : svcCloseHandle((Handle)r[0]);
        return;
    case 0x12:
        r[0] = STOOD_HANDLE(r[0]) ? 0 : svcClearEvent((Handle)r[0]);
        return;
    case 0x17:
        r[0] = STOOD_HANDLE(r[0]) ? 0 : svcResetSignal((Handle)r[0]);
        return;
    case 0x18: {  // in: x1 handles, w2 count, x3 timeout; out: w0 result, w1 index
        const u32* all = (const u32*)r[1];
        const s32 count = (s32)r[2];
        u32 real[64], place[64], used = 0, mine = 0;
        if (all && count > 0 && count <= 64) {
            for (s32 k = 0; k < count; k++) {
                if (STOOD_HANDLE(all[k])) mine++;
                else real[used] = all[k], place[used++] = (u32)k;
            }
        }
        s32 index = -1;
        if (mine && r[3] == ~0ull) {  // (no end: told once for each set of the module's handles)
            static u32 told_sets[32], told_n;
            u32 key = (u32)count * 2654435761u;
            for (s32 k = 0; k < count; k++)
                if (STOOD_HANDLE(all[k])) key ^= (u32)stood_of[all[k] & 1023].index * 40503u + (u32)k;
            u32 seen = 0;
            for (u32 k = 0; k < told_n && !seen; k++) seen = told_sets[k] == key;
            if (!seen && told_n < 32) {
                told_sets[told_n++] = key;
                logSay(used ? "a wait without end on the module's handles and " : "A WAIT WITHOUT END ON THE MODULE'S HANDLES ALONE (held for good), ");
                logHex(used), logSay(" of the kernel's; the module's are of:");
                for (s32 k = 0; k < count; k++)
                    if (STOOD_HANDLE(all[k])) logSay(" "), logSay(stood[stood_of[all[k] & 1023].index % STOOD].name);
                logSay("\n");
            }
        }
        logFlush();  // (a wait: the message buffer holds nothing)
        if (!mine) {
            r[0] = svcWaitSynchronization(&index, (const Handle*)all, count, r[3]);
            r[1] = (u64)(s64)index;
            return;
        }
        // The module's handles never signal: the wait goes on for the
        // kernel's alone (with none, until its time is up).
        const u32 rc = svcWaitSynchronization(&index, (const Handle*)real, (s32)used, r[3]);
        r[0] = rc;
        r[1] = !rc && index >= 0 && (u32)index < used ? place[index] : (u64)(s64)index;
        return;
    }
    }
}

// ---- installing -----------------------------------------------------------

static u32 svcWord(u32 n) { return 0xD4000001u | n << 5; }
static int branchFits(u64 from, u64 to) {
    const s64 offset = (s64)(to - from);
    return offset >= -0x8000000LL && offset < 0x8000000LL && !(offset & 3);
}
static u32 branch(u64 from, u64 to, int link) {
    return (link ? 0x94000000u : 0x14000000u) | ((u32)((s64)(to - from) >> 2) & 0x3FFFFFFu);
}

static Result openRo(Service* ro) {
    if (!nnSmInitialize || !nnSmFinalize || !nnSmGetServiceHandle)
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    Result rc = nnSmInitialize();
    if (R_FAILED(rc)) return rc;
    static const char Name[] = "ldr:ro";
    Handle session = INVALID_HANDLE;
    rc = nnSmGetServiceHandle(&session, Name, sizeof(Name) - 1);
    nnSmFinalize();
    if (R_SUCCEEDED(rc)) serviceCreate(ro, session);
    return rc;
}

static struct {
    KaihenCodeWrite writes[MAX_SITES];
    u32 tramp_payload[2 * 4 * MAX_SITES];
    u32 site_payload[2 * MAX_SITES];
    u64 sites[MAX_SITES];
    u32 numbers[MAX_SITES];
} work;

#ifdef STANDIN_DIAG
static u32 diag_found, diag_rc_ro = 0xFFFFFFFF, diag_rc_attach = 0xFFFFFFFF, diag_rc_tramp = 0xFFFFFFFF, diag_rc_sites = 0xFFFFFFFF;
static u64 diag_site, diag_tramp;
#endif
/// 1 when the SDK's calls were patched (both writes done); 0 when the game is left as it is.
static int install(void) {
    // The SDK's code: the region that holds its SM client.
    MemoryInfo info = {0};
    u32 page = 0;
    if (!nnSmGetServiceHandle ||
        R_FAILED(svcQueryMemory(&info, &page, (u64)(uintptr_t)nnSmGetServiceHandle)) ||
        info.perm != Perm_Rx || !info.size)
        return 0;
    static const u32 numbers[] = {0x21, 0x22, 0x16, 0x12, 0x17, 0x18};
    void (*const entries[])(void) = {standinEntry21, standinEntry22, standinEntry16,
                                     standinEntry12, standinEntry17, standinEntry18};
    const u32* code = (const u32*)(uintptr_t)info.addr;
    const u64 words = info.size / 4;
    u32 found = 0;
    for (u64 k = 0; k < words; k++) {
        const u32 word = code[k];
        if ((word & 0xFFE0001Fu) != 0xD4000001u) continue;
        const u32 n = (word >> 5) & 0xFFFF;
        u32 which = 0;
        while (which < 6 && numbers[which] != n) which++;
        if (which == 6) continue;
        if (found == MAX_SITES) return 0;  // more than expected: leave the game as it is
        work.sites[found] = info.addr + k * 4;
        work.numbers[found++] = which;
    }
    if (!found) return 0;

    const u64 tramp = (u64)(uintptr_t)standinTrampolines;
    for (u32 k = 0; k < found; k++) {
        const u64 t = tramp + 16 * k;
        const u64 entry = (u64)(uintptr_t)entries[work.numbers[k]];
        if (!branchFits(work.sites[k], t) || !branchFits(t + 12, work.sites[k] + 4) ||
            !branchFits(t + 4, entry))
            return 0;
    }

    Service ro;
#ifdef STANDIN_DIAG
    diag_found = found, diag_site = work.sites[0], diag_tramp = tramp;
    diag_rc_ro = openRo(&ro);
    if (R_FAILED(diag_rc_ro)) return 0;
    diag_rc_attach = kaihenAttachProcess(&ro);
    if (R_FAILED(diag_rc_attach)) {
        serviceClose(&ro);
        return 0;
    }
#else
    if (R_FAILED(openRo(&ro))) return 0;
    if (R_FAILED(kaihenAttachProcess(&ro))) {
        serviceClose(&ro);
        return 0;
    }
#endif
    // The trampolines first, in one range: brk until now.
    u32* tp = work.tramp_payload;
    for (u32 k = 0; k < 4 * found; k++) *tp++ = 0xD4200000u;
    for (u32 k = 0; k < found; k++) {
        const u64 t = tramp + 16 * k;
        *tp++ = 0xA9BF7BFDu;  // stp x29, x30, [sp, #-16]!
        *tp++ = branch(t + 4, (u64)(uintptr_t)entries[work.numbers[k]], 1);
        *tp++ = 0xA8C17BFDu;  // ldp x29, x30, [sp], #16
        *tp++ = branch(t + 12, work.sites[k] + 4, 0);
    }
    work.writes[0] = (KaihenCodeWrite){tramp, 16 * found, KaihenCodeWriteFlag_CheckExpected};
    Result rc = kaihenWriteCode(&ro, work.writes, 1, work.tramp_payload, 2 * 16 * found, 0);
#ifdef STANDIN_DIAG
    diag_rc_tramp = rc;
    if (STANDIN_DIAG == 5) {  // (the trampolines alone: the SDK's code isn't written)
        serviceClose(&ro);
        return 0;
    }
#endif
    if (R_SUCCEEDED(rc)) {
        // Then each call: its own instruction expected, a branch to its
        // trampoline written.
        for (u32 k = 0; k < found; k++) {
            work.writes[k] = (KaihenCodeWrite){work.sites[k], 4, KaihenCodeWriteFlag_CheckExpected};
            work.site_payload[2 * k] = svcWord(numbers[work.numbers[k]]);
            work.site_payload[2 * k + 1] = branch(work.sites[k], tramp + 16 * k, 0);
        }
        rc = kaihenWriteCode(&ro, work.writes, found, work.site_payload, 8 * found, 0);
#ifdef STANDIN_DIAG
        diag_rc_sites = rc;
#endif
    }
    serviceClose(&ro);
    return R_SUCCEEDED(rc);
}

/// The SD card opened for the saves, when the installing tool set their
/// folder: through RO and HEN, as a game's description has no SD permission.
static void savesOpen(void) {
    const int saves = standinSaves.dir[0] != 0;
    if (!saves && !aocCount() && !standinLog.path[0]) return;
    if (saves) save_state = 2;
    Service ro = {0}, hen = {0}, root = {0}, sd = {0};
    if (R_FAILED(openRo(&ro))) return;
    if (R_FAILED(kaihenAttachProcess(&ro))) {
        serviceClose(&ro);
        return;
    }
    Result rc = kaihenOpenHomebrewSession(&ro, &hen);
    serviceClose(&ro);
    if (R_FAILED(rc)) return;
    Handle root_handle = INVALID_HANDLE;
    rc = henGetFilesystemRoot(&hen, &root_handle);
    serviceClose(&hen);
    if (R_FAILED(rc)) return;
    serviceCreate(&root, root_handle);
    rc = serviceDispatch(&root, 18, .out_num_objects = 1, .out_objects = &sd);  // OpenSdCardFileSystem
    serviceClose(&root);
    if (R_FAILED(rc)) return;
    save_sd = sd.session;
    sd_open = 1;
    logSay("nx2-flow's stand-in: started; saves from the card: "), logSay(saves ? "yes" : "no");
    logSay(", added contents: "), logHex(aocCount());
    if (aocCount()) logSay(", from "), logHex(standinAoc.ids[0]);
    logSay("\n"), logFlush();
    if (!saves) return;
    save_state = 1;
    char dir[sizeof standinSaves.dir];
    for (u32 k = 0; k < sizeof dir; k++) dir[k] = standinSaves.dir[k];
    dir[sizeof dir - 1] = 0;
    saveMkdir(dir);
}

#if defined(STANDIN_SDPROBE) || (defined(STANDIN_DIAG) && (STANDIN_DIAG == 4 || STANDIN_DIAG == 5))
// ---- a test build: does a game's module reach the SD card through HEN? ------
// (make SDPROBE=1.) A game's description has no SD card permission, but RO
// gives a module a HEN session (kaihenOpenHomebrewSession on an attached
// ldr:ro session), and HEN a clone of its file system root, with full access
// (henGetFilesystemRoot). This asks for each in turn and opens the SD card
// with it (fsp-srv OpenSdCardFileSystem, 18). What each step answered is
// written to sdmc:/nx2/standin-sd-probe.txt, which is the proof it got
// there: saves and add-on content could then be served from the card
// (SAVES.md, ADDONS.md). When the card isn't reached nothing can be written,
// so the game's start is held 6 seconds times the number of the step that
// failed (1 ldr:ro, 2 attach, 3 HEN session, 4 file system root, 5 SD card,
// 6 the file), to be told by the clock. Nothing else is touched.
static char probe_text[4096];
static u32 probe_used;
static void probeSay(const char* s) {
    for (; *s && probe_used < sizeof probe_text - 1; s++) probe_text[probe_used++] = *s;
}
static void probeHex(const char* what, u32 v) {
    probeSay(what);
    probeSay("0x");
    for (int shift = 28; shift >= 0; shift -= 4) {
        const char digit[2] = {"0123456789abcdef"[(v >> shift) & 15], 0};
        probeSay(digit);
    }
    probeSay("\n");
}
__attribute__((unused)) static void sdProbe(void) {
    u32 step = 0;
    Service ro = {0}, hen = {0}, root = {0}, sd = {0}, file = {0};
    Result rc = openRo(&ro);
    probeSay("standin SD probe: a game's module reaching the SD card through HEN\n");
    probeHex("ldr:ro through the SDK's sm: ", rc);
    if (R_FAILED(rc)) goto held;
    step = 1;
    rc = kaihenAttachProcess(&ro);
    probeHex("ldr:ro AttachProcess: ", rc);
    if (R_FAILED(rc)) {
        serviceClose(&ro);
        goto held;
    }
    step = 2;
    rc = kaihenOpenHomebrewSession(&ro, &hen);
    probeHex("ldr:ro GetHomebrewSession (a HEN session): ", rc);
    serviceClose(&ro);
    if (R_FAILED(rc)) goto held;
    step = 3;
    Handle root_handle = INVALID_HANDLE;
    rc = henGetFilesystemRoot(&hen, &root_handle);
    probeHex("HEN GetFilesystemRoot: ", rc);
    serviceClose(&hen);
    if (R_FAILED(rc)) goto held;
    serviceCreate(&root, root_handle);
    step = 4;
    rc = serviceDispatch(&root, 18, .out_num_objects = 1, .out_objects = &sd);
    probeHex("fsp-srv OpenSdCardFileSystem: ", rc);
    serviceClose(&root);
    if (R_FAILED(rc)) goto held;
    step = 5;
    probeSay("the SD card is open from inside the game: saves and add-on content can be served from it\n");
    static char path[0x301] = "/nx2/standin-sd-probe.txt";
    const struct {
        u32 option;
        u64 size;
    } make = {0, 0};
    serviceDispatch(&sd, 1, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
                    .buffers = {{path, sizeof path}});  // DeleteFile (an earlier report)
    serviceDispatchIn(&sd, 0, make, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
                      .buffers = {{path, sizeof path}});  // CreateFile
    const u32 mode = FsOpenMode_Write | FsOpenMode_Append;
    rc = serviceDispatchIn(&sd, 8, mode, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
                           .buffers = {{path, sizeof path}}, .out_num_objects = 1, .out_objects = &file);  // OpenFile
    if (R_SUCCEEDED(rc)) {
        const struct {
            u32 option;
            u32 pad;
            s64 offset;
            u64 size;
        } write = {FsWriteOption_Flush, 0, 0, probe_used};
        rc = serviceDispatchIn(&file, 1, write, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In | SfBufferAttr_HipcMapTransferAllowsNonSecure},
                               .buffers = {{probe_text, probe_used}});  // Write
        serviceClose(&file);
        if (R_SUCCEEDED(rc)) step = 6;
    }
    serviceClose(&sd);
held:
    if (step < 6) svcSleepThread(6000000000ull * (step + 1));
}
#endif
#if defined(STANDIN_DIAG) && (STANDIN_DIAG == 4 || STANDIN_DIAG == 5)
// (builds 4 and 5: what the memory at an address is, for the report: its block's start and size, permission, type and attribute)
static void diagMemory(const char* what, u64 at) {
    MemoryInfo info = {0};
    u32 page = 0;
    const Result rc = svcQueryMemory(&info, &page, at);
    probeSay(what);
    probeSay("\n");
    probeHex("  query: ", rc);
    probeHex("  at (high): ", (u32)(at >> 32));
    probeHex("  at (low): ", (u32)at);
    probeHex("  block (high): ", (u32)(info.addr >> 32));
    probeHex("  block (low): ", (u32)info.addr);
    probeHex("  size (high): ", (u32)(info.size >> 32));
    probeHex("  size (low): ", (u32)info.size);
    probeHex("  perm: ", info.perm);
    probeHex("  type: ", info.type);
    probeHex("  attr: ", info.attr);
}
// (the card opened before anything is patched, through RO and HEN, and kept: the reports are then written by the module's own
// system calls, whatever became of the SDK's)
static Service diag_sd;
static u32 diagOpenSd(void) {
    Service ro = {0}, hen = {0}, root = {0};
    Result rc = openRo(&ro);
    if (R_FAILED(rc)) return rc;
    rc = kaihenAttachProcess(&ro);
    if (R_SUCCEEDED(rc)) rc = kaihenOpenHomebrewSession(&ro, &hen);
    serviceClose(&ro);
    if (R_FAILED(rc)) return rc;
    Handle root_handle = INVALID_HANDLE;
    rc = henGetFilesystemRoot(&hen, &root_handle);
    serviceClose(&hen);
    if (R_FAILED(rc)) return rc;
    serviceCreate(&root, root_handle);
    rc = serviceDispatch(&root, 18, .out_num_objects = 1, .out_objects = &diag_sd);  // OpenSdCardFileSystem
    serviceClose(&root);
    return rc;
}
// what was said so far, written to a file of the card (made anew)
static void diagWrite(const char* name) {
    static char path[0x301];
    u32 k = 0;
    for (; name[k] && k < sizeof path - 1; k++) path[k] = name[k];
    for (u32 z = k; z < sizeof path; z++) path[z] = 0;
    Service file = {0};
    const struct {
        u32 option;
        u64 size;
    } make = {0, 0};
    serviceDispatch(&diag_sd, 1, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{path, sizeof path}});
    serviceDispatchIn(&diag_sd, 0, make, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In}, .buffers = {{path, sizeof path}});
    const u32 mode = FsOpenMode_Write | FsOpenMode_Append;
    if (R_FAILED(serviceDispatchIn(&diag_sd, 8, mode, .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
                                   .buffers = {{path, sizeof path}}, .out_num_objects = 1, .out_objects = &file)))
        return;
    const struct {
        u32 option;
        u32 pad;
        s64 offset;
        u64 size;
    } write = {FsWriteOption_Flush, 0, 0, probe_used};
    serviceDispatchIn(&file, 1, write, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In | SfBufferAttr_HipcMapTransferAllowsNonSecure},
                      .buffers = {{probe_text, probe_used}});
    serviceClose(&file);
}
#endif

/// rtld runs this (DT_INIT) after it relocated the game's modules, before the
/// game's main.
__attribute__((visibility("hidden"))) void standinInit(void) {
#ifdef STANDIN_DIAG
    // (test builds, make DIAG=n. 1: the module is loaded and does nothing. 2: the SDK's calls are patched and each goes to the
    // kernel as it came; no service is stood in for and no saves are served. 3: RO is opened and the process attached, nothing
    // written. The saves' folder is never read by these: the tool is to swap the saves, with its option off)
    (void)standinAllowed.count, (void)standinSaves.title;  // (read, so that both stay in the file for the tool to find)
    // (a test build serves no saves: a game whose tool left them to the module is ended here, before it can save into the
    // title's own)
    if (standinSaves.dir[0]) svcExitProcess();
#if STANDIN_DIAG == 2
    install();
#elif STANDIN_DIAG == 4 || STANDIN_DIAG == 5
    // (4: as 2, with a report on the card of what the memory was before and after and what each write answered,
    // sdmc:/nx2/standin-sd-probe.txt. 5: the same with the trampolines written and the SDK's code left alone)
    const u64 sdk = (u64)(uintptr_t)nnSmGetServiceHandle;
    probeSay(STANDIN_DIAG == 5 ? "standin diag 5 (trampolines only)\n" : "standin diag 4 (patched, passed through)\n");
    const u32 sd_rc = diagOpenSd();
    if (sd_rc) {  // (no card, no report: held, so that it shows)
        svcSleepThread(8000000000ull);
        return;
    }
    diagMemory("before: the SDK's code", sdk);
    diagMemory("before: the trampolines", (u64)(uintptr_t)standinTrampolines);
    diagWrite("/nx2/standin-diag-1.txt");  // (before anything is written to the code)
    const int done = install();
    probeHex("install: ", (u32)done);
    probeHex("sites found: ", diag_found);
    probeHex("ldr:ro: ", diag_rc_ro);
    probeHex("attach: ", diag_rc_attach);
    probeHex("write, trampolines: ", diag_rc_tramp);
    probeHex("write, sites: ", diag_rc_sites);
    diagMemory("after: the SDK's code (the same address)", sdk);
    if (diag_site) {
        diagMemory("after: the first patched call", diag_site);
        probeHex("  its word now: ", rd32((const volatile u8*)(uintptr_t)diag_site));
    }
    diagMemory("after: the trampolines", diag_tramp ? diag_tramp : (u64)(uintptr_t)standinTrampolines);
    if (diag_tramp) {
        const volatile u8* t = (const volatile u8*)(uintptr_t)diag_tramp;
        probeHex("  its words now: ", rd32(t));
        probeHex("  ", rd32(t + 4));
        probeHex("  ", rd32(t + 8));
        probeHex("  ", rd32(t + 12));
    }
    diagWrite("/nx2/standin-diag-2.txt");  // (after the writes, before any patched call is made)
    // (then one of the SDK's patched calls, on purpose: sm asked for a session)
    probeSay("a patched call is made now (the SDK's sm)\n");
    diagWrite("/nx2/standin-diag-3.txt");
    Handle again = INVALID_HANDLE;
    Result call = nnSmInitialize();
    probeHex("sm Initialize: ", call);
    if (R_SUCCEEDED(call)) {
        static const char Name[] = "ldr:ro";
        call = nnSmGetServiceHandle(&again, Name, sizeof(Name) - 1);
        probeHex("sm GetServiceHandle: ", call);
        nnSmFinalize();
        if (R_SUCCEEDED(call)) svcCloseHandle(again);
    }
    probeSay("the patched calls came back\n");
    diagWrite("/nx2/standin-diag-4.txt");
#elif STANDIN_DIAG >= 6 && STANDIN_DIAG <= 9
    // (6: all of build 2's code and data in the file, and at run time only what build 3 does: whether a game that closes with
    // build 2 closes for what the module holds, as it is loaded, or for what it does)
    static volatile int never;
    Service ro6 = {0};
    if (R_SUCCEEDED(openRo(&ro6))) {
        kaihenAttachProcess(&ro6);
        serviceClose(&ro6);
    }
    if (never) install();
#if STANDIN_DIAG == 8
    if (never) never = (int)standinPad8[0];  // (kept in the file)
#endif
#if STANDIN_DIAG == 9
    if (never) never = (int)standinPad9[0];
#endif
#elif STANDIN_DIAG == 3
    Service ro = {0};
    if (R_SUCCEEDED(openRo(&ro))) {
        kaihenAttachProcess(&ro);
        serviceClose(&ro);
    }
#endif
    return;
#endif
    const int patched = install();
    // (the saves were to be served from the card, so the tool didn't swap them: with the SDK's calls not patched the game would
    // save into the title's own. Ended here instead, before its main; the tool's option is to be turned off for this game)
    if (standinSaves.dir[0] && !patched) svcExitProcess();
    savesOpen();
#ifdef STANDIN_SDPROBE
    sdProbe();
#endif
}
