/* Persist independently verified corrections, compositions and mechanisms.
   Later processes reload the RAMF skill store. Duplicate capability keys
   receive no extra credit. Unverified records are refused. */
#include "gv3_correct.h"
#include "gv3_skill_memory.h"
#include "gv3_intel.h"
#include "gv3_acquire.h"

#define SK_KEY 95
#define SK_SPEC 240
#define SK_PROV 64
#define SK_GROW 16
#define SK_FILEMAX 52428800u

typedef struct {
    u32 kind;
    u32 verified;
    u32 credit;
    char key[SK_KEY + 1];
    char spec[SK_SPEC];
    char prov[SK_PROV];
} SkRec;

static wchar_t g_root[MAX_PATH], g_acq[MAX_PATH], g_ramf[MAX_PATH], g_tmp[MAX_PATH];
static SkRec *g_rec;
static u32 g_nrec, g_cap;
static u64 g_bytes;

static void whyset(char *why, u32 cap, const char *s) {
    u32 i = 0;
    if (!why || !cap) return;
    while (s && s[i] && i + 1 < cap) { why[i] = s[i]; i++; }
    why[i] = 0;
}

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int same_text(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return !a[i] && !b[i];
}

static void copy_field(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static void join_leaf(wchar_t *out, u32 cap, const wchar_t *root, const wchar_t *leaf) {
    u32 i = 0, k = 0;
    if (!out || !cap) return;
    out[0] = 0;
    if (!root) return;
    while (root[i] && i + 1 < cap) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\' && out[i - 1] != L'/' && i + 1 < cap) out[i++] = L'\\';
    while (leaf && leaf[k] && i + 1 < cap) out[i++] = leaf[k++];
    out[i] = 0;
}

static void path_of(void) {
    join_leaf(g_acq, MAX_PATH, g_root, L"correct.acq");
    join_leaf(g_ramf, MAX_PATH, g_root, L"skill.ramf");
    join_leaf(g_tmp, MAX_PATH, g_root, L"correct.acq.tmp");
}

static int kind_ok(u32 kind) {
    return kind == GV3_SKILL_CORRECTION || kind == GV3_SKILL_COMPOSITION || kind == GV3_SKILL_MECHANISM;
}

static int text_ok(const char *s, u32 max) {
    u32 n = slen(s), i;
    if (!n || n > max) return 0;
    for (i = 0; i < n; i++) if ((u8)s[i] < 32 || s[i] == 127) return 0;
    return 1;
}

static int rec_ready(u32 need) {
    SkRec *nrec;
    u32 ncap, i;
    if (need <= g_cap) return 1;
    ncap = g_cap ? g_cap : SK_GROW;
    while (ncap < need) {
        if (ncap > 0x7FFFFFFFu / 2) return 0;
        ncap *= 2;
    }
    nrec = (SkRec *)gv_alloc((u64)ncap * sizeof(SkRec));
    if (!nrec) return 0;
    gv_zero(nrec, (u64)ncap * sizeof(SkRec));
    for (i = 0; i < g_nrec; i++) nrec[i] = g_rec[i];
    gv_free(g_rec);
    g_rec = nrec;
    g_cap = ncap;
    return 1;
}

static int find_rec(u32 kind, const char *key) {
    u32 i;
    if (!key) return -1;
    for (i = 0; i < g_nrec; i++)
        if (g_rec[i].kind == kind && same_text(g_rec[i].key, key)) return (int)i;
    return -1;
}

static u32 rec_bytes(const SkRec *r) {
    if (!r) return 0;
    return slen(r->key) + slen(r->spec) + slen(r->prov) + 32;
}

static void recount_bytes(void) {
    u32 i;
    g_bytes = 0;
    for (i = 0; i < g_nrec; i++) g_bytes += rec_bytes(&g_rec[i]);
}

static int putb(char *buf, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        buf[(*n)++] = *s++;
    }
    return 1;
}

static int putu(char *buf, u32 cap, u32 *n, u32 v) {
    char t[12];
    u32 i = 12;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    while (i < 12) {
        if (*n + 1 >= cap) return 0;
        buf[(*n)++] = t[i++];
    }
    return 1;
}

static u32 serialize(char *buf, u32 cap) {
    u32 n = 0, i;
    if (!buf || cap < 8) return 0;
    if (!putb(buf, cap, &n, "SKM1\n")) return 0;
    for (i = 0; i < g_nrec; i++) {
        if (!g_rec[i].verified) continue;
        if (!putb(buf, cap, &n, "kind ") || !putu(buf, cap, &n, g_rec[i].kind) || !putb(buf, cap, &n, "\n")) return 0;
        if (!putb(buf, cap, &n, "key ") || !putb(buf, cap, &n, g_rec[i].key) || !putb(buf, cap, &n, "\n")) return 0;
        if (!putb(buf, cap, &n, "spec ") || !putb(buf, cap, &n, g_rec[i].spec) || !putb(buf, cap, &n, "\n")) return 0;
        if (!putb(buf, cap, &n, "prov ") || !putb(buf, cap, &n, g_rec[i].prov) || !putb(buf, cap, &n, "\n")) return 0;
        if (!putb(buf, cap, &n, "verified 1\ncredit 1\n")) return 0;
    }
    buf[n] = 0;
    return n;
}

static int parse_u32(const char *s, u32 *out) {
    u64 v = 0;
    if (!s || !gv_u64(s, &v) || v > 0xFFFFFFFFu) return 0;
    *out = (u32)v;
    return 1;
}

static int insert_loaded(u32 kind, const char *key, const char *spec, const char *prov, u32 verified) {
    int id;
    if (!kind_ok(kind) || !text_ok(key, SK_KEY) || !verified) return 0;
    id = find_rec(kind, key);
    if (id >= 0) return 1;
    if (!rec_ready(g_nrec + 1)) return 0;
    gv_zero(&g_rec[g_nrec], sizeof(SkRec));
    g_rec[g_nrec].kind = kind;
    g_rec[g_nrec].verified = 1;
    g_rec[g_nrec].credit = 1;
    copy_field(g_rec[g_nrec].key, SK_KEY + 1, key);
    copy_field(g_rec[g_nrec].spec, SK_SPEC, spec && spec[0] ? spec : key);
    copy_field(g_rec[g_nrec].prov, SK_PROV, prov);
    g_nrec++;
    return 1;
}

static void parse_skm(char *text) {
    char *c = text, *line;
    u32 kind = 0, verified = 0, credit = 0, have = 0;
    char key[SK_KEY + 1], spec[SK_SPEC], prov[SK_PROV];
    key[0] = spec[0] = prov[0] = 0;
    while ((line = gv_line(&c)) != 0) {
        if (gv_starts(line, "kind ")) {
            if (have) insert_loaded(kind, key, spec, prov, verified);
            kind = 0; verified = 0; credit = 0; have = 0;
            key[0] = spec[0] = prov[0] = 0;
            parse_u32(line + 5, &kind);
        } else if (gv_starts(line, "key ")) {
            copy_field(key, SK_KEY + 1, line + 4);
            have = 1;
        } else if (gv_starts(line, "spec ")) {
            copy_field(spec, SK_SPEC, line + 5);
        } else if (gv_starts(line, "prov ")) {
            copy_field(prov, SK_PROV, line + 5);
        } else if (gv_starts(line, "verified ")) {
            parse_u32(line + 9, &verified);
        } else if (gv_starts(line, "credit ")) {
            parse_u32(line + 7, &credit);
            (void)credit;
        }
    }
    if (have) insert_loaded(kind, key, spec, prov, verified);
}

static void parse_acq(char *text) {
    char *c = text, *line;
    char rule[SK_SPEC], key[SK_KEY + 1], prov[SK_PROV];
    int slot = 0;
    rule[0] = key[0] = prov[0] = 0;
    while ((line = gv_line(&c)) != 0) {
        if (gv_starts(line, "rule ")) {
            if (slot) insert_loaded(GV3_SKILL_CORRECTION, key, rule, prov, 1);
            copy_field(rule, SK_SPEC, line + 5);
            copy_field(key, SK_KEY + 1, line + 5);
            prov[0] = 0;
            slot = key[0] ? 1 : 0;
        } else if (gv_starts(line, "prov ") && slot) {
            copy_field(prov, SK_PROV, line + 5);
        }
    }
    if (slot) insert_loaded(GV3_SKILL_CORRECTION, key, rule, prov, 1);
}

static int load_ramf(void) {
    RamfStore *s;
    int err = 0, rc;
    char *buf;
    u32 n = 0;
    if (!g_ramf[0]) return 0;
    s = RAMF_Open(g_ramf, 8, SK_FILEMAX, &err);
    if (!s) return 0;
    buf = (char *)gv_alloc((u64)SK_FILEMAX + 1);
    if (!buf) { RAMF_Close(s); return 0; }
    rc = RAMF_Read(s, RAMF_Head(s), "verified", buf, SK_FILEMAX, &n);
    RAMF_Close(s);
    if (rc) { gv_free(buf); return 0; }
    buf[n] = 0;
    parse_skm(buf);
    gv_free(buf);
    return 1;
}

static int load_acq(void) {
    u32 n = 0;
    char *text;
    if (!g_acq[0]) return 0;
    text = gv_read(g_acq, SK_FILEMAX, &n);
    if (!text) return 0;
    parse_acq(text);
    gv_free(text);
    return 1;
}

static void load_store(void) {
    g_nrec = 0;
    g_bytes = 0;
    path_of();
    if (!g_root[0]) return;
    if (!load_ramf()) load_acq();
    else load_acq();
    recount_bytes();
}

static int save_acq(void) {
    char *buf;
    u32 n = 0, i;
    int ok;
    buf = (char *)gv_alloc(SK_FILEMAX);
    if (!buf) return 0;
    buf[0] = 0;
    for (i = 0; i < g_nrec; i++) {
        if (g_rec[i].kind != GV3_SKILL_CORRECTION || !g_rec[i].verified) continue;
        if (!putb(buf, SK_FILEMAX, &n, "rule ") || !putb(buf, SK_FILEMAX, &n, g_rec[i].key) || !putb(buf, SK_FILEMAX, &n, "\n")) {
            gv_free(buf); return 0;
        }
        if (!putb(buf, SK_FILEMAX, &n, "prov ") || !putb(buf, SK_FILEMAX, &n, g_rec[i].prov) || !putb(buf, SK_FILEMAX, &n, "\n")) {
            gv_free(buf); return 0;
        }
    }
    path_of();
    ok = gv_replace(g_acq, g_tmp, buf, n);
    gv_free(buf);
    return ok;
}

static int save_ramf(const char *blob, u32 n) {
    RamfStore *s;
    int err = 0, rc;
    if (!g_ramf[0] || !blob) return 0;
    s = RAMF_Open(g_ramf, 8, SK_FILEMAX, &err);
    if (!s) return 0;
    if (RAMF_SetActor(s, "genesis", "skill-memory") != 0) { RAMF_Close(s); return 0; }
    if (RAMF_Begin(s) != 0) { RAMF_Close(s); return 0; }
    rc = RAMF_Write(s, "verified", blob, n);
    if (rc) { RAMF_Abort(s); RAMF_Close(s); return 0; }
    rc = RAMF_Commit(s, 0);
    if (!rc) RAMF_Backup(s);
    RAMF_Close(s);
    return rc == 0;
}

static int save_store(void) {
    char *blob;
    u32 n;
    blob = (char *)gv_alloc(SK_FILEMAX);
    if (!blob) return 0;
    n = serialize(blob, SK_FILEMAX);
    if (!n || n > SK_FILEMAX) { gv_free(blob); return 0; }
    if (!save_ramf(blob, n)) { gv_free(blob); return 0; }
    gv_free(blob);
    /* Correction sidecar stays readable for existing correction listing. */
    return save_acq();
}

static int retain_at(u32 kind, const char *key, const char *spec, const char *prov, char *why, u32 cap) {
    int id;
    u32 extra;
    if (why && cap) why[0] = 0;
    if (!kind_ok(kind) || !text_ok(key, SK_KEY)) {
        whyset(why, cap, "no verified capability key is available to retain");
        return 0;
    }
    if (spec && spec[0] && !text_ok(spec, SK_SPEC - 1)) {
        whyset(why, cap, "verified specification is unusable");
        return 0;
    }
    if (g_root[0] && !g_nrec) load_store();
    if (!g_root[0]) {
        whyset(why, cap, "skill memory is not bound");
        return 0;
    }
    id = find_rec(kind, key);
    if (id >= 0) {
        /* Same capability: keep the original credit of one. */
        if (spec && spec[0]) copy_field(g_rec[id].spec, SK_SPEC, spec);
        if (prov && prov[0]) copy_field(g_rec[id].prov, SK_PROV, prov);
        g_rec[id].verified = 1;
        g_rec[id].credit = 1;
        recount_bytes();
        if (!save_store()) {
            whyset(why, cap, "cannot persist the verified capability");
            return 0;
        }
        return 1;
    }
    extra = slen(key) + slen(spec && spec[0] ? spec : key) + slen(prov) + 32;
    if (g_bytes + extra + gv3_intel_bytes() + gv3_acquire_bytes() > GV3_SKILL_KNOW_BYTES) {
        whyset(why, cap, "retained knowledge would exceed the 52428800 byte target");
        return 0;
    }
    if (!rec_ready(g_nrec + 1)) {
        whyset(why, cap, "verified skill capacity exhausted; existing verified skills were not overwritten");
        return 0;
    }
    gv_zero(&g_rec[g_nrec], sizeof(SkRec));
    g_rec[g_nrec].kind = kind;
    g_rec[g_nrec].verified = 1;
    g_rec[g_nrec].credit = 1;
    copy_field(g_rec[g_nrec].key, SK_KEY + 1, key);
    copy_field(g_rec[g_nrec].spec, SK_SPEC, spec && spec[0] ? spec : key);
    copy_field(g_rec[g_nrec].prov, SK_PROV, prov);
    g_nrec++;
    recount_bytes();
    if (!save_store()) {
        g_nrec--;
        recount_bytes();
        whyset(why, cap, "cannot persist the verified capability");
        return 0;
    }
    return 1;
}

int gv3_correct_bind(const wchar_t *root) {
    u32 i = 0;
    if (!root) return 0;
    while (root[i] && i + 1 < MAX_PATH) { g_root[i] = root[i]; i++; }
    g_root[i] = 0;
    CreateDirectoryW(g_root, 0);
    load_store();
    return 1;
}

int gv3_skill_memory_reload(void) {
    if (!g_root[0]) return 0;
    load_store();
    return 1;
}

int gv3_skill_memory_retain(const char *rule, const char *prov, char *why, u32 cap) {
    char key[SK_KEY + 1];
    if (why && cap) why[0] = 0;
    if (!rule || !rule[0]) {
        whyset(why, cap, "no verified correction is available to retain");
        return 0;
    }
    copy_field(key, SK_KEY + 1, rule);
    if (!key[0]) {
        whyset(why, cap, "no verified correction is available to retain");
        return 0;
    }
    return retain_at(GV3_SKILL_CORRECTION, key, rule, prov, why, cap);
}

int gv3_skill_memory_has(const char *rule) {
    char key[SK_KEY + 1];
    if (g_root[0] && !g_nrec) load_store();
    if (!rule) return 0;
    copy_field(key, SK_KEY + 1, rule);
    return find_rec(GV3_SKILL_CORRECTION, key) >= 0;
}

u32 gv3_skill_memory_list(char *out, u32 cap) {
    u32 n = 0, i, k;
    if (!out || cap < 8) return 0;
    out[0] = 0;
    if (g_root[0] && !g_nrec) load_store();
    if (!g_nrec) return 0;
    for (i = 0; i < g_nrec; i++) {
        if (g_rec[i].kind != GV3_SKILL_CORRECTION) continue;
        k = 0;
        while (g_rec[i].key[k] && n + 1 < cap) out[n++] = g_rec[i].key[k++];
        if (n + 1 < cap) out[n++] = '\n';
    }
    out[n] = 0;
    return n;
}

u32 gv3_correct_retained(void) {
    u32 i, n = 0;
    if (g_root[0] && !g_nrec) load_store();
    for (i = 0; i < g_nrec; i++) if (g_rec[i].kind == GV3_SKILL_CORRECTION && g_rec[i].verified) n++;
    return n;
}

int gv3_skill_memory_retain_verified(u32 kind, const char *key, const char *spec,
    const char *prov, int verified, char *why, u32 cap) {
    if (why && cap) why[0] = 0;
    if (!verified) {
        whyset(why, cap, "unverified conclusions are not retained as verified");
        return 0;
    }
    return retain_at(kind, key, spec, prov, why, cap);
}

int gv3_skill_memory_has_kind(u32 kind, const char *key) {
    if (g_root[0] && !g_nrec) load_store();
    return find_rec(kind, key) >= 0;
}

int gv3_skill_memory_lookup(u32 kind, const char *key, char *spec, u32 scap, char *prov, u32 pcap) {
    int id;
    if (g_root[0] && !g_nrec) load_store();
    id = find_rec(kind, key);
    if (id < 0) return 0;
    if (spec && scap) copy_field(spec, scap, g_rec[id].spec);
    if (prov && pcap) copy_field(prov, pcap, g_rec[id].prov);
    return 1;
}

u32 gv3_skill_memory_list_kind(u32 kind, char *out, u32 cap) {
    u32 n = 0, i, k;
    if (!out || cap < 8) return 0;
    out[0] = 0;
    if (g_root[0] && !g_nrec) load_store();
    for (i = 0; i < g_nrec; i++) {
        if (g_rec[i].kind != kind || !g_rec[i].verified) continue;
        k = 0;
        while (g_rec[i].key[k] && n + 1 < cap) out[n++] = g_rec[i].key[k++];
        if (n + 1 < cap) out[n++] = '\n';
    }
    out[n] = 0;
    return n;
}

u32 gv3_skill_memory_credit(void) {
    u32 i, n = 0;
    if (g_root[0] && !g_nrec) load_store();
    for (i = 0; i < g_nrec; i++) if (g_rec[i].verified && g_rec[i].credit) n += g_rec[i].credit;
    return n;
}

u64 gv3_skill_memory_bytes(void) {
    if (g_root[0] && !g_nrec) load_store();
    return g_bytes;
}

u64 gv3_skill_memory_capacity(void) {
    return GV3_SKILL_KNOW_BYTES;
}
