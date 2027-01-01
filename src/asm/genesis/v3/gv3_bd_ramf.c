/* Persistent knowledge records, provenance and reconstruction on existing RAMF.
   Does not replace RAMF. 50 MiB is an efficiency target, not a ceiling. */
#include "gv3_bd_ramf.h"
#include "gv3_digest.h"
#include "gv3_gsr.h"
#include "gv3_intel.h"

#define BD_MAGIC 0x31524442u
#define BD_RAMF_VERSIONS 16
#define BD_RAMF_STORE_MAX (64u << 20)

typedef struct {
    u32 magic, kind, key_n, src_n, act_n, prv_n, pay_n, reserved;
    u64 ingested;
    u8 src_sha[32], pay_sha[32];
} BdHdr;

static wchar_t g_root[1024], g_mind[1100], g_cat[1100], g_volpath[BD_RAMF_VOL_MAX][1100];
static RamfStore *g_vol[BD_RAMF_VOL_MAX];
static u32 g_nvol, g_open;
static char g_keys[BD_RAMF_REC_MAX][BD_RAMF_KEYMAX + 1];
static u32 g_nkeys;
static u64 g_ingested, g_payload;

static void zcpy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void catw(wchar_t *d, u32 cap, const wchar_t *a, const wchar_t *b) {
    u32 i = 0;
    if (!d || !cap) return;
    while (a && a[i] && i + 1 < cap) { d[i] = a[i]; i++; }
    if (b) {
        u32 j = 0;
        while (b[j] && i + 1 < cap) d[i++] = b[j++];
    }
    d[i] = 0;
}
static void hex32(const u8 *d, char hex[65]) {
    static const char *xd = "0123456789abcdef";
    u32 i;
    if (!hex) return;
    for (i = 0; i < 32; i++) { hex[i * 2] = xd[d[i] >> 4]; hex[i * 2 + 1] = xd[d[i] & 15]; }
    hex[64] = 0;
}
static int unhex32(const char *hex, u8 *out) {
    u32 i;
    if (!hex || !out) return 0;
    for (i = 0; i < 32; i++) {
        int hi = hex[i * 2], lo = hex[i * 2 + 1], a, b;
        if (hi >= '0' && hi <= '9') a = hi - '0';
        else if (hi >= 'a' && hi <= 'f') a = hi - 'a' + 10;
        else if (hi >= 'A' && hi <= 'F') a = hi - 'A' + 10;
        else return 0;
        if (lo >= '0' && lo <= '9') b = lo - '0';
        else if (lo >= 'a' && lo <= 'f') b = lo - 'a' + 10;
        else if (lo >= 'A' && lo <= 'F') b = lo - 'A' + 10;
        else return 0;
        out[i] = (u8)((a << 4) | b);
    }
    return hex[64] == 0;
}
static void utoa32(u32 v, char *o) {
    char t[12]; u32 i = 12, n;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    n = 12 - i;
    gv_copy(o, t + i, n); o[n] = 0;
}
static int token(const char *s, u32 max) {
    u32 n, i;
    if (!s) return 0;
    n = gv_len(s);
    if (!n || n > max) return 0;
    for (i = 0; i < n; i++) if ((u8)s[i] <= ' ' || s[i] == 127) return 0;
    return 1;
}
static int ensure_dir(const wchar_t *p) {
    if (CreateDirectoryW(p, 0)) return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}
static u64 file_bytes(const wchar_t *p) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &d)) return 0;
    return ((u64)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}
static int key_ok(const char *key) { return token(key, BD_RAMF_KEYMAX); }
static int known_key(const char *key) {
    u32 i;
    for (i = 0; i < g_nkeys; i++) if (gv_eq(g_keys[i], key)) return 1;
    return 0;
}
static int remember(const char *key) {
    if (known_key(key)) return 1;
    if (g_nkeys >= BD_RAMF_REC_MAX) return 0;
    zcpy(g_keys[g_nkeys], sizeof g_keys[0], key);
    g_nkeys++;
    return 1;
}

static void vol_name(u32 i, wchar_t *out) {
    wchar_t tail[32];
    u32 n = 0, v = i;
    catw(out, 1100, g_root, L"\\knowledge");
    if (!i) { catw(out, 1100, out, L".ramf"); return; }
    tail[n++] = L'.';
    tail[n++] = L'v';
    if (v >= 10) tail[n++] = (wchar_t)(L'0' + (v / 10));
    tail[n++] = (wchar_t)(L'0' + (v % 10));
    tail[n++] = L'.'; tail[n++] = L'r'; tail[n++] = L'a'; tail[n++] = L'm'; tail[n++] = L'f';
    tail[n] = 0;
    catw(out, 1100, out, tail);
}

static int save_catalog(void) {
    u8 *buf; u32 i, o = 0, cap; u64 ver = 0; int rc;
    cap = 16 + g_nkeys * (BD_RAMF_KEYMAX + 2);
    buf = (u8 *)gv_alloc(cap);
    if (!buf) return GV3_OOM;
    buf[o++] = 'B'; buf[o++] = 'D'; buf[o++] = 'C'; buf[o++] = '1'; buf[o++] = '\n';
    for (i = 0; i < g_nkeys; i++) {
        u32 k = 0;
        while (g_keys[i][k]) buf[o++] = (u8)g_keys[i][k++];
        buf[o++] = '\n';
    }
    rc = RAMF_SetActor(g_vol[0], "bd09", "catalog");
    if (!rc) rc = RAMF_Begin(g_vol[0]);
    if (!rc) rc = RAMF_Write(g_vol[0], "bd09.idx", buf, o);
    if (!rc) rc = RAMF_Commit(g_vol[0], &ver);
    else if (g_vol[0]) RAMF_Abort(g_vol[0]);
    gv_free(buf);
    return rc;
}

static int load_catalog(void) {
    u32 n = 0, i = 0, k; u8 *b; int rc;
    g_nkeys = 0;
    rc = RAMF_Read(g_vol[0], 0, "bd09.idx", 0, 0, &n);
    if (rc == GV3_FAIL) return 0;
    if (rc && rc != GV3_CAPACITY) return rc;
    b = (u8 *)gv_alloc((u64)n + 1);
    if (!b) return GV3_OOM;
    rc = RAMF_Read(g_vol[0], 0, "bd09.idx", b, n, &n);
    if (rc) { gv_free(b); return rc; }
    b[n] = 0;
    if (n < 5 || b[0] != 'B' || b[1] != 'D' || b[2] != 'C' || b[3] != '1') { gv_free(b); return GV3_CORRUPT; }
    i = 5;
    while (i < n) {
        char key[BD_RAMF_KEYMAX + 1];
        k = 0;
        while (i < n && b[i] != '\n' && k < BD_RAMF_KEYMAX) key[k++] = (char)b[i++];
        key[k] = 0;
        if (i < n && b[i] == '\n') i++;
        if (k && !remember(key)) { gv_free(b); return GV3_CAPACITY; }
    }
    gv_free(b);
    return 0;
}

static int open_vol(u32 i, int create) {
    int err = 0;
    if (i >= BD_RAMF_VOL_MAX) return GV3_CAPACITY;
    if (g_vol[i]) return 0;
    vol_name(i, g_volpath[i]);
    if (!create && GetFileAttributesW(g_volpath[i]) == INVALID_FILE_ATTRIBUTES) return GV3_FAIL;
    g_vol[i] = RAMF_Open(g_volpath[i], BD_RAMF_VERSIONS, BD_RAMF_STORE_MAX, &err);
    if (!g_vol[i]) return err ? err : GV3_IO;
    if (i + 1 > g_nvol) g_nvol = i + 1;
    return 0;
}

static int fetch_raw(const char *key, u8 **out, u32 *n, u32 *voli) {
    u32 i, cap; int rc;
    *out = 0; *n = 0;
    for (i = 0; i < g_nvol; i++) {
        rc = RAMF_Read(g_vol[i], 0, key, 0, 0, &cap);
        if (rc == GV3_FAIL) continue;
        if (rc && rc != GV3_CAPACITY) return rc;
        *out = (u8 *)gv_alloc((u64)cap + 1);
        if (!*out) return GV3_OOM;
        rc = RAMF_Read(g_vol[i], 0, key, *out, cap, n);
        if (rc) { gv_free(*out); *out = 0; return rc; }
        if (voli) *voli = i;
        return 0;
    }
    return GV3_FAIL;
}

static int decode(const u8 *raw, u32 n, BdRamfMeta *meta, const u8 **pay, u32 *payn) {
    BdHdr h; u32 o; u8 d[32];
    if (!raw || n < sizeof h) return GV3_CORRUPT;
    gv_copy(&h, raw, sizeof h);
    if (h.magic != BD_MAGIC || !h.kind || h.kind > BD_K_MODEL) return GV3_CORRUPT;
    if (h.key_n > BD_RAMF_KEYMAX || h.src_n >= BD_RAMF_PATHMAX) return GV3_CORRUPT;
    if (h.act_n > BD_RAMF_WHOMAX || h.prv_n > BD_RAMF_WHOMAX) return GV3_CORRUPT;
    o = sizeof h;
    if ((u64)o + h.key_n + h.src_n + h.act_n + h.prv_n + h.pay_n != n) return GV3_CORRUPT;
    gv_sha(raw + o + h.key_n + h.src_n + h.act_n + h.prv_n, h.pay_n, d);
    if (!gv_same(d, h.pay_sha, 32)) return GV3_CORRUPT;
    if (meta) {
        gv_zero(meta, sizeof *meta);
        gv_copy(meta->key, raw + o, h.key_n); meta->key[h.key_n] = 0; o += h.key_n;
        gv_copy(meta->source, raw + o, h.src_n); meta->source[h.src_n] = 0; o += h.src_n;
        gv_copy(meta->actor, raw + o, h.act_n); meta->actor[h.act_n] = 0; o += h.act_n;
        gv_copy(meta->provenance, raw + o, h.prv_n); meta->provenance[h.prv_n] = 0; o += h.prv_n;
        meta->kind = h.kind; meta->payload_len = h.pay_n; meta->ingested_bytes = h.ingested;
        hex32(h.src_sha, meta->source_sha);
        hex32(h.pay_sha, meta->payload_sha);
        if (pay) *pay = raw + o;
        if (payn) *payn = h.pay_n;
    } else {
        if (pay) *pay = raw + sizeof h + h.key_n + h.src_n + h.act_n + h.prv_n;
        if (payn) *payn = h.pay_n;
    }
    return 0;
}

static int write_vol(u32 i, const char *key, const u8 *raw, u32 n, const char *actor, const char *prov, u64 *ver) {
    int rc;
    rc = RAMF_SetActor(g_vol[i], actor, prov);
    if (rc) return rc;
    rc = RAMF_Begin(g_vol[i]);
    if (rc) return rc;
    rc = RAMF_Write(g_vol[i], key, raw, n);
    if (rc) { RAMF_Abort(g_vol[i]); return rc; }
    rc = RAMF_Commit(g_vol[i], ver);
    return rc;
}

int gv3_bd_ramf_open(const wchar_t *root, int *err) {
    u32 n, i; int rc;
    if (err) *err = GV3_ARGS;
    if (!root || g_open) return GV3_ARGS;
    n = GetFullPathNameW(root, 1024, g_root, 0);
    if (!n || n >= 1024) return GV3_ARGS;
    if (!ensure_dir(g_root)) { if (err) *err = GV3_IO; return GV3_IO; }
    catw(g_mind, 1100, g_root, L"\\mind");
    catw(g_cat, 1100, g_root, L"\\catalog.ramf");
    if (!ensure_dir(g_mind)) { if (err) *err = GV3_IO; return GV3_IO; }
    gv_zero(g_vol, sizeof g_vol);
    g_nvol = 0; g_nkeys = 0; g_ingested = 0; g_payload = 0;
    rc = open_vol(0, 1);
    if (rc) { if (err) *err = rc; return rc; }
    for (i = 1; i < BD_RAMF_VOL_MAX; i++) {
        vol_name(i, g_volpath[i]);
        if (GetFileAttributesW(g_volpath[i]) == INVALID_FILE_ATTRIBUTES) break;
        rc = open_vol(i, 0);
        if (rc) { gv3_bd_ramf_close(); if (err) *err = rc; return rc; }
    }
    rc = load_catalog();
    if (rc) { gv3_bd_ramf_close(); if (err) *err = rc; return rc; }
    if (!gv3_intel_bind(g_mind)) { gv3_bd_ramf_close(); if (err) *err = GV3_IO; return GV3_IO; }
    if (gv3_gsr_init() != GSR_OK) { gv3_bd_ramf_close(); if (err) *err = GV3_FAIL; return GV3_FAIL; }
    g_open = 1;
    if (err) *err = 0;
    return 0;
}

void gv3_bd_ramf_close(void) {
    u32 i;
    for (i = 0; i < BD_RAMF_VOL_MAX; i++) {
        if (g_vol[i]) RAMF_Close(g_vol[i]);
        g_vol[i] = 0;
    }
    g_nvol = 0; g_nkeys = 0; g_open = 0;
}

int gv3_bd_ramf_put(const char *key, u32 kind, const void *payload, u32 n,
                    const char *source, const char *source_sha, u64 ingested,
                    const char *actor, const char *prov) {
    BdHdr h; u8 *raw; u32 kn, sn, an, pn, total, vol; u64 ver = 0; int rc;
    if (!g_open || !key_ok(key) || !kind || kind > BD_K_MODEL) return GV3_ARGS;
    if (n && !payload) return GV3_ARGS;
    if (n > BD_RAMF_PAYLOAD_MAX) return GV3_CAPACITY;
    if (!token(actor, BD_RAMF_WHOMAX) || !token(prov, BD_RAMF_WHOMAX)) return GV3_ARGS;
    kn = gv_len(key);
    sn = source ? gv_len(source) : 0;
    an = gv_len(actor); pn = gv_len(prov);
    if (sn >= BD_RAMF_PATHMAX) return GV3_ARGS;
    gv_zero(&h, sizeof h);
    h.magic = BD_MAGIC; h.kind = kind; h.key_n = kn; h.src_n = sn;
    h.act_n = an; h.prv_n = pn; h.pay_n = n; h.ingested = ingested;
    if (source_sha && source_sha[0] && !unhex32(source_sha, h.src_sha)) return GV3_ARGS;
    gv_sha(payload ? payload : "", n, h.pay_sha);
    total = (u32)sizeof h + kn + sn + an + pn + n;
    raw = (u8 *)gv_alloc(total);
    if (!raw) return GV3_OOM;
    gv_copy(raw, &h, sizeof h);
    gv_copy(raw + sizeof h, key, kn);
    if (sn) gv_copy(raw + sizeof h + kn, source, sn);
    gv_copy(raw + sizeof h + kn + sn, actor, an);
    gv_copy(raw + sizeof h + kn + sn + an, prov, pn);
    if (n) gv_copy(raw + sizeof h + kn + sn + an + pn, payload, n);
    rc = GV3_CAPACITY;
    for (vol = 0; vol < BD_RAMF_VOL_MAX; vol++) {
        if (!g_vol[vol]) {
            rc = open_vol(vol, 1);
            if (rc) break;
        }
        rc = write_vol(vol, key, raw, total, actor, prov, &ver);
        if (rc != GV3_CAPACITY) break;
    }
    gv_free(raw);
    if (rc) return rc;
    if (!remember(key)) return GV3_CAPACITY;
    rc = save_catalog();
    if (rc) return rc;
    g_ingested += ingested;
    g_payload += n;
    return 0;
}

int gv3_bd_ramf_get(const char *key, void *out, u32 cap, u32 *n, BdRamfMeta *meta) {
    u8 *raw = 0; u32 rn = 0, pn = 0, i; const u8 *pay = 0; int rc; BdRamfMeta m;
    if (!g_open || !key_ok(key)) return GV3_ARGS;
    rc = fetch_raw(key, &raw, &rn, 0);
    if (rc) return rc;
    rc = decode(raw, rn, &m, &pay, &pn);
    if (rc) { gv_free(raw); return rc; }
    m.ramf_version = RAMF_Head(g_vol[0]);
    for (i = 0; i < g_nvol; i++) if (RAMF_Head(g_vol[i]) > m.ramf_version) m.ramf_version = RAMF_Head(g_vol[i]);
    if (n) *n = pn;
    if (meta) *meta = m;
    if (pn > cap || (!out && pn)) { gv_free(raw); return GV3_CAPACITY; }
    if (pn && out) gv_copy(out, pay, pn);
    gv_free(raw);
    return 0;
}

int gv3_bd_ramf_ingest_path(const char *path, const char *actor, const char *prov) {
    wchar_t *w; char sha[65], digest[8192], key[BD_RAMF_KEYMAX + 1];
    char magic[5]; u64 bytes = 0; u32 got = 0, kind; int rc;
    if (!g_open || !path || !token(actor, BD_RAMF_WHOMAX) || !token(prov, BD_RAMF_WHOMAX)) return GV3_ARGS;
    w = gv_wide(path);
    if (!w) return GV3_OOM;
    if (!gd_read_magic(w, magic, &bytes) || !gd_hash_file(w, sha)) { gv_free(w); return GV3_IO; }
    digest[0] = 0;
    if (!gv3_digest_one(g_mind, path, digest, sizeof digest) || !digest[0]) { gv_free(w); return GV3_FAIL; }
    gv_free(w);
    key[0] = 'd'; key[1] = '.';
    gv_copy(key + 2, sha, 16); key[18] = 0;
    kind = (magic[0] == 'G' && magic[1] == 'G' && magic[2] == 'U' && magic[3] == 'F') ? BD_K_MODEL : BD_K_DIGEST;
    rc = gv3_bd_ramf_put(key, kind, digest, gv_len(digest), path, sha, bytes, actor, prov);
    if (rc) return rc;
    if (kind == BD_K_DIGEST) {
        char *text; wchar_t *w2 = gv_wide(path);
        text = w2 ? gv_read(w2, 1u << 20, &got) : 0;
        gv_free(w2);
        if (text) {
            /* Attribute extracted facts to this source only. */
            u32 i = 0;
            while (i < got) {
                char prev[48], prev2[48], word[48], line[128], fkey[BD_RAMF_KEYMAX + 1];
                u32 k = 0, ln = 0;
                prev[0] = prev2[0] = 0;
                while (i < got) {
                    k = 0;
                    while (i < got && !((text[i] >= 'A' && text[i] <= 'Z') || (text[i] >= 'a' && text[i] <= 'z') ||
                                        (text[i] >= '0' && text[i] <= '9') || text[i] == '_' || text[i] == '-')) i++;
                    if (i >= got) break;
                    while (i < got && k + 1 < sizeof word &&
                           ((text[i] >= 'A' && text[i] <= 'Z') || (text[i] >= 'a' && text[i] <= 'z') ||
                            (text[i] >= '0' && text[i] <= '9') || text[i] == '_' || text[i] == '-')) {
                        char c = text[i++];
                        word[k++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
                    }
                    while (i < got && ((text[i] >= 'A' && text[i] <= 'Z') || (text[i] >= 'a' && text[i] <= 'z') ||
                                       (text[i] >= '0' && text[i] <= '9') || text[i] == '_' || text[i] == '-')) i++;
                    word[k] = 0;
                    if (prev[0] && prev2[0] && prev[0] == 'i' && prev[1] == 's' && !prev[2] &&
                        word[0] >= '0' && word[0] <= '9') {
                        u8 d[32]; char hx[65];
                        line[0] = 0; ln = 0;
                        {
                            const char *p = "fact ";
                            while (*p) line[ln++] = *p++;
                        }
                        k = 0; while (prev2[k]) line[ln++] = prev2[k++];
                        line[ln++] = ' ';
                        k = 0; while (word[k]) line[ln++] = word[k++];
                        line[ln] = 0;
                        gv_sha(line, ln, d); hex32(d, hx);
                        fkey[0] = 'f'; fkey[1] = '.'; gv_copy(fkey + 2, hx, 16); fkey[18] = 0;
                        if (gv3_bd_ramf_put(fkey, BD_K_FACT, line, ln, path, sha, 0, actor, prov)) {
                            gv_free(text); return GV3_FAIL;
                        }
                    }
                    zcpy(prev2, sizeof prev2, prev);
                    zcpy(prev, sizeof prev, word);
                }
            }
            gv_free(text);
        }
    }
    return 0;
}

int gv3_bd_ramf_retain_principle(u32 gsr_id, const char *source, const char *actor, const char *prov) {
    GsrRule r; u8 buf[GSR_RETAIN_MAX]; u32 n = 0; char key[BD_RAMF_KEYMAX + 1]; char sha[65]; u8 d[32];
    if (!g_open || !gsr_id) return GV3_ARGS;
    if (gv3_gsr_lookup_id(gsr_id, &r) != GSR_OK) return GV3_FAIL;
    if (gv3_gsr_retain_buf(&r, buf, GSR_RETAIN_MAX, &n) != GSR_OK) return GV3_FAIL;
    gv_sha(buf, n, d); hex32(d, sha);
    key[0] = 'p'; key[1] = '.';
    utoa32(gsr_id, key + 2);
    return gv3_bd_ramf_put(key, BD_K_PRINCIPLE, buf, n, source ? source : "gsr", sha, n, actor, prov);
}

int gv3_bd_ramf_restore_principle(const char *key, void *rule_out) {
    u8 *pay; u32 n = 0; BdRamfMeta m; GsrRule live, got; int rc;
    pay = (u8 *)gv_alloc(GSR_RETAIN_MAX);
    if (!pay) return GV3_OOM;
    rc = gv3_bd_ramf_get(key, pay, GSR_RETAIN_MAX, &n, &m);
    if (rc) { gv_free(pay); return rc; }
    if (m.kind != BD_K_PRINCIPLE) { gv_free(pay); return GV3_ARGS; }
    if (gv3_gsr_restore_buf(pay, n, &got) != GSR_OK) { gv_free(pay); return GV3_CORRUPT; }
    gv_free(pay);
    if (gv3_gsr_lookup_id(got.id, &live) != GSR_OK) return GV3_FAIL;
    if (rule_out) gv_copy(rule_out, &live, sizeof live);
    return 0;
}

static void putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (t[i] && *n + 1 < cap) out[(*n)++] = t[i++];
    if (out && cap) out[*n] = 0;
}
static void puts_(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}

int gv3_bd_ramf_reconstruct(char *out, u32 cap, u32 *nrec) {
    u32 i, n = 0, rec = 0;
    if (!g_open || !out || cap < 32) return GV3_ARGS;
    out[0] = 0;
    puts_(out, cap, &n, "BD09_RECONSTRUCT\n");
    for (i = 0; i < g_nkeys; i++) {
        BdRamfMeta m; u32 pn = 0; u8 *pay; int rc;
        rc = gv3_bd_ramf_get(g_keys[i], 0, 0, &pn, &m);
        if (rc && rc != GV3_CAPACITY) return rc;
        pay = (u8 *)gv_alloc((u64)pn + 1);
        if (!pay) return GV3_OOM;
        rc = gv3_bd_ramf_get(g_keys[i], pay, pn, &pn, &m);
        if (rc) { gv_free(pay); return rc; }
        pay[pn] = 0;
        puts_(out, cap, &n, "REC key="); puts_(out, cap, &n, m.key);
        puts_(out, cap, &n, " kind="); putu(out, cap, &n, m.kind);
        puts_(out, cap, &n, " source="); puts_(out, cap, &n, m.source);
        puts_(out, cap, &n, " sha="); puts_(out, cap, &n, m.source_sha);
        puts_(out, cap, &n, " actor="); puts_(out, cap, &n, m.actor);
        puts_(out, cap, &n, " prov="); puts_(out, cap, &n, m.provenance);
        puts_(out, cap, &n, " ingested="); putu(out, cap, &n, m.ingested_bytes);
        puts_(out, cap, &n, "\n");
        if (m.kind == BD_K_FACT || m.kind == BD_K_DIGEST || m.kind == BD_K_MODEL) {
            u32 k;
            for (k = 0; k < pn && n + 1 < cap; k++) {
                char c = (char)pay[k];
                out[n++] = (c == '\r') ? '\n' : c;
            }
            if (n && out[n - 1] != '\n' && n + 1 < cap) out[n++] = '\n';
            out[n] = 0;
        } else if (m.kind == BD_K_PRINCIPLE) {
            GsrRule r;
            if (gv3_gsr_restore_buf(pay, pn, &r) != GSR_OK) { gv_free(pay); return GV3_CORRUPT; }
            puts_(out, cap, &n, "principle "); puts_(out, cap, &n, r.name);
            puts_(out, cap, &n, " canon="); puts_(out, cap, &n, r.canon); puts_(out, cap, &n, "\n");
        }
        puts_(out, cap, &n, "ENDREC\n");
        gv_free(pay);
        rec++;
    }
    if (nrec) *nrec = rec;
    return rec ? 0 : GV3_FAIL;
}

int gv3_bd_ramf_stats(BdRamfStats *st) {
    u32 i; u64 intel = 0; wchar_t ip[1100];
    if (!g_open || !st) return GV3_ARGS;
    gv_zero(st, sizeof *st);
    st->volumes = g_nvol;
    st->records = g_nkeys;
    for (i = 0; i < g_nvol; i++) {
        st->retained_bytes += file_bytes(g_volpath[i]);
        if (RAMF_Head(g_vol[i]) > st->ramf_head) st->ramf_head = RAMF_Head(g_vol[i]);
    }
    catw(ip, 1100, g_mind, L"\\intel.acq");
    intel = file_bytes(ip);
    st->retained_bytes += intel;
    /* Catalog is inside volume 0, already counted in the RAMF file size. */
    for (i = 0; i < g_nkeys; i++) {
        BdRamfMeta m; u32 n = 0;
        if (gv3_bd_ramf_get(g_keys[i], 0, 0, &n, &m) == GV3_CAPACITY || n) {
            st->payload_bytes += m.payload_len;
            st->ingested_bytes += m.ingested_bytes;
        }
    }
    st->over_efficiency_target = st->retained_bytes > BD_RAMF_EFFICIENCY_TARGET;
    (void)g_ingested; (void)g_payload;
    return 0;
}

int gv3_bd_ramf_backup(void) {
    u32 i; int rc = 0;
    if (!g_open) return GV3_ARGS;
    for (i = 0; i < g_nvol; i++) {
        rc = RAMF_Backup(g_vol[i]);
        if (rc) return rc;
    }
    return 0;
}
