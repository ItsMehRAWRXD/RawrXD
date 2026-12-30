/* Versioned RAMF store with rollback, an expert registry and an audit trail.
   One file holds every retained version and the hash-chained audit trail, so a
   write and its audit entry become durable together through one atomic replace.
   A named mutex serializes access across threads and processes. */
#include "gv3.h"


#define MAGIC 0x31544C4156464D52ull
#define MAX_VERSIONS 256
#define MAX_BYTES (64u << 20)
#define MAX_AUDIT 4096
#define MAX_ENTRIES 4096
#define KEYMAX 63
#define WHOMAX 47
#define FILEMAX (MAX_BYTES + (4u << 20))

enum { E_DATA = 1, E_EXPERT = 2 };
enum { OP_WRITE = 1, OP_DELETE, OP_COMMIT, OP_ROLLBACK, OP_EVICT, OP_EXPERT_ADD, OP_EXPERT_DEL };
static const char *const opname[] = { "?", "write", "delete", "commit", "rollback", "evict", "expert-add", "expert-remove" };

typedef struct {
    u64 magic;
    u32 format, maxVersions, maxBytes, nVersions;
    u32 nAudit, reserved;
    u64 head, auditSeq, total;
    u8 anchor[32];          /* chain digest preceding the oldest retained audit entry */
    u8 sum[32];             /* SHA-256 of the file with this field zeroed */
} Hdr;
typedef struct { u64 id, parent, source, time, off; u32 len, count; } Ver;
typedef struct {
    u64 seq, time, version, arg;
    u32 op, pid;
    char actor[WHOMAX + 1], prov[WHOMAX + 1], key[KEYMAX + 1];
    u8 digest[32], chain[32];
} Audit;
typedef struct { u32 kind, klen, len, reserved; } Ent;
typedef struct { u32 kind, len; char key[KEYMAX + 1]; const u8 *data; } Item;

struct RamfStore {
    HANDLE mutex;
    wchar_t path[1024], tmp[1100], bak[1100];
    u32 maxVersions, maxBytes;
    char actor[WHOMAX + 1], prov[WHOMAX + 1];
    u8 *img;
    /* Open transaction. */
    int tx;
    u32 nItems, used, nOps;
    Item items[MAX_ENTRIES];
    Audit ops[256];
    u8 *arena;
};

static Hdr *H(RamfStore *s) { return (Hdr *)s->img; }
static Ver *V(RamfStore *s) { return (Ver *)(s->img + sizeof(Hdr)); }
static Audit *AU(RamfStore *s) { return (Audit *)(s->img + sizeof(Hdr) + H(s)->nVersions * sizeof(Ver)); }

static u64 now(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return (u64)f.dwHighDateTime << 32 | f.dwLowDateTime; }

static int text(char *d, const char *s, u32 max) {
    u32 n, i;
    if (!s) return 0;
    n = gv_len(s);
    if (!n || n > max) return 0;
    for (i = 0; i < n; i++) if ((u8)s[i] <= ' ' || s[i] == 127) return 0;
    memset(d, 0, max + 1); memcpy(d, s, n);
    return 1;
}
static int terminated(const char *s, u32 max) { return s[max] == 0; }

static void filesum(u8 *img, u8 *out) {
    static const u8 zero[32]; GvSha c; u64 off = (u64)(((Hdr *)img)->sum - img);
    gv_sha_init(&c); gv_sha_add(&c, img, off); gv_sha_add(&c, zero, 32);
    gv_sha_add(&c, img + off + 32, ((Hdr *)img)->total - off - 32); gv_sha_end(&c, out);
}
static void chainsum(const u8 *prev, const Audit *a, u8 *out) {
    GvSha c; gv_sha_init(&c); gv_sha_add(&c, prev, 32); gv_sha_add(&c, a, sizeof(Audit) - 32); gv_sha_end(&c, out);
}

static int lock(RamfStore *s) {
    DWORD r = WaitForSingleObject(s->mutex, 60000);
    /* An abandoned mutex is safe: the file is only ever replaced atomically. */
    return r == WAIT_OBJECT_0 || r == WAIT_ABANDONED;
}
static int unlock(RamfStore *s, int rc) { ReleaseMutex(s->mutex); return rc; }

/* Walks one version's entries. Returns 0 when malformed. */
static int entries(const u8 *p, u32 len, u32 count, Item *out) {
    u32 o = 0, i;
    for (i = 0; i < count; i++) {
        Ent e;
        if (len - o < sizeof e) return 0;
        memcpy(&e, p + o, sizeof e); o += sizeof e;
        if ((e.kind != E_DATA && e.kind != E_EXPERT) || !e.klen || e.klen > KEYMAX || e.reserved) return 0;
        if ((u64)e.klen + e.len > len - o) return 0;
        if (e.kind == E_EXPERT && e.len != sizeof(RamfExpert)) return 0;
        if (out) {
            out[i].kind = e.kind; out[i].len = e.len;
            memset(out[i].key, 0, sizeof out[i].key); memcpy(out[i].key, p + o, e.klen);
            out[i].data = p + o + e.klen;
        }
        o += e.klen + e.len;
    }
    return o == len;
}

static int valid(u8 *img, u32 n) {
    Hdr *h = (Hdr *)img; Ver *v = (Ver *)(img + sizeof(Hdr)); Audit *a; u8 d[32]; u64 off; u32 i;
    if (n < sizeof(Hdr) || h->magic != MAGIC || h->format != 1 || h->total != n) return 0;
    if (!h->maxVersions || h->maxVersions > MAX_VERSIONS || !h->maxBytes || h->maxBytes > MAX_BYTES) return 0;
    if (h->nVersions > h->maxVersions || h->nAudit > MAX_AUDIT) return 0;
    off = sizeof(Hdr) + (u64)h->nVersions * sizeof(Ver) + (u64)h->nAudit * sizeof(Audit);
    if (off > n) return 0;
    filesum(img, d);
    if (!gv_same(d, h->sum, 32)) return 0;
    a = (Audit *)(img + sizeof(Hdr) + h->nVersions * sizeof(Ver));
    memcpy(d, h->anchor, 32);
    for (i = 0; i < h->nAudit; i++) {
        if (a[i].seq != h->auditSeq - h->nAudit + i + 1 || !a[i].op || a[i].op > OP_EXPERT_DEL) return 0;
        if (!terminated(a[i].actor, WHOMAX) || !terminated(a[i].prov, WHOMAX) || !terminated(a[i].key, KEYMAX)) return 0;
        chainsum(d, &a[i], d);
        if (!gv_same(d, a[i].chain, 32)) return 0;
    }
    for (i = 0; i < h->nVersions; i++) {
        if (v[i].off != off || v[i].len > n - off || v[i].count > MAX_ENTRIES) return 0;
        if (v[i].id != h->head - h->nVersions + i + 1) return 0;
        if (!entries(img + off, v[i].len, v[i].count, 0)) return 0;
        off += v[i].len;
    }
    return off == n;
}

/* Loads the current image. An absent file is an empty store. */
static int load(RamfStore *s) {
    u32 n = 0; Hdr *h;
    gv_free(s->img); s->img = 0;
    if (GetFileAttributesW(s->path) == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND) return GV3_IO;
        h = (Hdr *)gv_alloc(sizeof(Hdr));
        if (!h) return GV3_OOM;
        h->magic = MAGIC; h->format = 1; h->maxVersions = s->maxVersions; h->maxBytes = s->maxBytes; h->total = sizeof(Hdr);
        s->img = (u8 *)h;
        return 0;
    }
    s->img = (u8 *)gv_read(s->path, FILEMAX, &n);
    if (!s->img) return GV3_IO;
    if (!valid(s->img, n)) { gv_free(s->img); s->img = 0; return GV3_CORRUPT; }
    return 0;
}

static Ver *find(RamfStore *s, u64 id) {
    Hdr *h = H(s);
    if (!h->nVersions) return 0;
    if (!id) id = h->head;
    if (id > h->head || id <= h->head - h->nVersions) return 0;
    return V(s) + (id - (h->head - h->nVersions) - 1);
}

static void audit(RamfStore *s, Audit *a, u32 op, const char *key, u64 arg, const void *data, u32 len) {
    memset(a, 0, sizeof *a);
    a->op = op; a->arg = arg; a->time = now(); a->pid = GetCurrentProcessId();
    memcpy(a->actor, s->actor, sizeof a->actor); memcpy(a->prov, s->prov, sizeof a->prov);
    if (key) memcpy(a->key, key, gv_len(key));
    gv_sha(data, len, a->digest);
}

static int present(const wchar_t *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }

/* Publishes a new version together with its audit entries. */
static int publish(RamfStore *s, const u8 *body, u32 len, u32 count, u64 source, Audit *ops, u32 nOps) {
    Hdr *h = H(s), *nh; Ver *v = V(s), *nv; Audit *a = AU(s), *na, extra[2];
    u32 drop = 0, keep, adrop = 0, add, i; u64 bytes = len, total, off; u8 *img, chain[32];
    if (len > h->maxBytes) return GV3_CAPACITY;
    for (i = 0; i < h->nVersions; i++) bytes += v[i].len;
    while (h->nVersions - drop + 1 > h->maxVersions || bytes > h->maxBytes) bytes -= v[drop++].len;
    keep = h->nVersions - drop;
    add = nOps + (drop ? 1 : 0);
    if (h->nAudit + add > MAX_AUDIT) adrop = h->nAudit + add - MAX_AUDIT;
    off = sizeof(Hdr) + (u64)(keep + 1) * sizeof(Ver) + (u64)(h->nAudit - adrop + add) * sizeof(Audit);
    total = off + bytes;
    img = (u8 *)gv_alloc(total);
    if (!img) return GV3_OOM;
    nh = (Hdr *)img; *nh = *h;
    nh->nVersions = keep + 1; nh->nAudit = h->nAudit - adrop + add; nh->head = h->head + 1; nh->total = total;
    if (adrop) memcpy(nh->anchor, a[adrop - 1].chain, 32);
    nv = (Ver *)(img + sizeof(Hdr)); na = (Audit *)(nv + keep + 1);
    memcpy(na, a + adrop, (u64)(h->nAudit - adrop) * sizeof(Audit));
    memcpy(chain, h->nAudit ? a[h->nAudit - 1].chain : h->anchor, 32);
    if (drop) audit(s, extra, OP_EVICT, 0, drop, 0, 0);
    for (i = 0; i < add; i++) {
        Audit *e = na + h->nAudit - adrop + i;
        *e = i < nOps ? ops[i] : extra[0];
        e->seq = ++nh->auditSeq; e->version = nh->head;
        chainsum(chain, e, e->chain); memcpy(chain, e->chain, 32);
    }
    for (i = 0; i < keep; i++) {
        nv[i] = v[drop + i]; nv[i].off = off;
        memcpy(img + off, s->img + v[drop + i].off, nv[i].len); off += nv[i].len;
    }
    nv[keep].id = nh->head; nv[keep].parent = h->head; nv[keep].source = source; nv[keep].time = now();
    nv[keep].off = off; nv[keep].len = len; nv[keep].count = count;
    memcpy(img + off, body, len);
    filesum(img, nh->sum);
    if (!gv_replace(s->path, s->tmp, img, (u32)total)) { gv_free(img); return GV3_IO; }
    gv_free(s->img); s->img = img;
    /* The commit is already durable. A failed refresh leaves the previous backup. */
    if (present(s->bak)) gv_replace(s->bak, s->tmp, img, (u32)total);
    return 0;
}

static RamfStore *attach(const wchar_t *path, u32 maxVersions, u32 maxBytes, int *err) {
    RamfStore *s; wchar_t name[96]; u8 d[32]; u32 n, i; int rc = GV3_ARGS; char user[WHOMAX + 1]; DWORD ul = sizeof user;
    static const char hex[] = "0123456789abcdef";
    if (!maxVersions) maxVersions = 16;
    if (!maxBytes) maxBytes = 16u << 20;
    s = path && maxVersions <= MAX_VERSIONS && maxBytes <= MAX_BYTES ? (RamfStore *)gv_alloc(sizeof(RamfStore)) : 0;
    if (!s) { if (err) *err = rc; return 0; }
    s->maxVersions = maxVersions; s->maxBytes = maxBytes;
    n = GetFullPathNameW(path, 1024, s->path, 0);
    if (n && n < 1024) {
        /* The digest of the case-folded path names the mutex. */
        wchar_t low[1024];
        for (i = 0; i <= n; i++) { wchar_t c = s->path[i]; low[i] = c >= 'A' && c <= 'Z' ? c + 32 : c; }
        gv_sha(low, n * 2, d);
        memcpy(name, L"Global\\RawrXD.RAMF.", 38);
        for (i = 0; i < 32; i++) { name[19 + i * 2] = hex[d[i] >> 4]; name[20 + i * 2] = hex[d[i] & 15]; }
        name[83] = 0;
        memcpy(s->tmp, s->path, n * 2);
        memcpy(s->tmp + n, L".ramftmp", 18);
        memcpy(s->bak, s->path, n * 2);
        memcpy(s->bak + n, L".bak", 10);
        s->mutex = CreateMutexW(0, FALSE, name);
        if (!s->mutex) s->mutex = CreateMutexW(0, FALSE, name + 7);
        rc = GV3_IO;
    }
    text(s->actor, "genesis", WHOMAX); text(s->prov, "unspecified", WHOMAX);
    if (GetEnvironmentVariableA("USERNAME", user, ul) - 1 < ul - 1) text(s->actor, user, WHOMAX);
    if (!s->mutex) { if (err) *err = rc; RAMF_Close(s); return 0; }
    return s;
}

RamfStore *RAMF_Open(const wchar_t *path, u32 maxVersions, u32 maxBytes, int *err) {
    RamfStore *s = attach(path, maxVersions, maxBytes, err); int rc = GV3_IO;
    if (!s) return 0;
    if (lock(s)) rc = unlock(s, load(s));
    if (err) *err = rc;
    if (rc) { RAMF_Close(s); return 0; }
    return s;
}

/* Copies the committed image to <store>.bak. Later commits keep that copy current. */
int RAMF_Backup(RamfStore *s) {
    int rc;
    if (!s || s->tx) return GV3_ARGS;
    if (!lock(s)) return GV3_IO;
    if ((rc = load(s)) != 0) return unlock(s, rc);
    if (!H(s)->nVersions) return unlock(s, GV3_FAIL);
    return unlock(s, gv_replace(s->bak, s->tmp, s->img, (u32)H(s)->total) ? 0 : GV3_IO);
}

/* Restores a damaged or missing store from its backup. The damaged file is kept
   as <store>.corrupt. An intact store is left alone and GV3_ARGS is returned. */
int RAMF_Recover(const wchar_t *path, u64 *version) {
    int rc; u32 n = 0, i; u8 *b; wchar_t bad[1100];
    RamfStore *s = attach(path, 0, 0, &rc);
    if (!s) return rc;
    if (!lock(s)) { RAMF_Close(s); return GV3_IO; }
    rc = load(s);
    if (!rc) rc = H(s)->nVersions ? GV3_ARGS : 0;
    else if (rc == GV3_CORRUPT) rc = 0;
    else if (rc == GV3_IO && present(s->path)) {
        /* A file larger than any valid store is damage too. */
        WIN32_FILE_ATTRIBUTE_DATA d;
        if (GetFileAttributesExW(s->path, GetFileExInfoStandard, &d) && (d.nFileSizeHigh || d.nFileSizeLow > FILEMAX)) rc = 0;
    }
    if (!rc) {
        if (!present(s->bak)) rc = GV3_FAIL;
        else if (!(b = (u8 *)gv_read(s->bak, FILEMAX, &n))) rc = GV3_CORRUPT;
        else {
            if (!valid(b, n) || !((Hdr *)b)->nVersions) rc = GV3_CORRUPT;
            else {
                for (i = 0; s->path[i]; i++) bad[i] = s->path[i];
                memcpy(bad + i, L".corrupt", 18);
                if (present(s->path) && !CopyFileW(s->path, bad, FALSE)) rc = GV3_IO;
                else if (!gv_replace(s->path, s->tmp, b, n)) rc = GV3_IO;
                else if (version) *version = ((Hdr *)b)->head;
            }
            gv_free(b);
        }
    }
    unlock(s, 0);
    RAMF_Close(s);
    return rc;
}

void RAMF_Close(RamfStore *s) {
    if (!s) return;
    if (s->tx) RAMF_Abort(s);
    if (s->mutex) CloseHandle(s->mutex);
    gv_free(s->img); gv_free(s->arena); gv_free(s);
}

int RAMF_SetActor(RamfStore *s, const char *actor, const char *prov) {
    char a[WHOMAX + 1], p[WHOMAX + 1];
    if (!s || !text(a, actor, WHOMAX) || !text(p, prov, WHOMAX)) return GV3_ARGS;
    memcpy(s->actor, a, sizeof a); memcpy(s->prov, p, sizeof p);
    return 0;
}

/* A transaction holds the store lock until commit or abort on the same thread. */
int RAMF_Begin(RamfStore *s) {
    int rc; Ver *v;
    if (!s || s->tx) return GV3_ARGS;
    if (!lock(s)) return GV3_IO;
    rc = load(s);
    if (rc) return unlock(s, rc);
    if (!s->arena) s->arena = (u8 *)gv_alloc(H(s)->maxBytes);
    if (!s->arena) return unlock(s, GV3_OOM);
    s->nItems = s->used = s->nOps = 0;
    v = find(s, 0);
    if (v) { entries(s->img + v->off, v->len, v->count, s->items); s->nItems = v->count; }
    s->tx = 1;
    return 0;
}

int RAMF_Abort(RamfStore *s) {
    if (!s || !s->tx) return GV3_ARGS;
    s->tx = 0;
    return unlock(s, 0);
}

int RAMF_Commit(RamfStore *s, u64 *version) {
    u64 len = 0; u32 i, o = 0; u8 *body; int rc = GV3_CAPACITY;
    if (!s || !s->tx) return GV3_ARGS;
    if (!s->nOps) { if (version) *version = H(s)->head; return RAMF_Abort(s); }
    for (i = 0; i < s->nItems; i++) len += sizeof(Ent) + gv_len(s->items[i].key) + s->items[i].len;
    if (len <= H(s)->maxBytes && (body = (u8 *)gv_alloc(len)) != 0) {
        for (i = 0; i < s->nItems; i++) {
            Ent e; e.kind = s->items[i].kind; e.klen = gv_len(s->items[i].key); e.len = s->items[i].len; e.reserved = 0;
            memcpy(body + o, &e, sizeof e); o += sizeof e;
            memcpy(body + o, s->items[i].key, e.klen); o += e.klen;
            memcpy(body + o, s->items[i].data, e.len); o += e.len;
        }
        if (s->nOps > 1) { audit(s, &s->ops[s->nOps], OP_COMMIT, 0, s->nOps, body, o); s->nOps++; }
        rc = publish(s, body, o, s->nItems, 0, s->ops, s->nOps);
        gv_free(body);
        if (!rc && version) *version = H(s)->head;
    }
    s->tx = 0;
    return unlock(s, rc);
}

static int indexof(Item *it, u32 n, u32 kind, const char *key) {
    u32 i;
    for (i = 0; i < n; i++) if (it[i].kind == kind && gv_eq(it[i].key, key)) return (int)i;
    return -1;
}

static int change(RamfStore *s, u32 op, u32 kind, const char *key, const void *data, u32 len) {
    char k[KEYMAX + 1]; int own, rc, i;
    if (!s || !text(k, key, KEYMAX) || (len && !data)) return GV3_ARGS;
    own = !s->tx;
    if (own && (rc = RAMF_Begin(s)) != 0) return rc;
    rc = 0;
    i = indexof(s->items, s->nItems, kind, k);
    if (s->nOps >= 255) rc = GV3_CAPACITY;
    else if (op == OP_DELETE || op == OP_EXPERT_DEL) {
        if (i < 0) rc = GV3_FAIL;
        else {
            audit(s, &s->ops[s->nOps++], op, k, s->items[i].len, s->items[i].data, s->items[i].len);
            for (; (u32)i + 1 < s->nItems; i++) s->items[i] = s->items[i + 1];
            s->nItems--;
        }
    } else if (len > H(s)->maxBytes - s->used || (i < 0 && s->nItems == MAX_ENTRIES)) rc = GV3_CAPACITY;
    else {
        if (i < 0) { i = s->nItems++; s->items[i].kind = kind; memcpy(s->items[i].key, k, sizeof k); }
        memcpy(s->arena + s->used, data, len);
        s->items[i].data = s->arena + s->used; s->items[i].len = len; s->used += len;
        audit(s, &s->ops[s->nOps++], op, k, len, data, len);
    }
    if (!own) return rc;
    if (rc) { RAMF_Abort(s); return rc; }
    return RAMF_Commit(s, 0);
}

int RAMF_Write(RamfStore *s, const char *key, const void *data, u32 len) { return change(s, OP_WRITE, E_DATA, key, data, len); }
int RAMF_Delete(RamfStore *s, const char *key) { return change(s, OP_DELETE, E_DATA, key, 0, 0); }

/* Reads the transaction's view inside one, otherwise the named version (0 = head). */
static int view(RamfStore *s, u64 version, u32 *n) {
    Ver *v; int rc;
    if (s->tx) { if (version) return GV3_ARGS; *n = s->nItems; return 0; }
    if (!lock(s)) return GV3_IO;
    rc = load(s);
    if (rc) return unlock(s, rc);
    v = find(s, version);
    if (!v && version) return unlock(s, GV3_FAIL);
    *n = v ? v->count : 0;
    if (v) entries(s->img + v->off, v->len, v->count, s->items);
    return 0;
}
static int unview(RamfStore *s, int rc) { return s->tx ? rc : unlock(s, rc); }

int RAMF_Read(RamfStore *s, u64 version, const char *key, void *out, u32 cap, u32 *len) {
    u32 n; int rc, i;
    if (!s || !key) return GV3_ARGS;
    if ((rc = view(s, version, &n)) != 0) return rc;
    i = indexof(s->items, n, E_DATA, key);
    if (i < 0) return unview(s, GV3_FAIL);
    if (len) *len = s->items[i].len;
    if (s->items[i].len > cap || (!out && s->items[i].len)) return unview(s, GV3_CAPACITY);
    memcpy(out, s->items[i].data, s->items[i].len);
    return unview(s, 0);
}

static u32 utoa(u64 v, char *o) {
    char t[24]; u32 i = 24, n;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    n = 24 - i; memcpy(o, t + i, n); o[n] = 0;
    return n;
}

/* Atomic read-modify-write of a decimal counter. */
int RAMF_Increment(RamfStore *s, const char *key, u64 *value) {
    char b[24]; u32 n = 0; u64 v = 0; int rc, own;
    if (!s) return GV3_ARGS;
    own = !s->tx;
    if (own && (rc = RAMF_Begin(s)) != 0) return rc;
    rc = RAMF_Read(s, 0, key, b, 23, &n);
    if (rc == GV3_FAIL) rc = 0;
    else if (!rc) { b[n] = 0; if (!gv_u64(b, &v) || v == ~0ull) rc = GV3_ARGS; }
    if (!rc) { n = utoa(++v, b); rc = RAMF_Write(s, key, b, n); }
    if (own) { if (rc) RAMF_Abort(s); else rc = RAMF_Commit(s, 0); }
    if (!rc && value) *value = v;
    return rc;
}

/* Restores an earlier version's content as a new head, keeping history append-only. */
int RAMF_Rollback(RamfStore *s, u64 version, u64 *created) {
    Ver *v; Audit a; int rc;
    if (!s || s->tx || !version) return GV3_ARGS;
    if (!lock(s)) return GV3_IO;
    if ((rc = load(s)) != 0) return unlock(s, rc);
    v = find(s, version);
    if (!v) return unlock(s, GV3_FAIL);
    audit(s, &a, OP_ROLLBACK, 0, version, s->img + v->off, v->len);
    rc = publish(s, s->img + v->off, v->len, v->count, version, &a, 1);
    if (!rc && created) *created = H(s)->head;
    return unlock(s, rc);
}

u64 RAMF_Head(RamfStore *s) {
    u64 h = 0;
    if (!s) return 0;
    if (s->tx) return H(s)->head;
    if (!lock(s)) return 0;
    if (!load(s)) h = H(s)->head;
    unlock(s, 0);
    return h;
}

static void ekey(u64 id, char *k) { memcpy(k, "expert:", 7); utoa(id, k + 7); }

int RAMF_ExpertRegister(RamfStore *s, const RamfExpert *e) {
    RamfExpert c; char k[32]; u32 n = 0;
    if (!e || !e->id || !e->caps || e->kind > 3) return GV3_ARGS;
    while (n < sizeof e->name && e->name[n]) n++;
    if (n == sizeof e->name) return GV3_ARGS;
    c = *e;
    if (!text(c.name, e->name, 31)) return GV3_ARGS;
    ekey(e->id, k);
    return change(s, OP_EXPERT_ADD, E_EXPERT, k, &c, sizeof c);
}

/* Returns every expert that offers all requested capabilities. */
int RAMF_ExpertLookup(RamfStore *s, u64 caps, RamfExpert *out, u32 max, u32 *found) {
    u32 n, i, m = 0; int rc;
    if (!s || !caps || !found) return GV3_ARGS;
    if ((rc = view(s, 0, &n)) != 0) return rc;
    for (i = 0; i < n; i++) if (s->items[i].kind == E_EXPERT) {
        RamfExpert e; memcpy(&e, s->items[i].data, sizeof e);
        if ((e.caps & caps) != caps) continue;
        e.name[31] = 0;
        if (out && m < max) out[m] = e;
        m++;
    }
    *found = m;
    return unview(s, 0);
}

int RAMF_ExpertRemove(RamfStore *s, u64 id) { char k[32]; ekey(id, k); return change(s, OP_EXPERT_DEL, E_EXPERT, k, 0, 0); }

/* ---- command line ---- */
static RamfStore *cli;
static wchar_t clipath[1024];

int gv3_ramf_close(void) {
    int open = cli && cli->tx;
    RAMF_Close(cli); cli = 0;
    return open ? gv_error(GV3_FAIL, "RAMF transaction left open and discarded") : 0;
}

static int fail(int rc) {
    switch (rc) {
    case 0: return 0;
    case GV3_ARGS: return gv_error(rc, "invalid RAMF request");
    case GV3_IO: return gv_error(rc, "RAMF store I/O failed");
    case GV3_CAPACITY: return gv_error(rc, "RAMF store capacity exceeded");
    case GV3_CORRUPT: return gv_error(rc, "corrupt RAMF store");
    case GV3_OOM: return gv_error(rc, "out of memory");
    }
    return gv_error(rc, "not found in RAMF store");
}

static void two(u32 v) { char t[2]; t[0] = (char)('0' + v / 10 % 10); t[1] = (char)('0' + v % 10); gv_putn(t, 2); }
static void stamp(u64 t) {
    FILETIME f; SYSTEMTIME st; f.dwLowDateTime = (DWORD)t; f.dwHighDateTime = (DWORD)(t >> 32);
    FileTimeToSystemTime(&f, &st);
    gv_putu(st.wYear); gv_puts("-"); two(st.wMonth); gv_puts("-"); two(st.wDay); gv_puts("T");
    two(st.wHour); gv_puts(":"); two(st.wMinute); gv_puts(":"); two(st.wSecond); gv_puts(".");
    gv_putu(st.wMilliseconds / 100); two(st.wMilliseconds % 100); gv_puts("Z");
}
static void field(const char *k, u64 v) { gv_puts(" "); gv_puts(k); gv_puts("="); gv_putu(v); }
static void sfield(const char *k, const char *v) { gv_puts(" "); gv_puts(k); gv_puts("="); gv_puts(*v ? v : "-"); }

static const char *const kinds[4] = { "neural", "cognitive", "constructive", "hybrid" };
static const char *const capnames[] = { "arith", "reason", "synth", "language", "plan", "neural", 0 };

static int caps(char *s, u64 *out) {
    char *t[16]; int n, i, j; u64 v;
    if (gv_u64(s, out)) return *out != 0;
    n = gv_split(s, t, 16, ",+|"); *out = 0;
    for (i = 0; i < n; i++) {
        for (j = 0; capnames[j] && !gv_eq(t[i], capnames[j]); j++) {}
        if (capnames[j]) v = 1ull << j;
        else if (!gv_u64(t[i], &v)) return 0;
        *out |= v;
    }
    return *out != 0;
}

static void *slurp(const char *path, u32 *n) {
    wchar_t *w = gv_wide(path); void *b = w ? gv_read(w, MAX_BYTES, n) : 0;
    gv_free(w); return b;
}
static int fetch(u64 ver, const char *key, u8 **out, u32 *n) {
    int rc = RAMF_Read(cli, ver, key, 0, 0, n);
    if (rc && rc != GV3_CAPACITY) return rc;
    *out = (u8 *)gv_alloc((u64)*n + 1);
    if (!*out) return GV3_OOM;
    rc = RAMF_Read(cli, ver, key, *out, *n, n);
    if (rc) gv_free(*out);
    return rc;
}
static int tempfile(wchar_t *t) {
    wchar_t d[MAX_PATH + 1]; DWORD n = GetTempPathW(MAX_PATH, d);
    return n && n < MAX_PATH && GetTempFileNameW(d, L"rmf", 0, t);
}

static int inspect(int isAudit, u64 limit) {
    Hdr *h; u32 i; int rc;
    if (cli->tx) return GV3_ARGS;
    if (!lock(cli)) return GV3_IO;
    if ((rc = load(cli)) != 0) return unlock(cli, rc);
    h = H(cli);
    if (isAudit) {
        for (i = limit && limit < h->nAudit ? h->nAudit - (u32)limit : 0; i < h->nAudit; i++) {
            Audit *a = AU(cli) + i;
            gv_puts("AUDIT seq="); gv_putu(a->seq); gv_puts(" time="); stamp(a->time);
            field("version", a->version); sfield("op", opname[a->op]); sfield("key", a->key); field("arg", a->arg);
            sfield("actor", a->actor); sfield("provenance", a->prov); field("pid", a->pid);
            gv_puts(" sha256="); gv_puthex(a->digest, 32); gv_puts("\r\n");
        }
        gv_kv("AUDIT_ENTRIES", h->nAudit);
    } else {
        for (i = 0; i < h->nVersions; i++) {
            Ver *v = V(cli) + i;
            gv_puts("VERSION "); gv_putu(v->id); field("parent", v->parent);
            if (v->source) field("restored", v->source);
            field("entries", v->count); field("bytes", v->len); gv_puts(" time="); stamp(v->time); gv_puts("\r\n");
        }
        gv_kv("RAMF_VERSIONS", h->nVersions); gv_kv("RAMF_MAX_VERSIONS", h->maxVersions); gv_kv("RAMF_MAX_BYTES", h->maxBytes);
    }
    gv_kv("RAMF_HEAD", h->head);
    return unlock(cli, 0);
}

static int expert(char **t, int k, GvReg *reg) {
    static RamfExpert list[256]; RamfExpert e; u32 i, n; u64 c; int rc;
    if (k >= 6 && k <= 8 && gv_eq(t[1], "add")) {
        /* expert add id kind caps name [budget [provenance]] */
        memset(&e, 0, sizeof e);
        if (!gv_u64(t[2], &e.id) || !caps(t[4], &e.caps) || !text(e.name, t[5], 31)) return GV3_ARGS;
        for (e.kind = 0; e.kind < 4 && !gv_eq(t[3], kinds[e.kind]); e.kind++) {}
        if (k > 6 && !gv_u64(t[6], &e.budget)) return GV3_ARGS;
        if (k > 7 && !gv_u64(t[7], &e.provenance)) return GV3_ARGS;
        e.generation = RAMF_Head(cli) + 1;
        rc = RAMF_ExpertRegister(cli, &e);
        if (!rc) gv_kv("EXPERT_REGISTERED", e.id);
        return rc;
    }
    if (k == 3 && gv_eq(t[1], "find") && caps(t[2], &c)) {
        rc = RAMF_ExpertLookup(cli, c, list, 256, &n);
        if (rc) return rc;
        for (i = 0; i < n && i < 256; i++) {
            gv_puts("EXPERT "); gv_putu(list[i].id); sfield("name", list[i].name);
            sfield("kind", kinds[list[i].kind & 3]); field("caps", list[i].caps);
            field("generation", list[i].generation); field("budget", list[i].budget); field("provenance", list[i].provenance);
            gv_puts("\r\n");
        }
        gv_kv("EXPERTS_FOUND", n);
        return 0;
    }
    if (k == 3 && gv_eq(t[1], "remove") && gv_u64(t[2], &c)) {
        rc = RAMF_ExpertRemove(cli, c);
        if (!rc) gv_kv("EXPERT_REMOVED", c);
        return rc;
    }
    if (k == 2 && gv_eq(t[1], "skills")) {
        /* Registers the skills currently loaded as cognitive experts. */
        int own = !cli->tx;
        if (!reg || !reg->count) return GV3_FAIL;
        if (own && (rc = RAMF_Begin(cli)) != 0) return rc;
        rc = 0;
        for (i = 0; i < reg->count && !rc; i++) {
            memset(&e, 0, sizeof e);
            e.id = SkillHash(reg->e[i].name, reg->e[i].len) | 1; e.generation = H(cli)->head + 1;
            e.caps = 1; e.kind = 1; e.provenance = reg->e[i].sig;
            memcpy(e.name, reg->e[i].name, 31);
            rc = RAMF_ExpertRegister(cli, &e);
        }
        if (own) { if (rc) RAMF_Abort(cli); else rc = RAMF_Commit(cli, 0); }
        if (!rc) gv_kv("EXPERTS_REGISTERED", reg->count);
        return rc;
    }
    return GV3_ARGS;
}

static int command(char **t, int k, const GvGraph *g, GvReg *reg) {
    void *ctx = g ? g->ctx : 0;
    const char *c = t[0]; u64 v = 0, r = 0; u32 n = 0, i; u8 *b; int rc; wchar_t tmp[MAX_PATH + 1], *w;
    if (gv_eq(c, "init") && k == 3) { gv_kv("RAMF_HEAD", RAMF_Head(cli)); return 0; }
    if (gv_eq(c, "as") && k == 3) return RAMF_SetActor(cli, t[1], t[2]);
    if (gv_eq(c, "begin") && k == 1) return RAMF_Begin(cli);
    if (gv_eq(c, "abort") && k == 1) { rc = RAMF_Abort(cli); if (!rc) gv_ks("RAMF_TX", "aborted"); return rc; }
    if (gv_eq(c, "commit") && k == 1) { rc = RAMF_Commit(cli, &r); if (!rc) gv_kv("RAMF_VERSION", r); return rc; }
    if (gv_eq(c, "put") && k == 3) rc = RAMF_Write(cli, t[1], t[2], gv_len(t[2]));
    else if (gv_eq(c, "putfile") && k == 3) {
        b = (u8 *)slurp(t[2], &n);
        if (!b) return GV3_IO;
        rc = RAMF_Write(cli, t[1], b, n); gv_free(b);
    } else if (gv_eq(c, "del") && k == 2) rc = RAMF_Delete(cli, t[1]);
    else if (gv_eq(c, "incr") && k == 2) { rc = RAMF_Increment(cli, t[1], &v); if (!rc) gv_kv("VALUE", v); }
    else if (gv_eq(c, "rollback") && k == 2 && gv_u64(t[1], &v)) rc = RAMF_Rollback(cli, v, &r);
    else if (gv_eq(c, "get") && (k == 2 || (k == 3 && gv_u64(t[2], &v) && v))) {
        rc = fetch(v, t[1], &b, &n);
        if (!rc) { gv_puts("VALUE="); gv_putn((char *)b, n); gv_puts("\r\n"); gv_free(b); }
        return rc;
    } else if (gv_eq(c, "getfile") && (k == 3 || (k == 4 && gv_u64(t[3], &v) && v))) {
        rc = fetch(v, t[1], &b, &n);
        if (rc) return rc;
        w = gv_wide(t[2]);
        if (!w || !gv_write(w, b, n)) rc = GV3_IO; else gv_kv("RAMF_BYTES", n);
        gv_free(w); gv_free(b);
        return rc;
    } else if (gv_eq(c, "keys") && (k == 1 || (k == 2 && gv_u64(t[1], &v) && v))) {
        if ((rc = view(cli, v, &n)) != 0) return rc;
        for (i = 0; i < n; i++) if (cli->items[i].kind == E_DATA) {
            gv_puts("KEY "); gv_puts(cli->items[i].key); field("bytes", cli->items[i].len); gv_puts("\r\n");
        }
        return unview(cli, 0);
    } else if (gv_eq(c, "versions") && k == 1) return inspect(0, 0);
    else if (gv_eq(c, "audit") && (k == 1 || (k == 2 && gv_u64(t[1], &v)))) return inspect(1, v);
    else if (gv_eq(c, "expert") && k >= 2) return expert(t, k, reg);
    else if (gv_eq(c, "savegraph") && k == 2 && ctx) {
        if (!tempfile(tmp)) return GV3_IO;
        DeleteFileW(tmp);
        rc = g->compact(ctx) || g->save(ctx, tmp) ? GV3_FAIL : 0;
        if (!rc) {
            b = (u8 *)gv_read(tmp, MAX_BYTES, &n);
            rc = b ? RAMF_Write(cli, t[1], b, n) : GV3_IO;
            gv_free(b);
        }
        DeleteFileW(tmp);
    } else if (gv_eq(c, "loadgraph") && ctx && (k == 2 || (k == 3 && gv_u64(t[2], &v) && v))) {
        rc = fetch(v, t[1], &b, &n);
        if (rc) return rc;
        if (!tempfile(tmp)) { gv_free(b); return GV3_IO; }
        if (!gv_write(tmp, b, n)) rc = GV3_IO;
        else if (g->load(ctx, tmp) || g->compact(ctx)) rc = GV3_CORRUPT;
        else gv_kv("RAMF_GRAPH_BYTES", n);
        DeleteFileW(tmp); gv_free(b);
        return rc;
    } else if (gv_eq(c, "saveskills") && k == 2 && reg) {
        if (!reg->count) return GV3_FAIL;
        if (!tempfile(tmp)) return GV3_IO;
        DeleteFileW(tmp);
        rc = SkillRamfSave(reg, tmp) ? 0 : GV3_IO;
        if (!rc) {
            b = (u8 *)gv_read(tmp, MAX_BYTES, &n);
            rc = b ? RAMF_Write(cli, t[1], b, n) : GV3_IO;
            gv_free(b);
        }
        DeleteFileW(tmp);
        if (!rc) gv_kv("SNAPSHOT_SKILLS", reg->count);
    } else if (gv_eq(c, "loadskills") && reg && (k == 2 || (k == 3 && gv_u64(t[2], &v) && v))) {
        rc = fetch(v, t[1], &b, &n);
        if (rc) return rc;
        if (!tempfile(tmp)) { gv_free(b); return GV3_IO; }
        if (!gv_write(tmp, b, n)) rc = GV3_IO;
        else if (SkillRamfLoad(reg, tmp) != 1) rc = GV3_CORRUPT;
        else gv_kv("REPLAY_SKILLS", reg->count);
        DeleteFileW(tmp); gv_free(b);
        return rc;
    } else if (gv_eq(c, "backup") && k == 1) {
        rc = RAMF_Backup(cli);
        if (!rc) gv_kv("RAMF_BACKUP", RAMF_Head(cli));
        return rc;
    } else return GV3_ARGS;
    if (!rc) { if (cli->tx) gv_ks("RAMF_TX", "staged"); else gv_kv("RAMF_VERSION", r ? r : RAMF_Head(cli)); }
    return rc;
}

int gv3_ramf(const wchar_t *path, const char *cmd, const GvGraph *g, GvReg *reg) {
    static char buf[32768]; char *t[10]; wchar_t full[1024]; int k, rc = 0; u32 mv = 0, mb = 0, n = gv_len(cmd);
    if (n >= sizeof buf) return fail(GV3_ARGS);
    memcpy(buf, cmd, n + 1);
    k = gv_split(buf, t, 10, "");
    if (k < 1) return fail(GV3_ARGS);
    n = GetFullPathNameW(path, 1024, full, 0);
    if (!n || n >= 1024) return fail(GV3_ARGS);
    if (gv_eq(t[0], "recover") && k == 1) {
        u64 v = 0;
        if (cli && cli->tx) return fail(GV3_ARGS);
        rc = RAMF_Recover(full, &v);
        if (rc == GV3_ARGS) return gv_error(rc, "RAMF store is intact");
        if (rc == GV3_FAIL) return gv_error(rc, "no RAMF backup to recover from");
        if (rc == GV3_CORRUPT) return gv_error(rc, "corrupt RAMF backup");
        if (!rc) gv_kv("RAMF_RECOVERED", v);
        return fail(rc);
    }
    if (gv_eq(t[0], "init") && (k != 3 || !gv_u32(t[1], &mv) || !gv_u32(t[2], &mb) || !mv || !mb)) return fail(GV3_ARGS);
    if (cli && (mv || CompareStringOrdinal(full, -1, clipath, -1, TRUE) != CSTR_EQUAL)) {
        if (cli->tx) return fail(GV3_ARGS);
        RAMF_Close(cli); cli = 0;
    }
    if (!cli) {
        cli = RAMF_Open(full, mv, mb, &rc);
        if (!cli) return fail(rc);
        memcpy(clipath, full, (n + 1) * 2);
        if (mv && (H(cli)->maxVersions != mv || H(cli)->maxBytes != mb)) return fail(GV3_ARGS);
    }
    return fail(command(t, k, g, reg));
}
