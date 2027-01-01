/* BigDaddyG2 Fabric adapter. Kernel32 only, no CRT.
   Reuses FabricStore, FabricPageTable, FabricLease, FabricSpace and
   FabricSHA256. Records are storage-backed; RAM is budget-bounded.
*/
#include "gv3_bd_fabric.h"

enum {
    BD_MAGIC = 0x31464442u,
    BD_REC = 0x31434552u,
    BD_POST = 0x31545350u,
    BD_VER = 1,
    BD_HDR = 4096,
    BD_MAX_STORES_GROW = 8,
    BD_SLOT = 128,
    BD_SPACE_MIN = 65536
};

typedef struct {
    void *store;
    wchar_t path[GV3_BD_FAB_PATH];
    gv3_bd_u64 size;
    gv3_bd_u64 used;
    gv3_bd_u64 rec_count;
    gv3_bd_u32 kind;
    gv3_bd_u32 nres;
    gv3_bd_u64 resident[BD_SLOT];
} BdStore;

typedef struct {
    gv3_bd_u64 id;
    gv3_bd_u32 hits;
} BdHit;

static BdStore *g_stores;
static gv3_bd_u32 g_nstores;
static gv3_bd_u32 g_store_cap;
static wchar_t g_dir[GV3_BD_FAB_PATH];
static gv3_bd_u64 g_budget;
static gv3_bd_u64 g_page_budget;
static gv3_bd_u64 g_lease_budget;
static gv3_bd_u64 g_view_budget;
static gv3_bd_u64 g_store_bytes;
static gv3_bd_u64 g_peak_store;
static gv3_bd_u64 g_adapter;
static gv3_bd_u64 g_peak_adapter;
static gv3_bd_u64 g_records;
static gv3_bd_u64 g_postings;
static gv3_bd_u32 g_open;
static gv3_bd_u32 g_lease_ready;
static gv3_bd_u32 g_space_ready;
static gv3_bd_u32 g_pages_ready;
static gv3_bd_u32 g_shards_ready;
static gv3_bd_u8 g_scratch[GV3_BD_FAB_PAGE];
static int bd_page_touch(BdStore *st, gv3_bd_u64 offset);
static int bd_store_write(BdStore *st, gv3_bd_u64 off, const void *src, gv3_bd_u32 n);
static int bd_reserve_page(void);

/* C ABI matching src/fabric/fabric_store.h and residency/paging exports. */
void *FabricStoreCreate(const wchar_t *path, gv3_bd_u64 capacity_bytes);
void *FabricStoreOpen(const wchar_t *path);
gv3_bd_u64 FabricStoreClose(void *store);
gv3_bd_u64 FabricStoreQuerySize(void *store);
gv3_bd_u64 FabricStoreQueryResidency(void *store);
gv3_bd_u64 FabricStoreReadAt(void *store, gv3_bd_u64 offset, void *buffer,
                             gv3_bd_u64 length, gv3_bd_u64 *bytes_read);
gv3_bd_u64 FabricStoreWriteAt(void *store, gv3_bd_u64 offset, const void *buffer,
                              gv3_bd_u64 length, gv3_bd_u64 *bytes_written);
void *FabricStorePageAcquire(void *store, gv3_bd_u64 page_id);
gv3_bd_u64 FabricStorePageRelease(void *store, gv3_bd_u64 page_id);
gv3_bd_u64 FabricStorePageEvict(void *store, gv3_bd_u64 page_id);
void FabricSHA256(const void *input, gv3_bd_u64 len, void *output_32B);
int FabricPageTableInit(gv3_bd_u32 page_count, gv3_bd_u64 initial_cursor);
int FabricPageTableShutdown(void);
int FabricLeaseInit(gv3_bd_u64 budget_bytes);
int FabricLeaseShutdown(void);
void *FabricLeaseAcquireEx(gv3_bd_u32 page_id, gv3_bd_u32 shard_slot, gv3_bd_u64 shard_offset,
                           gv3_bd_u32 length, gv3_bd_u64 *generation);
int FabricLeaseRelease(gv3_bd_u32 page_id, gv3_bd_u64 generation);
int FabricLeaseEvict(gv3_bd_u32 page_id, gv3_bd_u64 generation);
int FabricSpaceInit(gv3_bd_u64 view_budget_bytes);
long long FabricSpaceMapShard(const wchar_t *path);
int FabricSpaceShardInfo(gv3_bd_u64 shard, gv3_bd_u64 *logical_base, gv3_bd_u64 *size);
int FabricSpaceRead(gv3_bd_u64 logical, void *dst, gv3_bd_u64 length);
gv3_bd_u64 FabricSpaceTrim(void);
int FabricSpaceStats(void *stats);
int FabricSpaceDestroy(void);
int FabricShardTableInit(void);
long long FabricShardTableOpen(const wchar_t *path);
int FabricShardTableClose(long long slot);
int FabricShardTableShutdown(void);
gv3_bd_u64 FabricGetCapacity(void);
void FabricRuntimeFree(void *rt);

static void bd_zero(void *d, gv3_bd_u64 n)
{
    gv3_bd_u8 *p = (gv3_bd_u8 *)d;
    while (n--)
        *p++ = 0;
}

static void bd_copy(void *d, const void *s, gv3_bd_u64 n)
{
    gv3_bd_u8 *a = (gv3_bd_u8 *)d;
    const gv3_bd_u8 *b = (const gv3_bd_u8 *)s;
    while (n--)
        *a++ = *b++;
}

static gv3_bd_u32 bd_len(const char *s)
{
    gv3_bd_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int bd_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int bd_ieq_tok(const char *a, const char *b, gv3_bd_u32 n)
{
    gv3_bd_u32 i;
    for (i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
            return 0;
    }
    return 1;
}

static void *bd_alloc(gv3_bd_u64 n)
{
    void *p;
    if (!n)
        n = 1;
    p = VirtualAlloc(0, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) {
        g_adapter += n;
        if (g_adapter > g_peak_adapter)
            g_peak_adapter = g_adapter;
    }
    return p;
}

static void bd_free(void *p, gv3_bd_u64 n)
{
    if (!p)
        return;
    VirtualFree(p, 0, MEM_RELEASE);
    if (g_adapter >= n)
        g_adapter -= n;
    else
        g_adapter = 0;
}

static int bd_join(wchar_t *dst, gv3_bd_u32 cap, const wchar_t *dir, const wchar_t *leaf)
{
    gv3_bd_u32 n = 0, i = 0;
    if (!dst || !dir || !leaf || cap < 4)
        return 0;
    while (dir[n]) {
        if (n + 1 >= cap)
            return 0;
        dst[n] = dir[n];
        n++;
    }
    if (n && dst[n - 1] != L'\\' && dst[n - 1] != L'/') {
        if (n + 1 >= cap)
            return 0;
        dst[n++] = L'\\';
    }
    while (leaf[i]) {
        if (n + 1 >= cap)
            return 0;
        dst[n++] = leaf[i++];
    }
    dst[n] = 0;
    return 1;
}

static void bd_store_name(wchar_t *leaf, gv3_bd_u32 kind, gv3_bd_u32 idx)
{
    const wchar_t *p = kind ? L"bd10_i" : L"bd10_k";
    gv3_bd_u32 n = 0;
    while (p[n]) {
        leaf[n] = p[n];
        n++;
    }
    leaf[n++] = (wchar_t)(L'0' + ((idx / 100) % 10));
    leaf[n++] = (wchar_t)(L'0' + ((idx / 10) % 10));
    leaf[n++] = (wchar_t)(L'0' + (idx % 10));
    leaf[n++] = L'.';
    leaf[n++] = L'f';
    leaf[n++] = L'a';
    leaf[n++] = L'b';
    leaf[n] = 0;
}

static int bd_exists(const wchar_t *path)
{
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static gv3_bd_u64 bd_resident_now(void)
{
    gv3_bd_u32 i;
    gv3_bd_u64 n = 0;
    for (i = 0; i < g_nstores; i++) {
        if (g_stores[i].store)
            n += FabricStoreQueryResidency(g_stores[i].store);
    }
    return n;
}

static void bd_note_peak(void)
{
    gv3_bd_u64 n = bd_resident_now();
    if (n > g_peak_store)
        g_peak_store = n;
}

static int bd_track_page(BdStore *st, gv3_bd_u64 page_id)
{
    gv3_bd_u32 i;
    for (i = 0; i < st->nres; i++) {
        if (st->resident[i] == page_id)
            return 1;
    }
    if (st->nres >= BD_SLOT)
        return 0;
    st->resident[st->nres++] = page_id;
    return 1;
}

static void bd_untrack_page(BdStore *st, gv3_bd_u64 page_id)
{
    gv3_bd_u32 i, j;
    for (i = 0; i < st->nres; i++) {
        if (st->resident[i] == page_id) {
            for (j = i + 1; j < st->nres; j++)
                st->resident[j - 1] = st->resident[j];
            st->nres--;
            return;
        }
    }
}

static int bd_evict_one(BdStore *st)
{
    gv3_bd_u32 i;
    if (!st || !st->store || !st->nres)
        return 0;
    for (i = 0; i < st->nres; i++) {
        gv3_bd_u64 pid = st->resident[0];
        if (FabricStorePageEvict(st->store, pid)) {
            bd_untrack_page(st, pid);
            return 1;
        }
        /* rotate if the oldest page is pinned */
        {
            gv3_bd_u32 j;
            gv3_bd_u64 first = st->resident[0];
            for (j = 1; j < st->nres; j++)
                st->resident[j - 1] = st->resident[j];
            st->resident[st->nres - 1] = first;
        }
    }
    return 0;
}

static int bd_honor_budget(void)
{
    gv3_bd_u32 i, guard = 0;
    while (bd_resident_now() > g_page_budget && guard < 4096) {
        int progressed = 0;
        for (i = 0; i < g_nstores; i++) {
            if (g_stores[i].nres && bd_evict_one(&g_stores[i])) {
                progressed = 1;
                break;
            }
        }
        if (!progressed)
            return GV3_BD_FAB_BUDGET;
        guard++;
    }
    bd_note_peak();
    return GV3_BD_FAB_OK;
}

static int bd_reserve_page(void)
{
    gv3_bd_u32 i, guard = 0;
    while (bd_resident_now() + GV3_BD_FAB_PAGE > g_page_budget && bd_resident_now() && guard < 4096) {
        int progressed = 0;
        for (i = 0; i < g_nstores; i++) {
            if (g_stores[i].nres && bd_evict_one(&g_stores[i])) {
                progressed = 1;
                break;
            }
        }
        if (!progressed)
            return GV3_BD_FAB_BUDGET;
        guard++;
    }
    if (g_page_budget < GV3_BD_FAB_PAGE)
        return GV3_BD_FAB_BUDGET;
    bd_note_peak();
    return GV3_BD_FAB_OK;
}

static int bd_grow_stores(void)
{
    gv3_bd_u32 ncap;
    BdStore *n;
    gv3_bd_u64 bytes;
    if (g_nstores < g_store_cap)
        return GV3_BD_FAB_OK;
    ncap = g_store_cap ? g_store_cap * 2 : BD_MAX_STORES_GROW;
    bytes = (gv3_bd_u64)ncap * sizeof(BdStore);
    n = (BdStore *)bd_alloc(bytes);
    if (!n)
        return GV3_BD_FAB_OOM;
    bd_zero(n, bytes);
    if (g_stores) {
        bd_copy(n, g_stores, (gv3_bd_u64)g_nstores * sizeof(BdStore));
        bd_free(g_stores, (gv3_bd_u64)g_store_cap * sizeof(BdStore));
    }
    g_stores = n;
    g_store_cap = ncap;
    return GV3_BD_FAB_OK;
}

static int bd_write_hdr(BdStore *st)
{
    gv3_bd_u8 hdr[64];
    bd_zero(hdr, sizeof hdr);
    hdr[0] = (gv3_bd_u8)(BD_MAGIC);
    hdr[1] = (gv3_bd_u8)(BD_MAGIC >> 8);
    hdr[2] = (gv3_bd_u8)(BD_MAGIC >> 16);
    hdr[3] = (gv3_bd_u8)(BD_MAGIC >> 24);
    hdr[4] = (gv3_bd_u8)BD_VER;
    bd_copy(hdr + 8, &st->rec_count, 8);
    bd_copy(hdr + 16, &st->used, 8);
    hdr[24] = (gv3_bd_u8)st->kind;
    return bd_store_write(st, 0, hdr, sizeof hdr);
}

static int bd_read_hdr(BdStore *st)
{
    gv3_bd_u8 hdr[64];
    gv3_bd_u64 got = 0;
    gv3_bd_u32 magic, ver;
    if (!FabricStoreReadAt(st->store, 0, hdr, sizeof hdr, &got) || got != sizeof hdr)
        return GV3_BD_FAB_IO;
    magic = (gv3_bd_u32)hdr[0] | ((gv3_bd_u32)hdr[1] << 8) | ((gv3_bd_u32)hdr[2] << 16) |
            ((gv3_bd_u32)hdr[3] << 24);
    ver = (gv3_bd_u32)hdr[4] | ((gv3_bd_u32)hdr[5] << 8);
    if (magic != BD_MAGIC || ver != BD_VER)
        return GV3_BD_FAB_IO;
    bd_copy(&st->rec_count, hdr + 8, 8);
    bd_copy(&st->used, hdr + 16, 8);
    st->kind = hdr[24];
    if (st->used < BD_HDR)
        st->used = BD_HDR;
    return GV3_BD_FAB_OK;
}

static int bd_open_store(gv3_bd_u32 kind, gv3_bd_u32 idx, int create_ok)
{
    BdStore *st;
    wchar_t leaf[32];
    int rc;
    rc = bd_grow_stores();
    if (rc != GV3_BD_FAB_OK)
        return rc;
    st = &g_stores[g_nstores];
    bd_zero(st, sizeof *st);
    st->kind = kind;
    bd_store_name(leaf, kind, idx);
    if (!bd_join(st->path, GV3_BD_FAB_PATH, g_dir, leaf))
        return GV3_BD_FAB_INVALID;
    if (bd_exists(st->path)) {
        st->store = FabricStoreOpen(st->path);
        if (!st->store)
            return GV3_BD_FAB_IO;
        st->size = FabricStoreQuerySize(st->store);
        rc = bd_read_hdr(st);
        if (rc != GV3_BD_FAB_OK) {
            FabricStoreClose(st->store);
            st->store = 0;
            return rc;
        }
    } else if (create_ok) {
        if (g_store_bytes < BD_HDR + 64)
            return GV3_BD_FAB_INVALID;
        st->store = FabricStoreCreate(st->path, g_store_bytes);
        if (!st->store)
            return GV3_BD_FAB_IO;
        st->size = FabricStoreQuerySize(st->store);
        st->used = BD_HDR;
        st->rec_count = 0;
        rc = bd_write_hdr(st);
        if (rc != GV3_BD_FAB_OK) {
            FabricStoreClose(st->store);
            st->store = 0;
            return rc;
        }
    } else
        return GV3_BD_FAB_MISSING;
    g_nstores++;
    return GV3_BD_FAB_OK;
}

static int bd_reopen_chain(void)
{
    gv3_bd_u32 i;
    int rc;
    g_records = 0;
    g_postings = 0;
    for (i = 0; i < 1000; i++) {
        wchar_t leaf[32], path[GV3_BD_FAB_PATH];
        bd_store_name(leaf, 0, i);
        if (!bd_join(path, GV3_BD_FAB_PATH, g_dir, leaf))
            return GV3_BD_FAB_INVALID;
        if (!bd_exists(path))
            break;
        rc = bd_open_store(0, i, 0);
        if (rc != GV3_BD_FAB_OK)
            return rc;
        g_records += g_stores[g_nstores - 1].rec_count;
    }
    if (!i) {
        rc = bd_open_store(0, 0, 1);
        if (rc != GV3_BD_FAB_OK)
            return rc;
    }
    for (i = 0; i < 1000; i++) {
        wchar_t leaf[32], path[GV3_BD_FAB_PATH];
        bd_store_name(leaf, 1, i);
        if (!bd_join(path, GV3_BD_FAB_PATH, g_dir, leaf))
            return GV3_BD_FAB_INVALID;
        if (!bd_exists(path))
            break;
        rc = bd_open_store(1, i, 0);
        if (rc != GV3_BD_FAB_OK)
            return rc;
        g_postings += g_stores[g_nstores - 1].rec_count;
    }
    if (!i) {
        rc = bd_open_store(1, 0, 1);
        if (rc != GV3_BD_FAB_OK)
            return rc;
    }
    return GV3_BD_FAB_OK;
}

static BdStore *bd_last_kind(gv3_bd_u32 kind)
{
    gv3_bd_u32 i;
    BdStore *last = 0;
    for (i = 0; i < g_nstores; i++) {
        if (g_stores[i].kind == kind)
            last = &g_stores[i];
    }
    return last;
}

static gv3_bd_u32 bd_kind_count(gv3_bd_u32 kind)
{
    gv3_bd_u32 i, n = 0;
    for (i = 0; i < g_nstores; i++) {
        if (g_stores[i].kind == kind)
            n++;
    }
    return n;
}

static gv3_bd_u32 bd_align8(gv3_bd_u32 n)
{
    return (n + 7u) & ~7u;
}

static int bd_store_write(BdStore *st, gv3_bd_u64 off, const void *src, gv3_bd_u32 n)
{
    const gv3_bd_u8 *in = (const gv3_bd_u8 *)src;
    if (!st || !st->store || (!src && n))
        return GV3_BD_FAB_INVALID;
    while (n) {
        gv3_bd_u32 page_off = (gv3_bd_u32)(off % GV3_BD_FAB_PAGE);
        gv3_bd_u32 chunk = GV3_BD_FAB_PAGE - page_off;
        gv3_bd_u64 page_id = off / GV3_BD_FAB_PAGE;
        void *p;
        int rc;
        if (chunk > n)
            chunk = n;
        if (off + chunk > st->size)
            return GV3_BD_FAB_IO;
        rc = bd_reserve_page();
        if (rc != GV3_BD_FAB_OK)
            return rc;
        p = FabricStorePageAcquire(st->store, page_id);
        if (!p)
            return GV3_BD_FAB_IO;
        bd_track_page(st, page_id);
        bd_copy((gv3_bd_u8 *)p + page_off, in, chunk);
        if (!FabricStorePageRelease(st->store, page_id))
            return GV3_BD_FAB_IO;
        if (!FabricStorePageEvict(st->store, page_id))
            return GV3_BD_FAB_IO;
        bd_untrack_page(st, page_id);
        bd_note_peak();
        in += chunk;
        off += chunk;
        n -= chunk;
    }
    return GV3_BD_FAB_OK;
}

static int bd_append(gv3_bd_u32 kind, const void *blob, gv3_bd_u32 nbytes)
{
    BdStore *st = bd_last_kind(kind);
    int rc;
    if (!st)
        return GV3_BD_FAB_CLOSED;
    if (st->used + nbytes > st->size) {
        rc = bd_write_hdr(st);
        if (rc != GV3_BD_FAB_OK)
            return rc;
        rc = bd_open_store(kind, bd_kind_count(kind), 1);
        if (rc != GV3_BD_FAB_OK)
            return rc;
        st = bd_last_kind(kind);
    }
    if (!st || st->used + nbytes > st->size)
        return GV3_BD_FAB_IO;
    rc = bd_store_write(st, st->used, blob, nbytes);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    st->used += nbytes;
    st->rec_count++;
    return bd_write_hdr(st);
}

static int bd_page_touch(BdStore *st, gv3_bd_u64 offset)
{
    gv3_bd_u64 page_id = offset / GV3_BD_FAB_PAGE;
    void *p;
    int rc;
    rc = bd_reserve_page();
    if (rc != GV3_BD_FAB_OK)
        return rc;
    p = FabricStorePageAcquire(st->store, page_id);
    if (!p)
        return GV3_BD_FAB_IO;
    bd_track_page(st, page_id);
    bd_copy(g_scratch, p, GV3_BD_FAB_PAGE);
    FabricStorePageRelease(st->store, page_id);
    return bd_honor_budget();
}

static int bd_read_bytes(BdStore *st, gv3_bd_u64 off, void *dst, gv3_bd_u32 n)
{
    gv3_bd_u8 *out = (gv3_bd_u8 *)dst;
    while (n) {
        gv3_bd_u32 page_off = (gv3_bd_u32)(off % GV3_BD_FAB_PAGE);
        gv3_bd_u32 chunk = GV3_BD_FAB_PAGE - page_off;
        int rc;
        if (chunk > n)
            chunk = n;
        rc = bd_page_touch(st, off);
        if (rc != GV3_BD_FAB_OK)
            return rc;
        bd_copy(out, g_scratch + page_off, chunk);
        out += chunk;
        off += chunk;
        n -= chunk;
    }
    return GV3_BD_FAB_OK;
}

static int bd_is_tok(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int bd_next_tok(const char *s, gv3_bd_u32 *io, char *tok, gv3_bd_u32 cap)
{
    gv3_bd_u32 i = *io, n = 0;
    if (!s)
        return 0;
    while (s[i] && !bd_is_tok(s[i]))
        i++;
    if (!s[i]) {
        *io = i;
        return 0;
    }
    while (s[i] && bd_is_tok(s[i])) {
        if (n + 1 < cap) {
            char c = s[i];
            if (c >= 'A' && c <= 'Z')
                c = (char)(c + 32);
            tok[n++] = c;
        }
        i++;
    }
    tok[n] = 0;
    *io = i;
    return n ? 1 : 0;
}

static int bd_index_text(gv3_bd_u64 rec_id, const char *text)
{
    gv3_bd_u32 io = 0;
    char tok[GV3_BD_FAB_TOKEN];
    while (bd_next_tok(text, &io, tok, sizeof tok)) {
        gv3_bd_u8 blob[8 + 4 + 4 + GV3_BD_FAB_TOKEN];
        gv3_bd_u32 tlen = bd_len(tok);
        gv3_bd_u32 nbytes;
        int rc;
        bd_zero(blob, sizeof blob);
        blob[0] = (gv3_bd_u8)BD_POST;
        blob[1] = (gv3_bd_u8)(BD_POST >> 8);
        blob[2] = (gv3_bd_u8)(BD_POST >> 16);
        blob[3] = (gv3_bd_u8)(BD_POST >> 24);
        bd_copy(blob + 4, &tlen, 4);
        bd_copy(blob + 8, &rec_id, 8);
        bd_copy(blob + 16, tok, tlen);
        nbytes = bd_align8(16 + tlen);
        rc = bd_append(1, blob, nbytes);
        if (rc != GV3_BD_FAB_OK)
            return rc;
        g_postings++;
    }
    return GV3_BD_FAB_OK;
}

static int bd_apply_budget_runtime(void)
{
    gv3_bd_u64 view = g_budget;
    if (g_page_budget < GV3_BD_FAB_PAGE)
        return GV3_BD_FAB_BUDGET;
    if (g_lease_ready) {
        if (!FabricLeaseShutdown())
            return GV3_BD_FAB_PINNED;
        g_lease_ready = 0;
    }
    if (!FabricLeaseInit(g_lease_budget))
        return GV3_BD_FAB_BUDGET;
    g_lease_ready = 1;
    if (view < BD_SPACE_MIN)
        view = BD_SPACE_MIN;
    if (g_space_ready) {
        FabricSpaceTrim();
        if (!FabricSpaceDestroy())
            return GV3_BD_FAB_PINNED;
        g_space_ready = 0;
    }
    if (!FabricSpaceInit(view))
        return GV3_BD_FAB_BUDGET;
    g_space_ready = 1;
    g_view_budget = view;
    return bd_honor_budget();
}

int gv3_bd_fabric_open(const wchar_t *dir, gv3_bd_u64 budget_bytes, gv3_bd_u64 store_bytes)
{
    gv3_bd_u32 n = 0;
    int rc;
    if (g_open)
        gv3_bd_fabric_close();
    if (!dir || !dir[0] || budget_bytes < GV3_BD_FAB_PAGE || store_bytes < BD_HDR + 64)
        return GV3_BD_FAB_INVALID;
    while (dir[n] && n + 1 < GV3_BD_FAB_PATH) {
        g_dir[n] = dir[n];
        n++;
    }
    g_dir[n] = 0;
    CreateDirectoryW(g_dir, 0);
    g_budget = budget_bytes;
    g_page_budget = budget_bytes;
    g_lease_budget = budget_bytes;
    g_store_bytes = store_bytes;
    g_peak_store = 0;
    g_records = 0;
    g_postings = 0;
    if (FabricPageTableInit(256, 0) != 0)
        return GV3_BD_FAB_IO;
    g_pages_ready = 1;
    if (!FabricShardTableInit()) {
        gv3_bd_fabric_close();
        return GV3_BD_FAB_IO;
    }
    g_shards_ready = 1;
    rc = bd_apply_budget_runtime();
    if (rc != GV3_BD_FAB_OK) {
        gv3_bd_fabric_close();
        return rc;
    }
    rc = bd_reopen_chain();
    if (rc != GV3_BD_FAB_OK) {
        gv3_bd_fabric_close();
        return rc;
    }
    g_open = 1;
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_close(void)
{
    gv3_bd_u32 i;
    for (i = 0; i < g_nstores; i++) {
        if (g_stores[i].store) {
            bd_write_hdr(&g_stores[i]);
            while (g_stores[i].nres)
                bd_evict_one(&g_stores[i]);
            FabricStoreClose(g_stores[i].store);
            g_stores[i].store = 0;
        }
    }
    if (g_stores)
        bd_free(g_stores, (gv3_bd_u64)g_store_cap * sizeof(BdStore));
    g_stores = 0;
    g_nstores = 0;
    g_store_cap = 0;
    if (g_space_ready) {
        FabricSpaceTrim();
        FabricSpaceDestroy();
        g_space_ready = 0;
    }
    if (g_lease_ready) {
        FabricLeaseShutdown();
        g_lease_ready = 0;
    }
    if (g_shards_ready) {
        FabricShardTableShutdown();
        g_shards_ready = 0;
    }
    if (g_pages_ready) {
        FabricPageTableShutdown();
        g_pages_ready = 0;
    }
    g_open = 0;
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_set_budget(gv3_bd_u64 budget_bytes)
{
    int rc;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (budget_bytes < GV3_BD_FAB_PAGE)
        return GV3_BD_FAB_BUDGET;
    g_budget = budget_bytes;
    g_page_budget = budget_bytes;
    g_lease_budget = budget_bytes;
    rc = bd_apply_budget_runtime();
    g_peak_store = bd_resident_now();
    return rc;
}

int gv3_bd_fabric_put(const char *key, const char *value, gv3_bd_u64 *id_out)
{
    gv3_bd_u32 klen, vlen, nbytes;
    gv3_bd_u8 blob[16 + GV3_BD_FAB_KEY + GV3_BD_FAB_VAL + 8];
    gv3_bd_u64 id;
    int rc;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!key || !key[0] || !value)
        return GV3_BD_FAB_INVALID;
    klen = bd_len(key);
    vlen = bd_len(value);
    if (!klen || klen >= GV3_BD_FAB_KEY || vlen >= GV3_BD_FAB_VAL)
        return GV3_BD_FAB_INVALID;
    id = g_records + 1;
    bd_zero(blob, sizeof blob);
    blob[0] = (gv3_bd_u8)BD_REC;
    blob[1] = (gv3_bd_u8)(BD_REC >> 8);
    blob[2] = (gv3_bd_u8)(BD_REC >> 16);
    blob[3] = (gv3_bd_u8)(BD_REC >> 24);
    bd_copy(blob + 4, &klen, 4);
    bd_copy(blob + 8, &vlen, 4);
    bd_copy(blob + 16, &id, 8);
    bd_copy(blob + 24, key, klen);
    bd_copy(blob + 24 + klen, value, vlen);
    nbytes = bd_align8(24 + klen + vlen);
    rc = bd_append(0, blob, nbytes);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    g_records++;
    rc = bd_index_text(id, key);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    rc = bd_index_text(id, value);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    if (id_out)
        *id_out = id;
    return bd_honor_budget();
}

static int bd_walk_kind(gv3_bd_u32 kind, int (*fn)(BdStore *st, gv3_bd_u64 off, gv3_bd_u32 nbytes, void *ctx),
                        void *ctx)
{
    gv3_bd_u32 i;
    for (i = 0; i < g_nstores; i++) {
        BdStore *st = &g_stores[i];
        gv3_bd_u64 off;
        if (st->kind != kind)
            continue;
        off = BD_HDR;
        while (off + 16 <= st->used) {
            gv3_bd_u8 head[16];
            gv3_bd_u32 magic, a, b, nbytes;
            int rc = bd_read_bytes(st, off, head, 16);
            if (rc != GV3_BD_FAB_OK)
                return rc;
            magic = (gv3_bd_u32)head[0] | ((gv3_bd_u32)head[1] << 8) | ((gv3_bd_u32)head[2] << 16) |
                    ((gv3_bd_u32)head[3] << 24);
            bd_copy(&a, head + 4, 4);
            bd_copy(&b, head + 8, 4);
            if (kind == 0) {
                if (magic != BD_REC)
                    return GV3_BD_FAB_IO;
                nbytes = bd_align8(24 + a + b);
            } else {
                if (magic != BD_POST)
                    return GV3_BD_FAB_IO;
                nbytes = bd_align8(16 + a);
            }
            rc = fn(st, off, nbytes, ctx);
            if (rc != GV3_BD_FAB_OK && rc != GV3_BD_FAB_UNKNOWN)
                return rc;
            if (rc == GV3_BD_FAB_OK && kind == 0 && ctx)
                return GV3_BD_FAB_OK;
            off += nbytes;
        }
    }
    return GV3_BD_FAB_UNKNOWN;
}

typedef struct {
    const char *key;
    gv3_bd_u64 id;
    char *kout;
    gv3_bd_u32 kcap;
    char *vout;
    gv3_bd_u32 vcap;
    int found;
} BdGetCtx;

static int bd_get_cb(BdStore *st, gv3_bd_u64 off, gv3_bd_u32 nbytes, void *ctx)
{
    BdGetCtx *g = (BdGetCtx *)ctx;
    gv3_bd_u8 head[24];
    gv3_bd_u32 klen, vlen;
    gv3_bd_u64 id;
    char key[GV3_BD_FAB_KEY];
    char val[GV3_BD_FAB_VAL];
    int rc;
    (void)nbytes;
    rc = bd_read_bytes(st, off, head, 24);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    bd_copy(&klen, head + 4, 4);
    bd_copy(&vlen, head + 8, 4);
    bd_copy(&id, head + 16, 8);
    if (klen >= GV3_BD_FAB_KEY || vlen >= GV3_BD_FAB_VAL)
        return GV3_BD_FAB_IO;
    rc = bd_read_bytes(st, off + 24, key, klen);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    key[klen] = 0;
    rc = bd_read_bytes(st, off + 24 + klen, val, vlen);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    val[vlen] = 0;
    if (g->key && !bd_eq(key, g->key))
        return GV3_BD_FAB_UNKNOWN;
    if (g->id && id != g->id)
        return GV3_BD_FAB_UNKNOWN;
    g->found = 1;
    g->id = id;
    if (g->kout && g->kcap) {
        gv3_bd_u32 n = klen < g->kcap - 1 ? klen : g->kcap - 1;
        bd_copy(g->kout, key, n);
        g->kout[n] = 0;
    }
    if (g->vout && g->vcap) {
        gv3_bd_u32 n = vlen < g->vcap - 1 ? vlen : g->vcap - 1;
        bd_copy(g->vout, val, n);
        g->vout[n] = 0;
    }
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_get(const char *key, char *out, gv3_bd_u32 cap)
{
    BdGetCtx ctx;
    int rc;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!key || !out || !cap)
        return GV3_BD_FAB_INVALID;
    out[0] = 0;
    bd_zero(&ctx, sizeof ctx);
    ctx.key = key;
    ctx.vout = out;
    ctx.vcap = cap;
    rc = bd_walk_kind(0, bd_get_cb, &ctx);
    if (ctx.found)
        return GV3_BD_FAB_OK;
    return rc == GV3_BD_FAB_UNKNOWN ? GV3_BD_FAB_MISSING : rc;
}

int gv3_bd_fabric_read(gv3_bd_u64 id, char *key, gv3_bd_u32 kcap, char *val, gv3_bd_u32 vcap)
{
    BdGetCtx ctx;
    int rc;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!id)
        return GV3_BD_FAB_INVALID;
    bd_zero(&ctx, sizeof ctx);
    ctx.id = id;
    ctx.kout = key;
    ctx.kcap = kcap;
    ctx.vout = val;
    ctx.vcap = vcap;
    rc = bd_walk_kind(0, bd_get_cb, &ctx);
    if (ctx.found)
        return GV3_BD_FAB_OK;
    return rc == GV3_BD_FAB_UNKNOWN ? GV3_BD_FAB_MISSING : rc;
}

typedef struct {
    char toks[8][GV3_BD_FAB_TOKEN];
    gv3_bd_u32 ntok;
    BdHit *hits;
    gv3_bd_u32 cap;
    gv3_bd_u32 n;
} BdFindCtx;

static int bd_find_cb(BdStore *st, gv3_bd_u64 off, gv3_bd_u32 nbytes, void *ctx)
{
    BdFindCtx *f = (BdFindCtx *)ctx;
    gv3_bd_u8 head[16];
    gv3_bd_u32 tlen, i, j;
    gv3_bd_u64 id;
    char tok[GV3_BD_FAB_TOKEN];
    int rc;
    (void)nbytes;
    rc = bd_read_bytes(st, off, head, 16);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    bd_copy(&tlen, head + 4, 4);
    bd_copy(&id, head + 8, 8);
    if (!tlen || tlen >= GV3_BD_FAB_TOKEN)
        return GV3_BD_FAB_IO;
    rc = bd_read_bytes(st, off + 16, tok, tlen);
    if (rc != GV3_BD_FAB_OK)
        return rc;
    tok[tlen] = 0;
    for (i = 0; i < f->ntok; i++) {
        if (bd_len(f->toks[i]) == tlen && bd_ieq_tok(tok, f->toks[i], tlen)) {
            for (j = 0; j < f->n; j++) {
                if (f->hits[j].id == id) {
                    f->hits[j].hits++;
                    return GV3_BD_FAB_UNKNOWN;
                }
            }
            if (f->n < f->cap) {
                f->hits[f->n].id = id;
                f->hits[f->n].hits = 1;
                f->n++;
            }
            return GV3_BD_FAB_UNKNOWN;
        }
    }
    return GV3_BD_FAB_UNKNOWN;
}

int gv3_bd_fabric_find(const char *query, gv3_bd_u64 *ids, gv3_bd_u32 cap, gv3_bd_u32 *n_out)
{
    BdFindCtx ctx;
    gv3_bd_u32 io = 0, i, j;
    char tok[GV3_BD_FAB_TOKEN];
    int rc;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!query || !ids || !cap)
        return GV3_BD_FAB_INVALID;
    bd_zero(&ctx, sizeof ctx);
    ctx.hits = (BdHit *)bd_alloc((gv3_bd_u64)cap * sizeof(BdHit));
    if (!ctx.hits)
        return GV3_BD_FAB_OOM;
    ctx.cap = cap;
    while (ctx.ntok < 8 && bd_next_tok(query, &io, tok, sizeof tok)) {
        bd_copy(ctx.toks[ctx.ntok], tok, bd_len(tok) + 1);
        ctx.ntok++;
    }
    if (!ctx.ntok) {
        bd_free(ctx.hits, (gv3_bd_u64)cap * sizeof(BdHit));
        return GV3_BD_FAB_INVALID;
    }
    rc = bd_walk_kind(1, bd_find_cb, &ctx);
    if (rc != GV3_BD_FAB_OK && rc != GV3_BD_FAB_UNKNOWN) {
        bd_free(ctx.hits, (gv3_bd_u64)cap * sizeof(BdHit));
        return rc;
    }
    for (i = 0; i < ctx.n; i++) {
        for (j = i + 1; j < ctx.n; j++) {
            if (ctx.hits[j].hits > ctx.hits[i].hits) {
                BdHit tmp = ctx.hits[i];
                ctx.hits[i] = ctx.hits[j];
                ctx.hits[j] = tmp;
            }
        }
    }
    for (i = 0; i < ctx.n; i++)
        ids[i] = ctx.hits[i].id;
    if (n_out)
        *n_out = ctx.n;
    bd_free(ctx.hits, (gv3_bd_u64)cap * sizeof(BdHit));
    return ctx.n ? GV3_BD_FAB_OK : GV3_BD_FAB_MISSING;
}

gv3_bd_u64 gv3_bd_fabric_count(void)
{
    return g_open ? g_records : 0;
}

int gv3_bd_fabric_stats(Gv3BdFabricStats *out)
{
    gv3_bd_u8 raw[96];
    if (!out)
        return GV3_BD_FAB_INVALID;
    bd_zero(out, sizeof *out);
    out->budget_bytes = g_budget;
    out->page_budget_bytes = g_page_budget;
    out->lease_budget_bytes = g_lease_budget;
    out->view_budget_bytes = g_view_budget;
    out->store_resident_bytes = g_open ? bd_resident_now() : 0;
    out->peak_store_resident_bytes = g_peak_store;
    out->adapter_bytes = g_adapter;
    out->peak_adapter_bytes = g_peak_adapter;
    out->record_count = g_records;
    out->store_count = g_nstores;
    out->posting_count = g_postings;
    out->fabric_capacity = FabricGetCapacity();
    out->page_slots = BD_SLOT;
    out->open = g_open;
    if (g_space_ready && FabricSpaceStats(raw)) {
        /* FabricSpaceStatsBlock: peak_view_bytes at +0x28, view_budget at +0x08. */
        bd_copy(&out->space_peak_view_bytes, raw + 0x28, 8);
        bd_copy(&out->view_budget_bytes, raw + 0x08, 8);
    }
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_map_shard(const wchar_t *path, gv3_bd_u64 *logical_base, gv3_bd_u64 *size_out)
{
    long long id;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!path)
        return GV3_BD_FAB_INVALID;
    id = FabricSpaceMapShard(path);
    if (id < 0)
        return GV3_BD_FAB_IO;
    if (!FabricSpaceShardInfo((gv3_bd_u64)id, logical_base, size_out))
        return GV3_BD_FAB_IO;
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_space_read(gv3_bd_u64 logical, void *dst, gv3_bd_u64 length)
{
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!dst || !length)
        return GV3_BD_FAB_INVALID;
    return FabricSpaceRead(logical, dst, length) ? GV3_BD_FAB_OK : GV3_BD_FAB_IO;
}

int gv3_bd_fabric_open_lease_shard(const wchar_t *path, gv3_bd_u32 *slot_out)
{
    long long slot;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    if (!path || !slot_out)
        return GV3_BD_FAB_INVALID;
    slot = FabricShardTableOpen(path);
    if (slot < 0)
        return GV3_BD_FAB_IO;
    *slot_out = (gv3_bd_u32)slot;
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_lease_roundtrip(gv3_bd_u32 page_id, gv3_bd_u32 shard_slot,
                                  gv3_bd_u64 offset, gv3_bd_u32 length)
{
    gv3_bd_u64 gen = 0;
    void *p;
    if (!g_open)
        return GV3_BD_FAB_CLOSED;
    p = FabricLeaseAcquireEx(page_id, shard_slot, offset, length, &gen);
    if (!p || !gen)
        return GV3_BD_FAB_BUDGET;
    if (!FabricLeaseRelease(page_id, gen))
        return GV3_BD_FAB_IO;
    if (!FabricLeaseEvict(page_id, gen))
        return GV3_BD_FAB_IO;
    return GV3_BD_FAB_OK;
}

int gv3_bd_fabric_sha256_file(const wchar_t *path, gv3_bd_u8 out32[32])
{
    HANDLE h;
    gv3_bd_u8 *buf;
    DWORD got = 0;
    LARGE_INTEGER sz;
    int rc = GV3_BD_FAB_IO;
    if (!path || !out32)
        return GV3_BD_FAB_INVALID;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_BD_FAB_IO;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(h);
        return GV3_BD_FAB_IO;
    }
    buf = (gv3_bd_u8 *)bd_alloc((gv3_bd_u64)sz.QuadPart ? (gv3_bd_u64)sz.QuadPart : 1);
    if (!buf) {
        CloseHandle(h);
        return GV3_BD_FAB_OOM;
    }
    if (ReadFile(h, buf, (DWORD)sz.QuadPart, &got, 0) && got == (DWORD)sz.QuadPart) {
        FabricSHA256(buf, (gv3_bd_u64)got, out32);
        rc = GV3_BD_FAB_OK;
    }
    bd_free(buf, (gv3_bd_u64)sz.QuadPart ? (gv3_bd_u64)sz.QuadPart : 1);
    CloseHandle(h);
    return rc;
}

int gv3_bd_fabric_runtime_probe(void)
{
    /* FabricRuntimeLoad requires a live model and non-null options.
       BD10 does not run inference. Binding FabricRuntimeFree proves the
       runtime object is linked; a null free is defined as a no-op. */
    FabricRuntimeFree(0);
    return GV3_BD_FAB_OK;
}
