/* Isolated Hex Mag specialist sessions. Kernel32 only, no CRT.
   Slot state is never shared across sessions. The table lock covers only
   open/close bookkeeping. A slot is marked busy, then gv3_hex_prog runs
   without the table lock so independent sessions can overlap. */
#include "gv3_hex_session.h"

typedef struct {
    u32 live;
    u32 busy;
    u32 parent_id;
    u32 child_id;
    u32 depth;
    u32 tid;
    u32 hp_status;
    u32 accepted;
    u32 canary;
    u64 start_us;
    u64 end_us;
    char marker[GV3_HS_MARK];
    char spec[512];
    char src[GV3_HP_SRC];
    GvHexProgResult result;
} HsSlot;

typedef struct {
    u32 id;
    const char *spec;
    int rc;
} HsWork;

static CRITICAL_SECTION g_table;
static CRITICAL_SECTION g_slot_cs[GV3_HS_MAX];
static HsSlot g_slot[GV3_HS_MAX];
static int g_ready;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static HANDLE g_child_th[GV3_HS_MAX];

static void hs_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 hs_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void hs_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    }
    d[i] = 0;
}

static u32 hs_canary_of(u32 id)
{
    return 0xA5A50000u | (id + 1u);
}

u64 gv3_hex_session_now_us(void)
{
    LARGE_INTEGER f, c;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&c) || !f.QuadPart)
        return 0;
    return (u64)((c.QuadPart * 1000000ll) / f.QuadPart);
}

u32 gv3_hex_session_overlap(u64 a0, u64 a1, u64 b0, u64 b1)
{
    if (!a0 || !a1 || !b0 || !b1)
        return 0;
    if (a1 < a0 || b1 < b0)
        return 0;
    return (a0 < b1 && b0 < a1) ? 1u : 0u;
}

static void hs_set_cur(u32 id)
{
    if (g_tls == TLS_OUT_OF_INDEXES)
        return;
    TlsSetValue(g_tls, (LPVOID)(ULONG_PTR)id);
}

static int hs_index(u32 id)
{
    if (!id || id > GV3_HS_MAX)
        return -1;
    return (int)(id - 1u);
}

int gv3_hex_session_init(void)
{
    u32 i;
    if (g_ready)
        return GV3_HS_OK;
    InitializeCriticalSection(&g_table);
    for (i = 0; i < GV3_HS_MAX; i++) {
        InitializeCriticalSection(&g_slot_cs[i]);
        hs_zero(&g_slot[i], sizeof g_slot[i]);
        g_child_th[i] = 0;
    }
    g_tls = TlsAlloc();
    if (g_tls == TLS_OUT_OF_INDEXES) {
        for (i = 0; i < GV3_HS_MAX; i++)
            DeleteCriticalSection(&g_slot_cs[i]);
        DeleteCriticalSection(&g_table);
        return GV3_HS_NOT_INIT;
    }
    g_ready = 1;
    return GV3_HS_OK;
}

void gv3_hex_session_shutdown(void)
{
    u32 i;
    if (!g_ready)
        return;
    for (i = 0; i < GV3_HS_MAX; i++) {
        if (g_child_th[i]) {
            WaitForSingleObject(g_child_th[i], 8000);
            CloseHandle(g_child_th[i]);
            g_child_th[i] = 0;
        }
        DeleteCriticalSection(&g_slot_cs[i]);
        hs_zero(&g_slot[i], sizeof g_slot[i]);
    }
    if (g_tls != TLS_OUT_OF_INDEXES) {
        TlsFree(g_tls);
        g_tls = TLS_OUT_OF_INDEXES;
    }
    DeleteCriticalSection(&g_table);
    g_ready = 0;
}

int gv3_hex_session_ready(void)
{
    return g_ready ? 1 : 0;
}

int gv3_hex_session_open(const char *marker, u32 *id_out)
{
    u32 i;
    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (!marker || !marker[0] || !id_out)
        return GV3_HS_ARGS;
    if (hs_len(marker) + 1 > GV3_HS_MARK)
        return GV3_HS_ARGS;
    EnterCriticalSection(&g_table);
    for (i = 0; i < GV3_HS_MAX; i++) {
        if (!g_slot[i].live) {
            hs_zero(&g_slot[i], sizeof g_slot[i]);
            g_slot[i].live = 1;
            g_slot[i].canary = hs_canary_of(i);
            hs_copy(g_slot[i].marker, GV3_HS_MARK, marker);
            *id_out = i + 1u;
            LeaveCriticalSection(&g_table);
            return GV3_HS_OK;
        }
    }
    LeaveCriticalSection(&g_table);
    return GV3_HS_CAPACITY;
}

int gv3_hex_session_close(u32 id)
{
    int ix = hs_index(id);
    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (ix < 0)
        return GV3_HS_ARGS;
    EnterCriticalSection(&g_slot_cs[ix]);
    EnterCriticalSection(&g_table);
    if (!g_slot[ix].live) {
        LeaveCriticalSection(&g_table);
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_NOT_FOUND;
    }
    if (g_slot[ix].busy) {
        LeaveCriticalSection(&g_table);
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_BUSY;
    }
    if (g_child_th[ix]) {
        LeaveCriticalSection(&g_table);
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_BUSY;
    }
    hs_zero(&g_slot[ix], sizeof g_slot[ix]);
    LeaveCriticalSection(&g_table);
    LeaveCriticalSection(&g_slot_cs[ix]);
    return GV3_HS_OK;
}

int gv3_hex_session_set_marker(u32 id, const char *marker)
{
    int ix = hs_index(id);
    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (ix < 0 || !marker || !marker[0])
        return GV3_HS_ARGS;
    if (hs_len(marker) + 1 > GV3_HS_MARK)
        return GV3_HS_ARGS;
    EnterCriticalSection(&g_slot_cs[ix]);
    if (!g_slot[ix].live) {
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_NOT_FOUND;
    }
    hs_copy(g_slot[ix].marker, GV3_HS_MARK, marker);
    LeaveCriticalSection(&g_slot_cs[ix]);
    return GV3_HS_OK;
}

int gv3_hex_session_view(u32 id, GvHexSessionView *out)
{
    int ix = hs_index(id);
    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (ix < 0 || !out)
        return GV3_HS_ARGS;
    hs_zero(out, sizeof *out);
    EnterCriticalSection(&g_slot_cs[ix]);
    if (!g_slot[ix].live) {
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_NOT_FOUND;
    }
    out->id = id;
    out->live = g_slot[ix].live;
    out->busy = g_slot[ix].busy;
    out->parent_id = g_slot[ix].parent_id;
    out->child_id = g_slot[ix].child_id;
    out->depth = g_slot[ix].depth;
    out->tid = g_slot[ix].tid;
    out->hp_status = g_slot[ix].hp_status;
    out->accepted = g_slot[ix].accepted;
    out->canary = g_slot[ix].canary;
    out->start_us = g_slot[ix].start_us;
    out->end_us = g_slot[ix].end_us;
    hs_copy(out->marker, GV3_HS_MARK, g_slot[ix].marker);
    hs_copy(out->src, GV3_HP_SRC, g_slot[ix].src);
    out->result = g_slot[ix].result;
    LeaveCriticalSection(&g_slot_cs[ix]);
    return GV3_HS_OK;
}

int gv3_hex_session_run(u32 id, const char *spec)
{
    int ix = hs_index(id);
    int prc;
    char local_spec[512];
    char local_src[GV3_HP_SRC];
    GvHexProgResult local_res;
    u64 t0, t1;
    u32 tid;

    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (ix < 0 || !spec || !spec[0])
        return GV3_HS_ARGS;
    if (hs_len(spec) + 1 > 512)
        return GV3_HS_ARGS;

    EnterCriticalSection(&g_slot_cs[ix]);
    if (!g_slot[ix].live) {
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_NOT_FOUND;
    }
    if (g_slot[ix].busy) {
        LeaveCriticalSection(&g_slot_cs[ix]);
        return GV3_HS_BUSY;
    }
    g_slot[ix].busy = 1;
    hs_copy(g_slot[ix].spec, 512, spec);
    hs_copy(local_spec, 512, spec);
    hs_zero(local_src, sizeof local_src);
    hs_zero(&local_res, sizeof local_res);
    tid = GetCurrentThreadId();
    g_slot[ix].tid = tid;
    hs_set_cur(id);
    t0 = gv3_hex_session_now_us();
    g_slot[ix].start_us = t0;
    LeaveCriticalSection(&g_slot_cs[ix]);

    prc = gv3_hex_prog(local_spec, local_src, GV3_HP_SRC, &local_res);
    t1 = gv3_hex_session_now_us();

    EnterCriticalSection(&g_slot_cs[ix]);
    g_slot[ix].end_us = t1;
    g_slot[ix].hp_status = (u32)prc;
    g_slot[ix].accepted = (prc == GV3_HP_OK && local_res.accepted) ? 1u : 0u;
    g_slot[ix].result = local_res;
    if (g_slot[ix].accepted)
        hs_copy(g_slot[ix].src, GV3_HP_SRC, local_src);
    else
        g_slot[ix].src[0] = 0;
    g_slot[ix].busy = 0;
    LeaveCriticalSection(&g_slot_cs[ix]);
    hs_set_cur(0);
    return (prc == GV3_HP_OK) ? GV3_HS_OK : GV3_HS_PROG;
}

static DWORD WINAPI hs_batch_thread(LPVOID p)
{
    HsWork *w = (HsWork *)p;
    if (!w)
        return 1;
    w->rc = gv3_hex_session_run(w->id, w->spec);
    return 0;
}

static void hs_fill_batch_slot(GvHexBatch *out, u32 k, u32 id)
{
    GvHexSessionView v;
    hs_zero(&v, sizeof v);
    if (gv3_hex_session_view(id, &v) != GV3_HS_OK)
        return;
    out->id[k] = id;
    out->tid[k] = v.tid;
    out->status[k] = v.hp_status;
    out->start_us[k] = v.start_us;
    out->end_us[k] = v.end_us;
    if (v.accepted)
        out->accepted++;
}

int gv3_hex_session_batch(u32 n, const u32 *ids, const char *const *specs,
                          u32 concurrent, GvHexBatch *out)
{
    HANDLE th[GV3_HS_MAX];
    HsWork work[GV3_HS_MAX];
    u32 i, j, started;
    u64 t0, t1;
    int rc;

    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (!n || n > GV3_HS_MAX || !ids || !specs || !out)
        return GV3_HS_ARGS;
    hs_zero(out, sizeof *out);
    out->n = n;
    out->concurrent = concurrent ? 1u : 0u;
    for (i = 0; i < n; i++) {
        if (!ids[i] || !specs[i] || !specs[i][0])
            return GV3_HS_ARGS;
        for (j = 0; j < i; j++) {
            if (ids[j] == ids[i])
                return GV3_HS_ARGS;
        }
    }

    t0 = gv3_hex_session_now_us();
    if (!concurrent) {
        for (i = 0; i < n; i++) {
            rc = gv3_hex_session_run(ids[i], specs[i]);
            (void)rc;
            hs_fill_batch_slot(out, i, ids[i]);
        }
    } else {
        started = 0;
        for (i = 0; i < n; i++) {
            work[i].id = ids[i];
            work[i].spec = specs[i];
            work[i].rc = GV3_HS_PROG;
            th[i] = CreateThread(0, 0, hs_batch_thread, &work[i], 0, 0);
            if (!th[i]) {
                for (j = 0; j < started; j++) {
                    WaitForSingleObject(th[j], 8000);
                    CloseHandle(th[j]);
                }
                return GV3_HS_CHILD;
            }
            started++;
        }
        WaitForMultipleObjects(n, th, 1, 8000);
        for (i = 0; i < n; i++) {
            WaitForSingleObject(th[i], 8000);
            CloseHandle(th[i]);
            hs_fill_batch_slot(out, i, ids[i]);
        }
    }
    t1 = gv3_hex_session_now_us();
    if (t1 >= t0)
        out->wall_us = t1 - t0;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (gv3_hex_session_overlap(out->start_us[i], out->end_us[i],
                                        out->start_us[j], out->end_us[j]))
                out->overlap_pairs++;
        }
        out->distinct_tids++;
        for (j = 0; j < i; j++) {
            if (out->tid[j] == out->tid[i]) {
                out->distinct_tids--;
                break;
            }
        }
    }
    return GV3_HS_OK;
}

static DWORD WINAPI hs_child_thread(LPVOID p)
{
    HsWork *w = (HsWork *)p;
    if (!w)
        return 1;
    w->rc = gv3_hex_session_run(w->id, w->spec);
    return 0;
}

/* Child work records live for the join window. One outstanding child per parent. */
static HsWork g_child_work[GV3_HS_MAX];

int gv3_hex_session_delegate_start(u32 parent_id, const char *child_marker,
                                   const char *child_spec, u32 *child_id_out)
{
    int pix = hs_index(parent_id);
    u32 child = 0;
    int cix;
    int orc;

    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (pix < 0 || !child_marker || !child_spec || !child_spec[0] || !child_id_out)
        return GV3_HS_ARGS;

    EnterCriticalSection(&g_slot_cs[pix]);
    if (!g_slot[pix].live) {
        LeaveCriticalSection(&g_slot_cs[pix]);
        return GV3_HS_NOT_FOUND;
    }
    if (g_slot[pix].depth + 1u >= GV3_HS_DEPTH_MAX) {
        LeaveCriticalSection(&g_slot_cs[pix]);
        return GV3_HS_DEPTH;
    }
    if (g_slot[pix].child_id) {
        LeaveCriticalSection(&g_slot_cs[pix]);
        return GV3_HS_BUSY;
    }
    LeaveCriticalSection(&g_slot_cs[pix]);

    orc = gv3_hex_session_open(child_marker, &child);
    if (orc != GV3_HS_OK)
        return orc;
    cix = hs_index(child);
    EnterCriticalSection(&g_slot_cs[cix]);
    g_slot[cix].parent_id = parent_id;
    EnterCriticalSection(&g_slot_cs[pix]);
    g_slot[cix].depth = g_slot[pix].depth + 1u;
    LeaveCriticalSection(&g_slot_cs[pix]);
    if (hs_len(child_spec) + 1 > 512) {
        LeaveCriticalSection(&g_slot_cs[cix]);
        gv3_hex_session_close(child);
        return GV3_HS_ARGS;
    }
    hs_copy(g_slot[cix].spec, 512, child_spec);
    LeaveCriticalSection(&g_slot_cs[cix]);

    if (g_child_th[cix]) {
        gv3_hex_session_close(child);
        return GV3_HS_BUSY;
    }
    g_child_work[cix].id = child;
    g_child_work[cix].spec = g_slot[cix].spec;
    g_child_work[cix].rc = GV3_HS_PROG;
    g_child_th[cix] = CreateThread(0, 0, hs_child_thread, &g_child_work[cix], 0, 0);
    if (!g_child_th[cix]) {
        gv3_hex_session_close(child);
        return GV3_HS_CHILD;
    }

    EnterCriticalSection(&g_slot_cs[pix]);
    g_slot[pix].child_id = child;
    LeaveCriticalSection(&g_slot_cs[pix]);
    *child_id_out = child;
    return GV3_HS_OK;
}

int gv3_hex_session_delegate_join(u32 parent_id, u32 child_id)
{
    int pix = hs_index(parent_id);
    int cix = hs_index(child_id);
    DWORD wr;
    int crc;

    if (!g_ready)
        return GV3_HS_NOT_INIT;
    if (pix < 0 || cix < 0)
        return GV3_HS_ARGS;
    if (!g_child_th[cix])
        return GV3_HS_CHILD;
    wr = WaitForSingleObject(g_child_th[cix], 8000);
    CloseHandle(g_child_th[cix]);
    g_child_th[cix] = 0;
    crc = g_child_work[cix].rc;
    if (wr != WAIT_OBJECT_0)
        return GV3_HS_CHILD;
    EnterCriticalSection(&g_slot_cs[pix]);
    if (g_slot[pix].live && g_slot[pix].child_id == child_id)
        g_slot[pix].child_id = child_id;
    LeaveCriticalSection(&g_slot_cs[pix]);
    return crc == GV3_HS_OK ? GV3_HS_OK : GV3_HS_PROG;
}
