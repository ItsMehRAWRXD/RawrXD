/* Isolated Mind session ownership: per-slot locks, TLS current session,
   cancellation, and evidence identifiers. Helper serialization remains on
   while telem/context/intel/mindx stay process-static. Kernel32 only. */
#include "gv3_session_state.h"

#define GV3_SS_INTERVALS 32

typedef struct {
    u32 cur;
    void *block;
    u32 block_n;
} SsTls;

typedef struct {
    u64 start_us, end_us;
    u32 slot;
    u32 tid;
} SsIv;

static CRITICAL_SECTION g_engine, g_helper;
static CRITICAL_SECTION g_slot[GV3_SS_MAX];
static int g_ok;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static char g_name[GV3_SS_MAX][96];
static volatile long g_cancel[GV3_SS_MAX];
static u32 g_evidence[GV3_SS_MAX];
static SsIv g_iv[GV3_SS_INTERVALS];
static u32 g_niv;
static u32 g_overlap;

/* Dependents gv3_telem, gv3_context, gv3_compress/intel, gv3_mindx,
   gv3_acquire and gv3_correct still keep process statics. Holding the
   helper lock for a full Mind request keeps those modules fail-closed
   until they become reentrant. */
static const u32 g_helper_serialize = 1;

static SsTls *tls_slot(void) {
    SsTls *t;
    if (g_tls == TLS_OUT_OF_INDEXES) return 0;
    t = (SsTls *)TlsGetValue(g_tls);
    if (t) return t;
    t = (SsTls *)gv_alloc(sizeof(SsTls));
    if (!t) return 0;
    gv_zero(t, sizeof(SsTls));
    t->cur = 0;
    if (!TlsSetValue(g_tls, t)) { gv_free(t); return 0; }
    return t;
}

int gv3_ss_init(void) {
    u32 i;
    if (g_ok) return 1;
    InitializeCriticalSection(&g_engine);
    InitializeCriticalSection(&g_helper);
    for (i = 0; i < GV3_SS_MAX; i++) InitializeCriticalSection(&g_slot[i]);
    g_tls = TlsAlloc();
    if (g_tls == TLS_OUT_OF_INDEXES) return 0;
    g_ok = 1;
    return 1;
}

void gv3_ss_engine_lock(void) { if (g_ok) EnterCriticalSection(&g_engine); }
void gv3_ss_engine_unlock(void) { if (g_ok) LeaveCriticalSection(&g_engine); }
void gv3_ss_helper_lock(void) { if (g_ok && g_helper_serialize) EnterCriticalSection(&g_helper); }
void gv3_ss_helper_unlock(void) { if (g_ok && g_helper_serialize) LeaveCriticalSection(&g_helper); }

int gv3_ss_slot_lock(u32 slot) {
    if (!g_ok || slot >= GV3_SS_MAX) return 0;
    EnterCriticalSection(&g_slot[slot]);
    return 1;
}

void gv3_ss_slot_unlock(u32 slot) {
    if (g_ok && slot < GV3_SS_MAX) LeaveCriticalSection(&g_slot[slot]);
}

void gv3_ss_set_cur(u32 slot) {
    SsTls *t = tls_slot();
    if (t && slot < GV3_SS_MAX) t->cur = slot;
}

u32 gv3_ss_cur(void) {
    SsTls *t = tls_slot();
    return t ? t->cur : 0;
}

void gv3_ss_reset_slots(void) {
    u32 i;
    gv3_ss_engine_lock();
    for (i = 0; i < GV3_SS_MAX; i++) {
        g_name[i][0] = 0;
        g_cancel[i] = 0;
        g_evidence[i] = 0;
    }
    g_niv = 0;
    g_overlap = 0;
    gv3_ss_engine_unlock();
    gv3_ss_set_cur(0);
}

void gv3_ss_cancel_slot(u32 slot) {
    if (slot < GV3_SS_MAX) InterlockedExchange(&g_cancel[slot], 1);
}

void gv3_ss_clear_cancel(u32 slot) {
    if (slot < GV3_SS_MAX) InterlockedExchange(&g_cancel[slot], 0);
}

int gv3_ss_cancelled(u32 slot) {
    if (slot >= GV3_SS_MAX) return 1;
    return g_cancel[slot] != 0;
}

u32 gv3_ss_evidence(u32 slot) {
    return slot < GV3_SS_MAX ? g_evidence[slot] : 0;
}

u32 gv3_ss_bump_evidence(u32 slot) {
    if (slot >= GV3_SS_MAX) return 0;
    g_evidence[slot]++;
    if (!g_evidence[slot]) g_evidence[slot] = 1;
    return g_evidence[slot];
}

void gv3_ss_bind_name(u32 slot, const char *name) {
    u32 i = 0;
    if (slot >= GV3_SS_MAX) return;
    if (!name) { g_name[slot][0] = 0; return; }
    while (name[i] && i + 1 < 96) { g_name[slot][i] = name[i]; i++; }
    g_name[slot][i] = 0;
}

const char *gv3_ss_name(u32 slot) {
    return slot < GV3_SS_MAX ? g_name[slot] : "";
}

int gv3_ss_find_name(const char *name) {
    u32 i;
    if (!name || !name[0]) return -1;
    for (i = 0; i < GV3_SS_MAX; i++) if (g_name[i][0] && gv_eq(g_name[i], name)) return (int)i;
    return -1;
}

void *gv3_ss_tls_block(u32 bytes) {
    SsTls *t = tls_slot();
    if (!t || !bytes) return 0;
    if (t->block && t->block_n >= bytes) return t->block;
    if (t->block) gv_free(t->block);
    t->block = gv_alloc(bytes);
    t->block_n = t->block ? bytes : 0;
    if (t->block) gv_zero(t->block, bytes);
    return t->block;
}

void gv3_ss_tls_release(void) {
    SsTls *t;
    if (g_tls == TLS_OUT_OF_INDEXES) return;
    t = (SsTls *)TlsGetValue(g_tls);
    if (!t) return;
    if (t->block) gv_free(t->block);
    gv_free(t);
    TlsSetValue(g_tls, 0);
}

void gv3_ss_clear_intervals(void) {
    gv3_ss_engine_lock();
    g_niv = 0;
    g_overlap = 0;
    gv3_ss_engine_unlock();
}

void gv3_ss_note_interval(u64 start_us, u64 end_us, u32 slot) {
    u32 i;
    gv3_ss_engine_lock();
    if (g_niv < GV3_SS_INTERVALS) {
        g_iv[g_niv].start_us = start_us;
        g_iv[g_niv].end_us = end_us;
        g_iv[g_niv].slot = slot;
        g_iv[g_niv].tid = GetCurrentThreadId();
        g_niv++;
    }
    g_overlap = 0;
    for (i = 0; i < g_niv; i++) {
        u32 j;
        for (j = i + 1; j < g_niv; j++) {
            if (g_iv[i].tid == g_iv[j].tid) continue;
            if (g_iv[i].slot == g_iv[j].slot) continue;
            if (g_iv[i].start_us < g_iv[j].end_us && g_iv[j].start_us < g_iv[i].end_us) g_overlap = 1;
        }
    }
    gv3_ss_engine_unlock();
}

u32 gv3_ss_last_overlap(void) { return g_overlap; }
u32 gv3_ss_helper_serialize(void) { return g_helper_serialize; }
