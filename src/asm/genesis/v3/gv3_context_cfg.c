#include "gv3_context_cfg.h"
#include "gv3_retention_ledger.h"

#define CTX_CFG_MAX_TOKENS (64ull * 1024ull * 1024ull)
#define CTX_CFG_MAX_TURNS  (1000000000ull)

static Gv3ContextCfg g_cfg;
static volatile LONG g_cfg_init = 0;

static u64 cfg_env_u64(const char *name, u64 defv, u64 minv, u64 maxv) {
    char buf[64];
    DWORD n = GetEnvironmentVariableA(name, buf, (DWORD)sizeof buf);
    u64 v = 0;
    if (!n || n >= sizeof buf) return defv;
    if (!gv_u64(buf, &v)) return defv;
    if (v < minv) v = minv;
    if (v > maxv) v = maxv;
    return v;
}

void gv3_context_cfg_reload(void) {
    g_cfg.context_tokens = cfg_env_u64("GENESIS_CONTEXT_TOKENS", 2000000ull, 1ull, CTX_CFG_MAX_TOKENS);
    g_cfg.session_max_turns = cfg_env_u64("GENESIS_SESSION_MAX_TURNS", 4096ull, 1ull, CTX_CFG_MAX_TURNS);
    g_cfg.active_context_tokens = cfg_env_u64("GENESIS_ACTIVE_CONTEXT_TOKENS", 32768ull, 256ull, CTX_CFG_MAX_TOKENS);
    g_cfg.context_page_tokens = cfg_env_u64("GENESIS_CONTEXT_PAGE_TOKENS", 4096ull, 64ull, CTX_CFG_MAX_TOKENS);
    if (g_cfg.active_context_tokens < g_cfg.context_page_tokens)
        g_cfg.active_context_tokens = g_cfg.context_page_tokens;
    g_cfg.persistent_context = cfg_env_u64("GENESIS_PERSISTENT_CONTEXT", 1ull, 0ull, 1ull);
    g_cfg.incremental_indexing = cfg_env_u64("GENESIS_INCREMENTAL_INDEXING", 1ull, 0ull, 1ull);
    g_cfg.eviction_lossless = cfg_env_u64("GENESIS_CONTEXT_EVICTION_LOSSLESS", 1ull, 0ull, 1ull);
    g_cfg.retained_budget_bytes = cfg_env_u64("GENESIS_RETAINED_BUDGET_BYTES", GV3_RETENTION_MAX_BYTES,
                                             65536ull, GV3_RETENTION_MAX_BYTES);
    /* Native context never requires an external GGUF model; report 0 regardless of override. */
    g_cfg.external_model_required = 0ull;
}

const Gv3ContextCfg *gv3_context_cfg(void) {
    if (InterlockedCompareExchange(&g_cfg_init, 1, 0) == 0) {
        gv3_context_cfg_reload();
        InterlockedExchange(&g_cfg_init, 2);
    } else {
        while (g_cfg_init != 2) Sleep(0);
    }
    return &g_cfg;
}

static void cput(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}
static void cputu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24];
    int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    cput(out, cap, n, t + i);
}
static void ckv(char *out, u32 cap, u32 *n, const char *k, u64 v) {
    if (*n) cput(out, cap, n, "\n");
    cput(out, cap, n, k);
    cput(out, cap, n, "=");
    cputu(out, cap, n, v);
}

void gv3_context_cfg_emit(const Gv3ContextCfg *cfg, char *out, u32 cap) {
    u32 n;
    if (!cfg) cfg = gv3_context_cfg();
    if (!out || cap < 64) return;
    n = gv_len(out);
    ckv(out, cap, &n, "GENESIS_CONTEXT_TOKENS", cfg->context_tokens);
    ckv(out, cap, &n, "GENESIS_SESSION_MAX_TURNS", cfg->session_max_turns);
    ckv(out, cap, &n, "GENESIS_ACTIVE_CONTEXT_TOKENS", cfg->active_context_tokens);
    ckv(out, cap, &n, "GENESIS_CONTEXT_PAGE_TOKENS", cfg->context_page_tokens);
    ckv(out, cap, &n, "GENESIS_PERSISTENT_CONTEXT", cfg->persistent_context);
    ckv(out, cap, &n, "GENESIS_INCREMENTAL_INDEXING", cfg->incremental_indexing);
    ckv(out, cap, &n, "GENESIS_CONTEXT_EVICTION_LOSSLESS", cfg->eviction_lossless);
    ckv(out, cap, &n, "GENESIS_RETAINED_BUDGET_BYTES", cfg->retained_budget_bytes);
    ckv(out, cap, &n, "GENESIS_EXTERNAL_MODEL_REQUIRED", 0ull);
    ckv(out, cap, &n, "GENESIS_CONTEXT_KV_CACHE_REQUIRED", 0ull);
    ckv(out, cap, &n, "GENESIS_CONTEXT_EXTERNAL_MODEL_LOADED", 0ull);
}
