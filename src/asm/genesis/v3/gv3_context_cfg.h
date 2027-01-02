/* Native Genesis context & session configuration contract (Kernel32 only, zero CRT).
   Defaults are active natively without environment variables and without any GGUF model.
   Environment variables override numeric/string fields when explicitly set. */
#ifndef GV3_CONTEXT_CFG_H
#define GV3_CONTEXT_CFG_H
#include "gv3.h"

typedef struct {
    u64 context_tokens;              /* GENESIS_CONTEXT_TOKENS (default 2,000,000) */
    u64 session_max_turns;           /* GENESIS_SESSION_MAX_TURNS (default 4096) */
    u64 active_context_tokens;       /* GENESIS_ACTIVE_CONTEXT_TOKENS (default 32768) */
    u64 context_page_tokens;         /* GENESIS_CONTEXT_PAGE_TOKENS (default 4096) */
    u64 persistent_context;          /* GENESIS_PERSISTENT_CONTEXT (default 1) */
    u64 incremental_indexing;        /* GENESIS_INCREMENTAL_INDEXING (default 1) */
    u64 eviction_lossless;           /* GENESIS_CONTEXT_EVICTION_LOSSLESS (default 1) */
    u64 retained_budget_bytes;       /* GENESIS_RETAINED_BUDGET_BYTES (default 52428800) */
    u64 external_model_required;     /* GENESIS_EXTERNAL_MODEL_REQUIRED (always 0 for native context) */
} Gv3ContextCfg;

/* Returns the process-wide config, loading environment overrides on first call. */
const Gv3ContextCfg *gv3_context_cfg(void);
/* Reload configuration from environment (used by tests that change env mid-process). */
void gv3_context_cfg_reload(void);
/* Append KEY=VALUE lines to out (appends with leading newline if out is non-empty). */
void gv3_context_cfg_emit(const Gv3ContextCfg *cfg, char *out, u32 cap);

#endif
