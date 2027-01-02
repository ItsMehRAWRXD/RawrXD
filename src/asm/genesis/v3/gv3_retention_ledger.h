/* Authoritative aggregate retention ledger for Genesis native persistent intelligence.
   Enforces one shared 50 MiB ceiling (52428800 bytes) across RAG corpus/index/metadata,
   executable mechanisms & skill memory, intelligence acquisition records (intel.acq),
   provenance files, and temporary persistence files (.tmp siblings) under the mind root.
   Kernel32 only, zero CRT. */
#ifndef GV3_RETENTION_LEDGER_H
#define GV3_RETENTION_LEDGER_H
#include "gv3.h"

#define GV3_RETENTION_MAX_BYTES 52428800ull

typedef struct {
    u64 rag_bytes;        /* persisted RAG corpus + index + metadata + checkpoints + .tmp */
    u64 mech_bytes;       /* executable mechanisms / skill memory bytes */
    u64 acq_bytes;        /* intel.acq + acquisition records */
    u64 prov_bytes;       /* provenance / other persistent mind files + temporary persistence files */
    u64 other_mind_bytes; /* any additional on-disk persistent files in mind root not counted above */
    u64 total_bytes;      /* authoritative aggregate (max of logical sum and physical root walk) */
    u64 ceiling_bytes;    /* 52428800 unless a tighter test cap is installed */
} Gv3RetentionSnapshot;

/* Bind the ledger to the mind root. Idempotent. */
void gv3_retention_bind(const wchar_t *mind_root);
const wchar_t *gv3_retention_root_w(void);

/* Measure current aggregate occupancy from disk + runtime byte counters. */
Gv3RetentionSnapshot gv3_retention_snapshot(void);
u64 gv3_retention_total_bytes(void);
u64 gv3_retention_ceiling(void);

/* Returns 1 iff writing additional `extra` bytes keeps aggregate <= ceiling. */
int gv3_retention_room(u64 extra);

/* Atomic-style budget check for replacing existing on-disk size `old_bytes` with `new_bytes`.
   Pass old_bytes=0 for pure appends. */
int gv3_retention_can_replace(u64 old_bytes, u64 new_bytes);

/* Optional tighter ceiling for boundary tests; values above 52428800 are clamped to 52428800. */
void gv3_retention_set_ceiling_override(u64 ceiling_or_zero_for_default);

/* Format standard telemetry keys (RETAINED_INTELLIGENCE_BYTES=..., etc.) into out. */
void gv3_retention_emit_kv(char *out, u32 cap);

#endif
