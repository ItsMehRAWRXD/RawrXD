/* Native active and persistent context engine. Kernel32 only, zero CRT.
   Incremental token indexing (one pass at ingest, zero full rescans at query),
   lossless page eviction (active window pages stay RAM-resident; older pages
   remain on disk and are loaded on demand without token loss), typed multi-slot
   event facts, coreference across turns, supersession, cross-page composition,
   and RAMF session-state persistence/recovery. External GGUF models are never
   loaded or required. */
#ifndef GV3_CONTEXT_H
#define GV3_CONTEXT_H
#include "gv3.h"

#define GV3_CONTEXT_TARGET 2000000ull

int gv3_context_bind(const wchar_t *root, const char *session);
int gv3_context_load(const char *path, char *why, u32 cap);
int gv3_context_append(const char *path, char *why, u32 cap);
/* In-memory incremental text ingest (no file needed). reset != 0 starts a fresh context. */
int gv3_context_ingest_text(const char *text, u64 bytes, const char *source_label, int reset,
                           char *why, u32 wcap);

u64 gv3_context_tokens(void);
u64 gv3_context_bytes(void);
u32 gv3_context_facts(void);
int gv3_context_recall(const char *query, char *out, u32 cap);
int gv3_context_ask(const char *question, char *answer, u32 acap, char *why, u32 wcap);
int gv3_context_fact(const char *name, char *out, u32 cap, u64 *pos);
u32 gv3_context_status(char *out, u32 cap);
u64 gv3_context_load_us(void);
u64 gv3_context_query_us(void);
u32 gv3_context_rescans(void);
u32 gv3_context_index_hits(void);
u64 gv3_context_index_bytes(void);

/* Continuous session & RAMF lifecycle. */
void gv3_context_note_turn(const char *utterance);
u64 gv3_context_turns(void);
u64 gv3_context_pages_total(void);
u64 gv3_context_pages_resident(void);
u64 gv3_context_evictions(void);
u64 gv3_context_token_array_bytes(void);
int gv3_context_flush(char *why, u32 wcap);   /* persist dirty RAMF state + index once per process */
int gv3_context_selftest(char *report, u32 rcap);

#endif
