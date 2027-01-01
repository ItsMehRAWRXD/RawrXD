/* Active context window. Tokens, dynamically allocated. Target 2,097,152.
   Bind selects the calling thread's current context session. Kernel32 TLS
   so concurrent Mind sessions cannot mix indexes, recalls, or asks.
   Recall and ask search the full restored index, including facts ingested
   earlier than a short recent window. */
#ifndef GV3_CONTEXT_H
#define GV3_CONTEXT_H
#include "gv3.h"

#define GV3_CONTEXT_TARGET 2097152ull

int gv3_context_bind(const wchar_t *root, const char *session);
int gv3_context_load(const char *path, char *why, u32 cap);
int gv3_context_append(const char *path, char *why, u32 cap);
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
#endif
