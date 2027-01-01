/* Native BigDaddyG2 retrieval. Kernel32 only, no CRT.
   Inverted index, semantic relations, and integer relevance ranking.
   No embedding model and no external AI are required.

   This module does not replace gv3_retrieve.c, gv3_sem_index.c, or the
   genesis sparse indexer. Isolated PASS is not Mind completion.
*/
#ifndef GV3_BD_RETRIEVE_H
#define GV3_BD_RETRIEVE_H
#include "gv3.h"

enum {
    BD_RET_OK = 1,
    BD_RET_ABSTAIN = 0,
    BD_RET_INVALID = -1,
    BD_RET_CAPACITY = -2,
    BD_RET_OOM = -5,
    BD_RET_IO = -6
};

enum {
    BD_REL_NONE = 0,
    BD_REL_ALIAS = 1,
    BD_REL_RELATED = 2,
    BD_REL_PART_OF = 3,
    BD_REL_LOCATED_IN = 4,
    BD_REL_REQUIRES = 5,
    BD_REL_CAUSES = 6,
    BD_REL_AGENT = 7
};

enum {
    BD_RET_DOC_MAX = 32,
    BD_RET_TITLE = 64,
    BD_RET_BODY = 512,
    BD_RET_TERM = 32,
    BD_RET_HIT_MAX = 16,
    BD_RET_REL_MAX = 64,
    BD_RET_QTERM_MAX = 24
};

typedef struct {
    u32 doc_id;
    u32 score;
    u32 matched_terms;
    u32 expanded;
    char title[BD_RET_TITLE];
} Gv3BdHit;

typedef struct {
    u32 docs;
    u32 terms;
    u32 postings;
    u32 relations;
    u32 aliases;
    u32 built;
    u64 last_query_us;
    u64 corpus_fnv;
} Gv3BdRetStats;

int gv3_bd_retrieve_init(void);
void gv3_bd_retrieve_reset(void);
int gv3_bd_retrieve_add_doc(u32 doc_id, const char *title, const char *body);
int gv3_bd_retrieve_add_rel(const char *a, u32 rel, const char *b);
int gv3_bd_retrieve_add_alias(const char *from, const char *to);
int gv3_bd_retrieve_add_phrase(const char *phrase, const char *expand_to);
int gv3_bd_retrieve_build(void);
int gv3_bd_retrieve_query(const char *query, u32 k, Gv3BdHit *hits, u32 cap, u32 *n);
int gv3_bd_retrieve_lookup_term(const char *term, u32 *docs, u32 cap, u32 *n);
int gv3_bd_retrieve_related(const char *term, char *out, u32 cap);
int gv3_bd_retrieve_stats(Gv3BdRetStats *out);
int gv3_bd_retrieve_embedding_required(void);
int gv3_bd_retrieve_external_ai_required(void);
int gv3_bd_retrieve_reasoning_performed(void);
u64 gv3_bd_retrieve_fnv1a64(const void *p, u64 n);

#endif
