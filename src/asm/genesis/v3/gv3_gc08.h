/* GC08 contextual-relevance correction learning. Kernel32 only, no CRT.
   Defective semantic retrieval is executed against an independent entity/context
   oracle. Failure captures {query, expected_doc, actual_doc}, diagnostic probes
   establish the cause, a principle is inferred from tests, then retained.
   Isolated PASS is not COMPLETE. This module does not replace gv3_retrieve.c. */
#ifndef GV3_GC08_H
#define GV3_GC08_H
#include "gv3.h"

enum {
    GC08_OK = 1,
    GC08_GAP = 0,
    GC08_INVALID = -1,
    GC08_CAPACITY = -2,
    GC08_REJECT = -3,
    GC08_MISSING = -4,
    GC08_UNVERIFIED = -5
};

enum {
    GC08_ID = 16,
    GC08_ENT = 32,
    GC08_CTX = 32,
    GC08_BODY = 96,
    GC08_QUERY = 96,
    GC08_NAME = 32,
    GC08_WHY = 160,
    GC08_PRINCIPLE = 64,
    GC08_JSON = 512,
    GC08_PATH = 260,
    GC08_MAX_DOC = 8,
    GC08_MAX_TOK = 12,
    GC08_TOK = 32
};

enum {
    GC08_CORPUS_NONE = 0,
    GC08_CORPUS_LABS = 1,
    GC08_CORPUS_BEACONS = 2
};

enum {
    GC08_IMPL_NONE = 0,
    GC08_IMPL_FIRST = 1,
    GC08_IMPL_ANY_TOKEN = 2,
    GC08_IMPL_COMMON_WORD = 3,
    GC08_IMPL_MEMO = 4,
    GC08_IMPL_DISTINCTIVE = 5
};

enum {
    GC08_CLS_NONE = 0,
    GC08_CLS_FIRST_DOC = 1,
    GC08_CLS_COMMON_TOKEN = 2,
    GC08_CLS_NO_ABSTAIN = 3,
    GC08_CLS_MEMO_ENTITY = 4,
    GC08_CLS_CONTEXT = 5
};

typedef struct {
    char id[GC08_ID];
    char entity[GC08_ENT];
    char context[GC08_CTX];
    char body[GC08_BODY];
} Gc08Doc;

typedef struct {
    u32 kind;
    u32 n;
    Gc08Doc docs[GC08_MAX_DOC];
} Gc08Corpus;

typedef struct {
    char query[GC08_QUERY];
    char expected[GC08_ID];
    char actual[GC08_ID];
    u32 status_fail;
} Gc08Case;

typedef struct {
    char name[GC08_NAME];
    u32 corpus;
    u32 impl;
    u32 cls;
    char principle[GC08_PRINCIPLE];
    u32 corrected;
    u32 retained;
    u32 verified;
    char why[GC08_WHY];
    char json[GC08_JSON];
    Gc08Case first_fail;
    u32 probe_rename_fail;
    u32 probe_distractor_fail;
    u32 probe_missing_fail;
} Gc08Trace;

int gv3_gc08_bind(const wchar_t *root);
int gv3_gc08_load_corpus(u32 kind, Gc08Corpus *c);
int gv3_gc08_retrieve(u32 impl, const Gc08Corpus *c, const char *query, char *doc_id, u32 cap);
int gv3_gc08_oracle(const Gc08Corpus *c, const char *query, char *doc_id, u32 cap);
int gv3_gc08_correct(u32 corpus, u32 impl, Gc08Trace *tr);
int gv3_gc08_retain(const Gc08Trace *tr);
int gv3_gc08_load_principle(char *principle, u32 cap);
int gv3_gc08_restart_retrieve(u32 corpus, const char *query, char *doc_id, u32 cap);
int gv3_gc08_transfer(u32 corpus, u32 impl, Gc08Trace *tr);
int gv3_gc08_format(const Gc08Trace *tr, char *out, u32 cap);
const char *gv3_gc08_class_name(u32 cls);
const char *gv3_gc08_impl_name(u32 impl);

#endif
