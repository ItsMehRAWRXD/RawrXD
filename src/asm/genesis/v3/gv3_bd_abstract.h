/* Knowledge abstraction over ingested text. Kernel32 only, no CRT.
   Extracts facts, equations, rules, relationships, and reusable concepts.
   Composes bound quantities across documents and evaluates retained equations.
   Indexing and sentence overlap are not learning.
   Existing gv3_knowledge, gv3_concept_extract, gv3_rule_extract, GSR,
   GMG, and anagenesis are reused by callers; this module does not replace them.
   Isolated PASS is not Mind completion.
   Permanent teacher independence: abstraction, composition, verification
   support, and subsequent inference are native. Optional local teachers
   may assist acquisition only and are never a runtime fallback. */
#ifndef GV3_BD_ABSTRACT_H
#define GV3_BD_ABSTRACT_H
#include "gv3.h"

enum {
    BD_ABS_OK = 1,
    BD_ABS_UNKNOWN = 0,
    BD_ABS_INVALID = -1,
    BD_ABS_CAPACITY = -2,
    BD_ABS_CONFLICT = -3,
    BD_ABS_UNVERIFIED = -4
};

enum {
    BD_ABS_FACT = 1,
    BD_ABS_EQUATION = 2,
    BD_ABS_RULE = 3,
    BD_ABS_RELATION = 4,
    BD_ABS_CONCEPT = 5
};

enum {
    BD_ABS_NAME = 48,
    BD_ABS_TEXT = 192,
    BD_ABS_SRC = 64,
    BD_ABS_MAX_DOC = 8,
    BD_ABS_MAX_ITEM = 128,
    BD_ABS_DOC_MAX = 8192,
    BD_ABS_RETAIN = 8192
};

typedef struct {
    u32 kind;
    u32 doc;
    u32 have_num;
    i64 num;
    char name[BD_ABS_NAME];
    char rel[BD_ABS_NAME];
    char value[BD_ABS_TEXT];
    char unit[BD_ABS_NAME];
    char src[BD_ABS_SRC];
} BdAbsItem;

void gv3_bd_abstract_clear(void);
int gv3_bd_abstract_ingest(const char *doc_id, const char *text);
int gv3_bd_abstract_ingest_file(const wchar_t *path, const char *doc_id);
u32 gv3_bd_abstract_docs(void);
u32 gv3_bd_abstract_count(u32 kind);
u32 gv3_bd_abstract_items(void);
int gv3_bd_abstract_get(u32 i, BdAbsItem *out);
int gv3_bd_abstract_find(u32 kind, const char *name, BdAbsItem *out);
int gv3_bd_abstract_bind(const char *name, i64 *num, u32 doc_mask);
int gv3_bd_abstract_compose(const char *query, char *answer, u32 cap, i64 *num);
int gv3_bd_abstract_compose_mask(const char *query, u32 doc_mask, char *answer, u32 cap, i64 *num);
int gv3_bd_abstract_verify(const char *query, i64 observed);
int gv3_bd_abstract_retain(char *out, u32 cap, u32 *n);
int gv3_bd_abstract_load_retain(const char *text);
int gv3_bd_abstract_infer(const char *query, char *answer, u32 cap, i64 *num);
u32 gv3_bd_abstract_used_docs(void);
u32 gv3_bd_abstract_teacher_required(void);
u32 gv3_bd_abstract_runtime_teacher_fallback(void);
int gv3_bd_abstract_teacher_assist(const char *request);

#endif
