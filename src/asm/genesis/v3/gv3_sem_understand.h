/* General semantic understanding of unfamiliar natural-language requests.
   Kernel32 only, no CRT. Isolated from gv3_semantic_ir.c / program-ask.

   Parses a request into structured intent, speech act, entities, quantities,
   and relations. Unknown leftover content, empty input, and malformed input
   fail closed. This module does not evaluate arithmetic, compile programs,
   rasterize artwork, or claim frontier / MMLU intelligence.

   Parent Mind / CLI / IDE wiring is not part of this package.
*/
#ifndef GV3_SEM_UNDERSTAND_H
#define GV3_SEM_UNDERSTAND_H
#include "gv3.h"

enum {
    GV3_SU_OK = 1,
    GV3_SU_UNKNOWN = 0,
    GV3_SU_INVALID = -1,
    GV3_SU_CAPACITY = -2,
    GV3_SU_CONFLICT = -3,
    GV3_SU_UNSUPPORTED = -4,
    GV3_SU_AMBIGUOUS = -5,
    GV3_SU_ABSTAIN = -6
};

enum {
    GV3_SU_INT_NONE = 0,
    GV3_SU_INT_ARITH = 1,
    GV3_SU_INT_PROG = 2,
    GV3_SU_INT_VISUAL = 3,
    GV3_SU_INT_CHATTER = 4,
    GV3_SU_INT_ANALOGY = 5,
    GV3_SU_INT_CAUSAL = 6,
    GV3_SU_INT_NESTED = 7
};

enum {
    GV3_SU_ACT_NONE = 0,
    GV3_SU_ACT_QUERY = 1,
    GV3_SU_ACT_COMMAND = 2,
    GV3_SU_ACT_STATEMENT = 3,
    GV3_SU_ACT_GREETING = 4
};

enum {
    GV3_SU_ENT_NONE = 0,
    GV3_SU_ENT_NOUN = 1,
    GV3_SU_ENT_IDENT = 2,
    GV3_SU_ENT_SHAPE = 3,
    GV3_SU_ENT_COLOR = 4,
    GV3_SU_ENT_TYPE = 5,
    GV3_SU_ENT_FUNC = 6,
    GV3_SU_ENT_PARTY = 7
};

enum {
    GV3_SU_QTY_NONE = 0,
    GV3_SU_QTY_COUNT = 1,
    GV3_SU_QTY_PERCENT = 2,
    GV3_SU_QTY_PIXEL = 3,
    GV3_SU_QTY_DIM = 4
};

enum {
    GV3_SU_REL_NONE = 0,
    GV3_SU_REL_ADD = 1,
    GV3_SU_REL_SUB = 2,
    GV3_SU_REL_MUL = 3,
    GV3_SU_REL_DIV = 4,
    GV3_SU_REL_MOD = 5,
    GV3_SU_REL_EQ = 6,
    GV3_SU_REL_LT = 7,
    GV3_SU_REL_GT = 8,
    GV3_SU_REL_LE = 9,
    GV3_SU_REL_GE = 10,
    GV3_SU_REL_NE = 11,
    GV3_SU_REL_PERCENT = 12,
    GV3_SU_REL_LEFT_OF = 13,
    GV3_SU_REL_RIGHT_OF = 14,
    GV3_SU_REL_ABOVE = 15,
    GV3_SU_REL_BELOW = 16,
    GV3_SU_REL_INSIDE = 17,
    GV3_SU_REL_OF = 18,
    GV3_SU_REL_WITH = 19,
    GV3_SU_REL_RETURNS = 20,
    GV3_SU_REL_BINDS = 21,
    GV3_SU_REL_CALLS = 22
};

enum {
    GV3_SU_MAX_TEXT = 2048,
    GV3_SU_MAX_TOK = 160,
    GV3_SU_MAX_ENT = 16,
    GV3_SU_MAX_QTY = 16,
    GV3_SU_MAX_REL = 16,
    GV3_SU_NAME = 48,
    GV3_SU_CANON = 512
};

typedef struct {
    u32 kind;
    char name[GV3_SU_NAME];
} Gv3SuEntity;

typedef struct {
    u32 kind;
    u32 flags;
    i64 value;
} Gv3SuQuantity;

typedef struct {
    u32 kind;
    int a;
    int b;
    char name[GV3_SU_NAME];
} Gv3SuRelation;

typedef struct {
    u32 intent;
    u32 act;
    u32 parsed;
    u32 nent;
    u32 nqty;
    u32 nrel;
    u32 leftover;
    Gv3SuEntity ent[GV3_SU_MAX_ENT];
    Gv3SuQuantity qty[GV3_SU_MAX_QTY];
    Gv3SuRelation rel[GV3_SU_MAX_REL];
    u64 fingerprint;
    char canon[GV3_SU_CANON];
    u32 conf;      /* 0-1000; 0 means abstain / fail closed */
    u32 ambig;     /* 1 when competing readings remain */
    u32 uncertain; /* 1 when the parse is not uniquely determined */
} Gv3SuParse;

int gv3_sem_understand_clear(Gv3SuParse *out);
int gv3_sem_understand_parse(const char *text, Gv3SuParse *out);
int gv3_sem_understand_parse_calibrated(const char *text, Gv3SuParse *out);
int gv3_sem_understand_format(const Gv3SuParse *parse, char *out, u32 cap);
int gv3_sem_understand_equal(const Gv3SuParse *a, const Gv3SuParse *b);
u64 gv3_sem_understand_fingerprint(const Gv3SuParse *parse);
const char *gv3_sem_understand_intent_name(u32 intent);
u32 gv3_sem_understand_confidence(const Gv3SuParse *parse);

#endif
