/* Nested compositional reasoning over arithmetic, boolean, list and tree
   structure. Bounded recursion depth. Kernel32 only. Results are computed
   from the supplied structure; callers check them independently. */
#ifndef GV3_RECUR_REASON_H
#define GV3_RECUR_REASON_H
#include "gv3.h"

#define RR_MAX_DEPTH 12
#define RR_NODE_MAX 192
#define RR_CHILD_MAX 384
#define RR_TEXT_MAX 4096
#define RR_NAME 16

enum {
    RR_OK = 1,
    RR_UNKNOWN = 0,
    RR_INVALID = -1,
    RR_DEPTH = -2,
    RR_CAPACITY = -3,
    RR_CONFLICT = -4,
    RR_DIV0 = -5,
    RR_OVERFLOW = -6
};

enum {
    RR_TY_NONE = 0,
    RR_TY_I64 = 1,
    RR_TY_BOOL = 2,
    RR_TY_LIST = 3,
    RR_TY_TREE = 4
};

enum {
    RR_LIT = 1,
    RR_TRUE,
    RR_FALSE,
    RR_NIL,
    RR_ADD,
    RR_SUB,
    RR_MUL,
    RR_DIV,
    RR_MOD,
    RR_NEG,
    RR_EQ,
    RR_LT,
    RR_GT,
    RR_LE,
    RR_GE,
    RR_NE,
    RR_AND,
    RR_OR,
    RR_NOT,
    RR_IF,
    RR_LIST,
    RR_SUM,
    RR_PROD,
    RR_MIN,
    RR_MAX,
    RR_COUNT,
    RR_ALL,
    RR_ANY,
    RR_TNODE,
    RR_TSUM,
    RR_TMIN,
    RR_TMAX,
    RR_TCOUNT
};

typedef struct {
    u32 op;
    i64 lit;
    int a, b, c;
    u32 kid0, nkid;
} RR_Node;

typedef struct {
    RR_Node node[RR_NODE_MAX];
    int child[RR_CHILD_MAX];
    u32 nnode, nchild, max_depth;
    int root;
} RR_Prog;

typedef struct {
    u32 ty;
    i64 num;
    int node;
} RR_Val;

void gv3_recur_prog_init(RR_Prog *p);
int gv3_recur_parse(const char *text, RR_Prog *p);
int gv3_recur_validate(const RR_Prog *p);
int gv3_recur_eval_prog(const RR_Prog *p, RR_Val *out);
int gv3_recur_eval_text(const char *text, RR_Val *out);
int gv3_recur_unparse(const RR_Prog *p, char *out, u32 cap);
int gv3_recur_roundtrip(const char *text, RR_Val *out);
int gv3_recur_check_i64(const char *text, i64 expected);
int gv3_recur_check_bool(const char *text, int expected);
int gv3_recur_compose_nl(const char *text, RR_Val *out);
int gv3_recur_compose_nl_parse(const char *text, RR_Prog *p);
const char *gv3_recur_error(int code);

#endif
