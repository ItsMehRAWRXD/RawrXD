/* GC04: expression-evaluation correction learning. Kernel32 only, no CRT.
   Required learning is operator precedence, not native fold IR.
   Isolated PASS is not product integration. PRODUCT_WIRED stays 0. */
#ifndef GV3_GC04_H
#define GV3_GC04_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gc04_u64;
typedef long long gc04_i64;
typedef unsigned int gc04_u32;
typedef unsigned char gc04_u8;

enum {
    GC04_OK = 1,
    GC04_GAP = 0,
    GC04_INVALID = -1,
    GC04_CAPACITY = -2,
    GC04_REJECT = -3,
    GC04_MISSING = -4,
    GC04_UNVERIFIED = -5,
    GC04_PARSE = -6
};

enum {
    GC04_EXPR = 80,
    GC04_NAME = 32,
    GC04_PATH = 260,
    GC04_WHY = 192,
    GC04_PRINCIPLE = 48,
    GC04_JSON = 384,
    GC04_MAX_PROBE = 16,
    GC04_TOK = 64
};

enum {
    GC04_TASK_NONE = 0,
    GC04_TASK_MUL_ADD = 1,
    GC04_TASK_DIV_ADD = 2,
    GC04_TASK_UNARY = 3
};

enum {
    GC04_IMPL_LTR_EQUAL = 1,
    GC04_IMPL_IGNORE_PARENS = 2,
    GC04_IMPL_ADD_BEFORE_MUL = 3,
    GC04_IMPL_RIGHT_ASSOC = 4,
    GC04_IMPL_FIRST_ONLY = 5,
    GC04_IMPL_PRECEDENCE = 6,
    GC04_IMPL_LTR_DIV = 7,
    GC04_IMPL_IGNORE_UNARY = 8
};

enum {
    GC04_CLS_NONE = 0,
    GC04_CLS_PRECEDENCE = 1,
    GC04_CLS_ASSOCIATIVITY = 2,
    GC04_CLS_MISSING_OPERAND = 3,
    GC04_CLS_PARENTHESES = 4,
    GC04_CLS_UNARY = 5,
    GC04_CLS_SEMANTIC = 6
};

typedef struct {
    char expr[GC04_EXPR];
    gc04_i64 expected;
    gc04_i64 actual;
    gc04_u32 status_fail;
} Gc04Case;

typedef struct {
    char name[GC04_NAME];
    gc04_u32 task;
    gc04_u32 impl;
    gc04_u32 cls;
    char principle[GC04_PRINCIPLE];
    gc04_u32 corrected;
    gc04_u32 retained;
    gc04_u32 verified;
    gc04_u32 teacher_used;
    char why[GC04_WHY];
    char json[GC04_JSON];
    Gc04Case first_fail;
} Gc04Trace;

int gv3_gc04_bind(const wchar_t *root);
int gv3_gc04_eval_impl(gc04_u32 impl, const char *expr, gc04_i64 *out);
int gv3_gc04_oracle(gc04_u32 task, const char *expr, gc04_i64 *out);
int gv3_gc04_classify(gc04_u32 impl, gc04_u32 task, gc04_u32 *cls);
int gv3_gc04_infer_principle(gc04_u32 impl, gc04_u32 task, char *principle, gc04_u32 cap);
int gv3_gc04_load_impl(const wchar_t *path, Gc04Trace *tr);
int gv3_gc04_correct(const wchar_t *impl_path, const wchar_t *probe_path, Gc04Trace *tr);
int gv3_gc04_retain(const Gc04Trace *tr);
int gv3_gc04_load_principle(char *principle, gc04_u32 cap, gc04_u32 *task);
int gv3_gc04_restart(Gc04Trace *tr);
int gv3_gc04_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc04Trace *tr);
int gv3_gc04_format(const Gc04Trace *tr, char *out, gc04_u32 cap);
const char *gv3_gc04_class_name(gc04_u32 cls);
const char *gv3_gc04_impl_name(gc04_u32 impl);

#endif
