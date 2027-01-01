/* GC05 recursive correction learning. Kernel32 only, no CRT.
   Expands Genesis correction learning beyond native fold IR.
   Required learning: terminating base cases. Isolated PASS is not COMPLETE. */
#ifndef GV3_GC05_H
#define GV3_GC05_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GC05_OK = 1,
    GC05_GAP = 0,
    GC05_INVALID = -1,
    GC05_CAPACITY = -2,
    GC05_REJECT = -3,
    GC05_MISSING = -4,
    GC05_UNVERIFIED = -5,
    GC05_NONTERM = -6
};

enum {
    GC05_NAME = 32,
    GC05_PATH = 260,
    GC05_WHY = 160,
    GC05_PRINCIPLE = 48,
    GC05_JSON = 512,
    GC05_MAX_N = 16,
    GC05_MAX_PROBE = 16,
    GC05_MAX_DEPTH = 48,
    GC05_MAX_STEPS = 200000,
    GC05_TIMEOUT_MS = 250
};

enum {
    GC05_TASK_NONE = 0,
    GC05_TASK_FACT = 1,
    GC05_TASK_FIB = 2,
    GC05_TASK_RSUM = 3
};

enum {
    GC05_IMPL_FACT_OK = 1,
    GC05_IMPL_FIB_OK = 2,
    GC05_IMPL_RSUM_OK = 3,
    GC05_IMPL_FACT_NO_BASE = 4,
    GC05_IMPL_FIB_MISS_BASE = 5,
    GC05_IMPL_RSUM_NO_DECR = 6,
    GC05_IMPL_FACT_OFF_BY_ONE = 7
};

enum {
    GC05_CLS_NONE = 0,
    GC05_CLS_MISSING_BASE = 1,
    GC05_CLS_MISSING_ONE_BASE = 2,
    GC05_CLS_NO_PROGRESS = 3,
    GC05_CLS_OFF_BY_ONE = 4,
    GC05_CLS_NONTERM = 5,
    GC05_CLS_SEMANTIC = 6
};

enum {
    GC05_EVAL_OK = 1,
    GC05_EVAL_FAIL = 0,
    GC05_EVAL_NONTERM = -6
};

typedef struct {
    i64 n;
    i64 v[GC05_MAX_N];
    u32 nlen;
    i64 expected;
    i64 actual;
    u32 status_fail;
    u32 nonterm;
} Gc05Case;

typedef struct {
    char name[GC05_NAME];
    u32 task;
    u32 impl;
    u32 cls;
    char principle[GC05_PRINCIPLE];
    u32 corrected;
    u32 retained;
    u32 verified;
    char why[GC05_WHY];
    char json[GC05_JSON];
    Gc05Case first_fail;
} Gc05Trace;

int gv3_gc05_bind(const wchar_t *root);
int gv3_gc05_eval_impl(u32 impl, const Gc05Case *in, i64 *out);
int gv3_gc05_oracle(u32 task, const Gc05Case *in, i64 *out);
int gv3_gc05_correct(u32 task, u32 impl, Gc05Trace *tr);
int gv3_gc05_retain(const Gc05Trace *tr);
int gv3_gc05_load_principle(char *principle, u32 cap, u32 *task);
int gv3_gc05_transfer(u32 task, u32 impl, Gc05Trace *tr);
int gv3_gc05_format(const Gc05Trace *tr, char *out, u32 cap);
const char *gv3_gc05_class_name(u32 cls);
const char *gv3_gc05_task_name(u32 task);
const char *gv3_gc05_impl_name(u32 impl);
int gv3_gc05_exam(const wchar_t *root);

#endif
