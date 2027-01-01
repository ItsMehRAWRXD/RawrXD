/* GC03 correction learning for ordered search.
   Defective search implementations are executed against an independent
   oracle. Failure yields a structured counterexample, diagnostic probes
   infer a search-space principle, the candidate is corrected, retested,
   retained, restarted, and transferred. Kernel32 only, no CRT.
   Isolated PASS is not product wiring. */
#ifndef GV3_GC03_H
#define GV3_GC03_H
#include "gv3.h"

enum {
    GC03_OK = 1,
    GC03_GAP = 0,
    GC03_INVALID = -1,
    GC03_CAPACITY = -2,
    GC03_REJECT = -3,
    GC03_MISSING = -4,
    GC03_UNVERIFIED = -5
};

enum {
    GC03_NAME = 32,
    GC03_PATH = 260,
    GC03_WHY = 160,
    GC03_PRINCIPLE = 48,
    GC03_JSON = 512,
    GC03_MAX_N = 32,
    GC03_MAX_PROBE = 16,
    GC03_MAX_STEPS = 64
};

enum {
    GC03_TASK_NONE = 0,
    GC03_TASK_SEARCH = 1,
    GC03_TASK_LOWER = 2
};

enum {
    GC03_IMPL_SEARCH_OK = 1,
    GC03_IMPL_LOWER_OK = 2,
    GC03_IMPL_NEVER_SHRINK = 3,
    GC03_IMPL_WRONG_DIR = 4,
    GC03_IMPL_BOUND_SINGLETON = 5,
    GC03_IMPL_LINEAR_PREFIX = 6,
    GC03_IMPL_MEMO = 7,
    GC03_IMPL_LOWER_ZERO = 8
};

enum {
    GC03_CLS_NONE = 0,
    GC03_CLS_MID_ONLY = 1,
    GC03_CLS_WRONG_HALF = 2,
    GC03_CLS_BOUND = 3,
    GC03_CLS_PREFIX = 4,
    GC03_CLS_OVERFIT = 5,
    GC03_CLS_SEMANTIC = 6
};

typedef struct {
    i64 a[GC03_MAX_N];
    u32 n;
    i64 key;
    i64 expected;
    i64 actual;
    u32 status_fail;
} Gc03Case;

typedef struct {
    u32 first_ok;
    u32 last_ok;
    u32 middle_ok;
    u32 missing_ok;
    u32 duplicates_ok;
    u32 len1_ok;
    u32 space_reduced;
    u32 mid_only_hits;
    u32 wrong_half_hits;
    u32 prefix_hits;
    u32 memo_train;
    u32 memo_unseen_fail;
} Gc03Diag;

typedef struct {
    char name[GC03_NAME];
    u32 task;
    u32 impl;
    u32 cls;
    char principle[GC03_PRINCIPLE];
    u32 corrected;
    u32 retained;
    u32 verified;
    u32 teacher_used;
    char why[GC03_WHY];
    char json[GC03_JSON];
    Gc03Case first_fail;
    Gc03Diag diag;
} Gc03Trace;

int gv3_gc03_bind(const wchar_t *root);
int gv3_gc03_load_impl(const wchar_t *path, Gc03Trace *tr);
int gv3_gc03_eval_impl(u32 impl, const i64 *a, u32 n, i64 key, i64 *out);
int gv3_gc03_oracle(u32 task, const i64 *a, u32 n, i64 key, i64 *out);
int gv3_gc03_match(u32 task, const i64 *a, u32 n, i64 key, i64 got, i64 exp);
int gv3_gc03_correct(const wchar_t *impl_path, const wchar_t *probe_path, Gc03Trace *tr);
int gv3_gc03_retain(const Gc03Trace *tr);
int gv3_gc03_load_principle(char *principle, u32 cap, u32 *task);
int gv3_gc03_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc03Trace *tr);
int gv3_gc03_format(const Gc03Trace *tr, char *out, u32 cap);
const char *gv3_gc03_class_name(u32 cls);

#endif
