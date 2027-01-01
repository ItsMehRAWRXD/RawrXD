/* GC02 ordering-invariant correction learning. Kernel32 only, no CRT.
   A supplied defective sort is executed, verified against an independent
   sorted-permutation oracle, classified by diagnostic probes, corrected
   from the inferred principle, retested, and retained as a principle.
   Isolated PASS is not COMPLETE. */
#ifndef GV3_GC02_H
#define GV3_GC02_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GC02_OK = 1,
    GC02_GAP = 0,
    GC02_INVALID = -1,
    GC02_CAPACITY = -2,
    GC02_REJECT = -3,
    GC02_MISSING = -4,
    GC02_UNVERIFIED = -5
};

enum {
    GC02_NAME = 32,
    GC02_PATH = 260,
    GC02_WHY = 160,
    GC02_PRINCIPLE = 48,
    GC02_JSON = 768,
    GC02_DIAG = 1536,
    GC02_MAX_N = 16,
    GC02_MAX_PROBE = 16
};

enum {
    GC02_TASK_NONE = 0,
    GC02_TASK_ASC = 1,
    GC02_TASK_DESC = 2,
    GC02_TASK_ABS = 3
};

enum {
    GC02_IMPL_ASC = 1,
    GC02_IMPL_DESC = 2,
    GC02_IMPL_ABS = 3,
    GC02_IMPL_WRONG_DIR = 4,
    GC02_IMPL_STOP_EARLY = 5,
    GC02_IMPL_ADJACENT_ONCE = 6,
    GC02_IMPL_UNSIGNED = 7,
    GC02_IMPL_MEMO = 8
};

enum {
    GC02_CLS_NONE = 0,
    GC02_CLS_WRONG_DIR = 1,
    GC02_CLS_EARLY_STOP = 2,
    GC02_CLS_UNSIGNED = 3,
    GC02_CLS_MULTISET = 4,
    GC02_CLS_OVERFIT = 5,
    GC02_CLS_SEMANTIC = 6
};

typedef struct {
    i64 in[GC02_MAX_N];
    i64 expected[GC02_MAX_N];
    i64 actual[GC02_MAX_N];
    u32 n;
    u32 status_fail;
} Gc02Case;

typedef struct {
    char name[GC02_NAME];
    u32 task;
    u32 impl;
    u32 cls;
    char principle[GC02_PRINCIPLE];
    u32 corrected;
    u32 retained;
    u32 verified;
    char why[GC02_WHY];
    char json[GC02_JSON];
    char diag[GC02_DIAG];
    Gc02Case first_fail;
} Gc02Trace;

int gv3_gc02_bind(const wchar_t *root);
int gv3_gc02_load_impl(const wchar_t *path, Gc02Trace *tr);
int gv3_gc02_eval_impl(u32 impl, u32 task, const i64 *in, u32 n, i64 *out);
int gv3_gc02_oracle(u32 task, const i64 *in, u32 n, i64 *out);
int gv3_gc02_same_multiset(const i64 *a, const i64 *b, u32 n);
int gv3_gc02_is_ordered(u32 task, const i64 *a, u32 n);
int gv3_gc02_correct(const wchar_t *impl_path, const wchar_t *probe_path, Gc02Trace *tr);
int gv3_gc02_retain(const Gc02Trace *tr);
int gv3_gc02_load_principle(char *principle, u32 cap, u32 *task);
int gv3_gc02_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc02Trace *tr);
int gv3_gc02_format(const Gc02Trace *tr, char *out, u32 cap);
int gv3_gc02_diagnose(u32 impl, u32 task, char *out, u32 cap);
const char *gv3_gc02_class_name(u32 cls);
const char *gv3_gc02_task_name(u32 task);

#endif
