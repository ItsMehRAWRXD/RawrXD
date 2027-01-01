/* GC01: array-traversal correction learning beyond native fold IR.
   Kernel32 only, no CRT. Cause is established by executing source against
   diagnostic probes, not by the defect filename. Isolated PASS is not COMPLETE. */
#ifndef GV3_GC01_H
#define GV3_GC01_H
#include "gv3.h"

enum {
    GC01_OK = 1,
    GC01_GAP = 0,
    GC01_INVALID = -1,
    GC01_CAPACITY = -2,
    GC01_REJECT = -3,
    GC01_MISSING = -4,
    GC01_UNVERIFIED = -5
};

enum {
    GC01_NAME = 32,
    GC01_PATH = 260,
    GC01_WHY = 192,
    GC01_PRINCIPLE = 48,
    GC01_JSON = 512,
    GC01_SRC = 2048,
    GC01_MAX_N = 16,
    GC01_MAX_PROBE = 16,
    GC01_VISIT = 16
};

enum {
    GC01_TASK_NONE = 0,
    GC01_TASK_SUM = 1,
    GC01_TASK_MAX = 2,
    GC01_TASK_COUNT = 3
};

enum {
    GC01_DEFECT_NONE = 0,
    GC01_DEFECT_STOP_N_MINUS_1 = 1,
    GC01_DEFECT_START_AT_1 = 2
};

enum {
    GC01_CLS_NONE = 0,
    GC01_CLS_ITERATION_BOUNDARY = 1,
    GC01_CLS_SEMANTIC = 2,
    GC01_CLS_ALREADY_CORRECT = 3
};

typedef struct {
    i64 v[GC01_MAX_N];
    u32 n;
    i64 expected;
    i64 actual;
    u32 status_fail;
} Gc01Case;

typedef struct {
    char name[GC01_NAME];
    u32 task;
    u32 cls;
    char principle[GC01_PRINCIPLE];
    u32 generated;
    u32 executed;
    u32 observed_fail;
    u32 diagnosed;
    u32 inferred;
    u32 corrected;
    u32 verified;
    u32 retained;
    u32 transferred;
    u32 visit_mask;
    u32 visit_n;
    char why[GC01_WHY];
    char json[GC01_JSON];
    char src[GC01_SRC];
    char corrected_src[GC01_SRC];
    Gc01Case first_fail;
} Gc01Trace;

int gv3_gc01_bind(const wchar_t *root);
int gv3_gc01_generate(u32 task, u32 defect, char *src, u32 cap);
int gv3_gc01_write_src(const wchar_t *path, const char *src);
int gv3_gc01_load_src(const wchar_t *path, char *src, u32 cap);
int gv3_gc01_oracle(u32 task, const i64 *v, u32 n, i64 *out);
int gv3_gc01_exec_src(const char *src, const i64 *v, u32 n, i64 *out);
int gv3_gc01_infer_task(const char *src, u32 *task);
int gv3_gc01_learn(const wchar_t *src_path, Gc01Trace *tr);
int gv3_gc01_retain(const Gc01Trace *tr);
int gv3_gc01_load_principle(char *principle, u32 cap, u32 *task);
int gv3_gc01_transfer(const wchar_t *src_path, Gc01Trace *tr);
int gv3_gc01_format(const Gc01Trace *tr, char *out, u32 cap);
const char *gv3_gc01_class_name(u32 cls);
const char *gv3_gc01_task_name(u32 task);

#endif
