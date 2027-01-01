/* GMCE-R recursive correction learning. Kernel32 only, no CRT.
   Captures structured counterexamples, classifies the cause by testing,
   infers a correction principle, retests, and retains the principle.
   PowerShell is not a runtime dependency. Isolated PASS is not COMPLETE. */
#ifndef GV3_GMCE_R_H
#define GV3_GMCE_R_H
#include "gv3.h"

enum {
    GMCR_OK = 1,
    GMCR_GAP = 0,
    GMCR_INVALID = -1,
    GMCR_CAPACITY = -2,
    GMCR_REJECT = -3,
    GMCR_MISSING = -4,
    GMCR_UNVERIFIED = -5
};

enum {
    GMCR_NAME = 32,
    GMCR_PATH = 260,
    GMCR_WHY = 160,
    GMCR_PRINCIPLE = 48,
    GMCR_JSON = 512,
    GMCR_MAX_N = 16,
    GMCR_MAX_PROBE = 16
};

enum {
    GMCR_TASK_NONE = 0,
    GMCR_TASK_SUM = 1,
    GMCR_TASK_PROD = 2
};

enum {
    GMCR_IMPL_SUM = 1,
    GMCR_IMPL_PROD = 2,
    GMCR_IMPL_LAST = 3,
    GMCR_IMPL_FIRST = 4,
    GMCR_IMPL_SKIP_ZERO_PROD = 5,
    GMCR_IMPL_FIRST_TWO_SUM = 6,
    GMCR_IMPL_ABS_SUM = 7,
    GMCR_IMPL_MEMO_SUM = 8
};

enum {
    GMCR_CLS_NONE = 0,
    GMCR_CLS_MISSING_OPERAND = 1,
    GMCR_CLS_IDENTITY = 2,
    GMCR_CLS_ITERATION = 3,
    GMCR_CLS_SIGNED = 4,
    GMCR_CLS_OVERFIT = 5,
    GMCR_CLS_SEMANTIC = 6
};

typedef struct {
    i64 v[GMCR_MAX_N];
    u32 n;
    i64 expected;
    i64 actual;
    u32 status_fail;
} GmcrCase;

typedef struct {
    char name[GMCR_NAME];
    u32 task;
    u32 impl;
    u32 cls;
    char principle[GMCR_PRINCIPLE];
    u32 corrected;
    u32 retained;
    u32 verified;
    char why[GMCR_WHY];
    char json[GMCR_JSON];
    GmcrCase first_fail;
} GmcrTrace;

int gv3_gmce_r_bind(const wchar_t *root);
int gv3_gmce_r_load_impl(const wchar_t *path, GmcrTrace *tr);
int gv3_gmce_r_eval_impl(u32 impl, const i64 *v, u32 n, i64 *out);
int gv3_gmce_r_oracle(u32 task, const i64 *v, u32 n, i64 *out);
int gv3_gmce_r_correct(const wchar_t *impl_path, const wchar_t *probe_path, GmcrTrace *tr);
int gv3_gmce_r_retain(const GmcrTrace *tr);
int gv3_gmce_r_load_principle(char *principle, u32 cap, u32 *task);
int gv3_gmce_r_transfer(const wchar_t *impl_path, const wchar_t *probe_path, GmcrTrace *tr);
int gv3_gmce_r_format(const GmcrTrace *tr, char *out, u32 cap);
const char *gv3_gmce_r_class_name(u32 cls);

#endif
