/* GC06 dimensional-composition correction learning. Kernel32 only, no CRT.
   Defective matrix multiplication is executed, compared with an independent
   integer oracle, diagnosed by probes that separate dimension mismatch from
   arithmetic error, corrected by inferred row-column composition, retained,
   restarted, and transferred to matrix-vector without teacher help.
   Isolated PASS is not product completion. PRODUCT_WIRED remains 0. */
#ifndef GV3_GC06_H
#define GV3_GC06_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gc06_u64;
typedef long long gc06_i64;
typedef unsigned int gc06_u32;
typedef unsigned char gc06_u8;

enum {
    GC06_OK = 1,
    GC06_GAP = 0,
    GC06_INVALID = -1,
    GC06_CAPACITY = -2,
    GC06_REJECT = -3,
    GC06_MISSING = -4,
    GC06_UNVERIFIED = -5
};

enum {
    GC06_MAX = 8,
    GC06_NAME = 32,
    GC06_PATH = 260,
    GC06_WHY = 192,
    GC06_PRINCIPLE = 48,
    GC06_JSON = 768,
    GC06_LINE = 512
};

enum {
    GC06_TASK_NONE = 0,
    GC06_TASK_MATMUL = 1,
    GC06_TASK_MATVEC = 2
};

enum {
    GC06_IMPL_NONE = 0,
    GC06_IMPL_MATMUL = 1,
    GC06_IMPL_MATVEC = 2,
    GC06_IMPL_SWAPPED_INNER = 3,
    GC06_IMPL_ACOLS_BCOLS = 4,
    GC06_IMPL_ELEMENTWISE = 5,
    GC06_IMPL_WRONG_OUT = 6,
    GC06_IMPL_ARITH_PLUS = 7,
    GC06_IMPL_MATVEC_ELEM = 8,
    GC06_IMPL_MATVEC_FIRST = 9
};

enum {
    GC06_CLS_NONE = 0,
    GC06_CLS_DIM_MISMATCH = 1,
    GC06_CLS_SWAPPED_INNER = 2,
    GC06_CLS_ELEMENTWISE = 3,
    GC06_CLS_WRONG_OUT = 4,
    GC06_CLS_ARITHMETIC = 5,
    GC06_CLS_COMPOSITION = 6
};

typedef struct {
    gc06_u32 rows;
    gc06_u32 cols;
    gc06_i64 v[GC06_MAX * GC06_MAX];
} Gc06Mat;

typedef struct {
    Gc06Mat A;
    Gc06Mat B;
    Gc06Mat expected;
    Gc06Mat actual;
    gc06_u32 status_fail;
    gc06_u32 fail_r;
    gc06_u32 fail_c;
    gc06_i64 fail_expected;
    gc06_i64 fail_actual;
} Gc06Case;

typedef struct {
    char name[GC06_NAME];
    gc06_u32 task;
    gc06_u32 impl;
    gc06_u32 cls;
    char principle[GC06_PRINCIPLE];
    gc06_u32 generated;
    gc06_u32 executed;
    gc06_u32 observed_fail;
    gc06_u32 diagnosed;
    gc06_u32 inferred;
    gc06_u32 corrected;
    gc06_u32 verified;
    gc06_u32 retained;
    gc06_u32 restarted;
    gc06_u32 transferred;
    gc06_u32 dim_probe_reject;
    gc06_u32 arith_probe_mismatch;
    gc06_u32 shape_probe_ok;
    char why[GC06_WHY];
    char json[GC06_JSON];
    Gc06Case first_fail;
} Gc06Trace;

int gv3_gc06_bind(const wchar_t *root);
int gv3_gc06_generate(gc06_u32 impl, const wchar_t *path);
int gv3_gc06_load_impl(const wchar_t *path, Gc06Trace *tr);
int gv3_gc06_eval_impl(gc06_u32 impl, const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C);
int gv3_gc06_oracle(gc06_u32 task, const Gc06Mat *A, const Gc06Mat *B, Gc06Mat *C);
int gv3_gc06_observe(gc06_u32 impl, gc06_u32 task, const Gc06Mat *A, const Gc06Mat *B, Gc06Case *out);
int gv3_gc06_diagnose(gc06_u32 impl, gc06_u32 task, Gc06Trace *tr);
int gv3_gc06_infer(Gc06Trace *tr);
int gv3_gc06_correct(const wchar_t *impl_path, Gc06Trace *tr);
int gv3_gc06_retain(const Gc06Trace *tr);
int gv3_gc06_load_principle(char *principle, gc06_u32 cap, gc06_u32 *task);
int gv3_gc06_restart(char *principle, gc06_u32 cap);
int gv3_gc06_transfer(const wchar_t *impl_path, Gc06Trace *tr);
int gv3_gc06_exam(Gc06Trace *learn, Gc06Trace *xfer);
int gv3_gc06_format(const Gc06Trace *tr, char *out, gc06_u32 cap);
const char *gv3_gc06_class_name(gc06_u32 cls);
const char *gv3_gc06_impl_name(gc06_u32 impl);
const char *gv3_gc06_task_name(gc06_u32 task);

#endif
