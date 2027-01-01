/* GC10 isolated verification-correction over unfinished F50K pkg10.
   Kernel32 only, no CRT. SCAFFOLDED is not COMPLETE.
   Worker implementation is not Genesis autonomous completion. */
#ifndef GV3_GC10_H
#define GV3_GC10_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gc10_u64;
typedef long long gc10_i64;
typedef unsigned int gc10_u32;
typedef unsigned char gc10_u8;

enum {
    GC10_OK = 1,
    GC10_GAP = 0,
    GC10_INVALID = -1,
    GC10_CAPACITY = -2,
    GC10_REJECT = -3,
    GC10_MISSING = -4,
    GC10_UNVERIFIED = -5,
    GC10_DIV0 = -6,
    GC10_OVERFLOW = -7,
    GC10_SYNTAX = -8
};

enum {
    GC10_IMPL_LAST = 1,
    GC10_IMPL_INDEP = 2
};

enum {
    GC10_PATH = 320,
    GC10_EXPR = 128,
    GC10_TEXT = 256,
    GC10_MANIFEST_MAX = 65536,
    GC10_JSON_OUT = 8192
};

typedef struct {
    char package_id[16];
    char name[48];
    char state[24];
    gc10_u32 complete_forbidden;
    gc10_u32 implementation_complete;
    gc10_u32 stubs_remaining;
    gc10_u32 scaffolded_is_not_complete;
    gc10_u32 required_missing;
    gc10_u32 required_implemented;
    gc10_u32 inventory_present;
    gc10_u32 inventory_absent;
} Gc10Manifest;

typedef struct {
    gc10_u32 impl;
    gc10_u32 generated;
    gc10_u32 executed;
    gc10_u32 failed;
    gc10_u32 diagnosed;
    gc10_u32 principle_set;
    gc10_u32 corrected;
    gc10_u32 verified;
    gc10_u32 retained;
    gc10_u32 self_report_ignored;
    gc10_i64 first_expected;
    gc10_i64 first_actual;
    char principle[48];
    char diagnose[96];
    char first_expr[GC10_EXPR];
} Gc10Trace;

int gv3_gc10_eval_indep(const char *expr, gc10_i64 *out, int *err);
int gv3_gc10_eval_last(const char *expr, gc10_i64 *out, int *err);
int gv3_gc10_load_pkg10(const wchar_t *path, Gc10Manifest *m);
int gv3_gc10_trace_inventory(Gc10Manifest *m);
int gv3_gc10_correct_loop(Gc10Trace *tr);
int gv3_gc10_retain(const wchar_t *root, const Gc10Trace *tr);
int gv3_gc10_load_principle(const wchar_t *root, char *principle, gc10_u32 cap);
int gv3_gc10_score_claim(const char *claim, gc10_i64 expected, gc10_i64 observed, gc10_u32 *awarded, gc10_u32 *ignored);
int gv3_gc10_emit_c(const char *expr, char *out, gc10_u32 cap);
int gv3_gc10_reconstruct_verify(const wchar_t *store, const char *expr, gc10_i64 *got, gc10_i64 *indep);
int gv3_gc10_complete_forbidden(void);
#endif
