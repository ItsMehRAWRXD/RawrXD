/* GC09 isolated novel-principle discovery. Kernel32 only, no CRT.
   Infers a correction principle from observed mismatches and diagnostic
   probes. Does not look up the six encoded GMCE-R class names. */
#ifndef GV3_GC09_H
#define GV3_GC09_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gc09_u64;
typedef long long gc09_i64;
typedef unsigned int gc09_u32;

enum {
    GC09_OK = 1,
    GC09_GAP = 0,
    GC09_INVALID = -1,
    GC09_CAPACITY = -2,
    GC09_REJECT = -3,
    GC09_MISSING = -4,
    GC09_UNVERIFIED = -5
};

enum {
    GC09_NAME = 32,
    GC09_PATH = 260,
    GC09_WHY = 192,
    GC09_PRINCIPLE = 64,
    GC09_TRACE = 4096,
    GC09_MAX_N = 16,
    GC09_MAX_PROBE = 16,
    GC09_MAX_OBS = 24
};

enum {
    GC09_TASK_NONE = 0,
    GC09_TASK_SUM = 1,
    GC09_TASK_PROD = 2
};

enum {
    GC09_CODE_WRAP_SUM = 11,
    GC09_CODE_WRAP_PROD = 12,
    GC09_CODE_LAST = 13,
    GC09_CODE_SUM = 21,
    GC09_CODE_PROD = 22
};

typedef struct {
    gc09_i64 v[GC09_MAX_N];
    gc09_u32 n;
    gc09_i64 expected;
    gc09_i64 actual;
    gc09_u32 mismatch;
} Gc09Case;

typedef struct {
    char name[GC09_NAME];
    gc09_u32 task;
    gc09_u32 code;
    char principle[GC09_PRINCIPLE];
    gc09_i64 modulus;
    gc09_u32 novel;
    gc09_u32 encoded_lookup;
    gc09_u32 corrected;
    gc09_u32 verified;
    gc09_u32 retained;
    char why[GC09_WHY];
    char trace[GC09_TRACE];
    Gc09Case first_fail;
} Gc09Trace;

int gv3_gc09_bind(const wchar_t *root);
int gv3_gc09_eval(gc09_u32 code, const gc09_i64 *v, gc09_u32 n, gc09_i64 *out);
int gv3_gc09_oracle(gc09_u32 task, const gc09_i64 *v, gc09_u32 n, gc09_i64 *out);
int gv3_gc09_discover(const wchar_t *impl_path, const wchar_t *probe_path, Gc09Trace *tr);
int gv3_gc09_retain(const Gc09Trace *tr);
int gv3_gc09_load_principle(char *principle, gc09_u32 cap, gc09_i64 *modulus);
int gv3_gc09_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc09Trace *tr);
int gv3_gc09_negative_control(const wchar_t *impl_path, const wchar_t *probe_path, Gc09Trace *tr);
int gv3_gc09_encoded_principle(const char *s);
int gv3_gc09_format(const Gc09Trace *tr, char *out, gc09_u32 cap);

#ifdef GC09_STANDALONE
void gc09_entry(void);
#endif

#endif
