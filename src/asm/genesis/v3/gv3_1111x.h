/* Bounded 1111X capability acquisition from verified observations.
   Kernel32 only, no CRT. Isolated from Mind, CLI, and gv3_engine.

   A previously unseen capability is induced from verified observations,
   retained only after every observation fits, and later reused on a
   held-out query without searching the hypothesis space again.
   Acquisition and reuse share the same correctness check.

   Fail closed on unverified observations, contradictory examples,
   underdetermined fits, overflow, and unsupported capability kinds.

   This package does not claim a 1111X speedup. Timing is recorded;
   1111X remains unproven until independently measured against the
   frozen baseline. Mind wiring is not claimed.
*/
#ifndef GV3_1111X_H
#define GV3_1111X_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long x11_u64;
typedef long long x11_i64;
typedef unsigned int x11_u32;

enum {
    X11_OK = 1,
    X11_GAP = 0,
    X11_INVALID = -1,
    X11_UNVERIFIED = -2,
    X11_CONFLICT = -3,
    X11_UNSUPPORTED = -4,
    X11_UNDERDET = -5,
    X11_CAPACITY = -6,
    X11_OVERFLOW = -7,
    X11_HOLDOUT = -8
};

enum {
    X11_KIND_NONE = 0,
    X11_KIND_UNARY = 1,
    X11_KIND_BINARY = 2,
    X11_KIND_SEQ = 3
};

enum {
    X11_RED_NONE = 0,
    X11_RED_SUM = 1,
    X11_RED_PROD = 2,
    X11_RED_MIN = 3,
    X11_RED_MAX = 4,
    X11_RED_XOR = 5
};

#define X11_OBS_MAX 16
#define X11_SEQ_MAX 16
#define X11_STORE_MAX 8
#define X11_NAME 32
#define X11_LEARN_MIN_UNARY 2
#define X11_LEARN_MIN_BINARY 3
#define X11_LEARN_MIN_SEQ 2

typedef struct {
    x11_i64 x;
    x11_i64 z;
    x11_i64 v[X11_SEQ_MAX];
    x11_u32 n;
    x11_i64 out;
    x11_u32 verified;
} X11Obs;

typedef struct {
    char name[X11_NAME];
    x11_u32 kind;
    x11_u32 verified;
    x11_u32 reduce;
    x11_i64 a;
    x11_i64 b;
    x11_i64 p;
    x11_i64 q;
    x11_i64 r;
    x11_u32 examples;
} X11Cap;

#ifdef __cplusplus
extern "C" {
#endif

void gv3_1111x_clear(void);
int gv3_1111x_acquire(const char *name, x11_u32 kind, const X11Obs *obs, x11_u32 n);
int gv3_1111x_reuse_unary(const char *name, x11_i64 x, x11_i64 *out);
int gv3_1111x_reuse_binary(const char *name, x11_i64 x, x11_i64 z, x11_i64 *out);
int gv3_1111x_reuse_seq(const char *name, const x11_i64 *v, x11_u32 n, x11_i64 *out);
int gv3_1111x_check(const char *name, x11_u32 kind, const X11Obs *obs, x11_u32 n);
x11_u32 gv3_1111x_verified(const char *name);
x11_u32 gv3_1111x_count(void);
x11_u64 gv3_1111x_last_acquire_us(void);
x11_u64 gv3_1111x_last_reuse_us(void);
x11_u64 gv3_1111x_last_acquire_ns(void);
x11_u64 gv3_1111x_last_reuse_ns(void);
x11_u64 gv3_1111x_last_acquire_ticks(void);
x11_u64 gv3_1111x_last_reuse_ticks(void);
x11_u64 gv3_1111x_qpc_freq(void);
x11_u32 gv3_1111x_last_search_ops(void);
x11_u32 gv3_1111x_last_was_reuse(void);
int gv3_1111x_cap(const char *name, X11Cap *out);
const char *gv3_1111x_kind_name(x11_u32 kind);
const char *gv3_1111x_reduce_name(x11_u32 reduce);

#ifdef __cplusplus
}
#endif

#endif
