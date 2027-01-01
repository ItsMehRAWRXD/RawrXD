/* Genesis native Rust ownership, borrow, and lifetime checker.
   Kernel32 only, no CRT. Interprets a bounded Rust subset internally.
   Results from this module are GNUT_INTERP evidence. They are not rustc
   results. Unsupported Rust fails closed.

   Supported subset:
     integer and bool values (Copy)
     non-Copy struct records with named i64/bool fields
     fn, let, let mut, assignment, if/else, while, return
     shared borrows &T and exclusive borrows &mut T
     reborrow, deref read, deref write
     borrowed slices &[T] / &[mut T] wait no: &[T] and &mut [T] indexing
     named lifetimes on reference and slice parameters and returns
     dangling local-reference rejection and lifetime mismatch rejection

   Isolated PASS is not Mind completion. Parent CMake/Mind wiring is
   required before canonical genesis.exe can expose these APIs. */
#ifndef GV3_GNUT_RUST_H
#define GV3_GNUT_RUST_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gnut_u64;
typedef long long gnut_i64;
typedef unsigned int gnut_u32;
typedef unsigned char gnut_u8;
typedef int gnut_i32;

enum {
    GV3_GNUT_RS_OK = 0,
    GV3_GNUT_RS_ARGS = 1,
    GV3_GNUT_RS_PARSE = 2,
    GV3_GNUT_RS_UNSUPPORTED = 3,
    GV3_GNUT_RS_CAPACITY = 4,
    GV3_GNUT_RS_TYPE = 5,
    GV3_GNUT_RS_OWN = 6,
    GV3_GNUT_RS_BORROW = 7,
    GV3_GNUT_RS_LIFE = 8,
    GV3_GNUT_RS_EVAL = 9
};

enum {
    GV3_GNUT_RS_SRC_MAX = 8192,
    GV3_GNUT_RS_OUT_MAX = 16384,
    GV3_GNUT_RS_NAME = 32
};

/* Parse and run ownership, borrow, and lifetime checking. Fail closed. */
int gv3_gnut_rust_check(const char *src, char *report, gnut_u32 cap);

/* Integer evaluation after a successful check. Reference arguments are
   passed as the pointed-to integer values. Slice evaluation uses
   gv3_gnut_rust_eval_slice. */
int gv3_gnut_rust_eval(const char *src, const gnut_i64 *args, gnut_u32 nargs, gnut_i64 *out);

int gv3_gnut_rust_eval_slice(const char *src, const gnut_i64 *args, gnut_u32 nargs,
                             const gnut_i64 *slice, gnut_u32 nslice, gnut_i64 *out);

const char *gv3_gnut_rust_subset(void);

#endif
