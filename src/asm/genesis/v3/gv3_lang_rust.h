/* Bounded Rust frontend and emitter for Genesis. Kernel32 only, no CRT.
   Parses a real integer-function Rust subset, records basic ownership notes,
   interprets held-out inputs, and emits equivalent Rust. Unsupported Rust
   fails closed.

   Supported subset:
     integer functions (i32, i64, u32, usize)
     fn / let / let mut / assignment / if-else / while / return
     arithmetic, comparison, logic, calls between functions in the module
     borrowed slices &[i32] / &[i64], indexing, .len(), for-in-slice
     implicit block return of a trailing expression

   Not supported (fail closed): structs, enums, impl, traits, generics,
   lifetimes other than slice &, mut refs, Box/Vec/String, match, loop,
   break/continue, closures, macros, unsafe, async, floats, println.

   This is not unrestricted Rust. Isolated PASS is not Mind completion.
   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. */
#ifndef GV3_LANG_RUST_H
#define GV3_LANG_RUST_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_RS_OK = 0,
    GV3_RS_ARGS = 1,
    GV3_RS_PARSE = 2,
    GV3_RS_UNSUPPORTED = 3,
    GV3_RS_CAPACITY = 4,
    GV3_RS_TYPE = 5,
    GV3_RS_OWN = 6,
    GV3_RS_EVAL = 7,
    GV3_RS_IO = 8,
    GV3_RS_MISSING = 9
};

enum {
    GV3_RS_SRC_MAX = 8192,
    GV3_RS_OUT_MAX = 16384,
    GV3_RS_FN_MAX = 8,
    GV3_RS_PARAM_MAX = 4,
    GV3_RS_LOCAL_MAX = 12,
    GV3_RS_NAME = 32,
    GV3_RS_SLICE_MAX = 64,
    GV3_RS_PATH = 260
};

enum {
    GV3_RS_TY_I32 = 1,
    GV3_RS_TY_I64 = 2,
    GV3_RS_TY_U32 = 3,
    GV3_RS_TY_USIZE = 4,
    GV3_RS_TY_SLICE_I32 = 5,
    GV3_RS_TY_SLICE_I64 = 6
};

enum {
    GV3_RS_OWN_COPY = 1,
    GV3_RS_OWN_BORROW_SLICE = 2
};

/* Parse the bounded subset. Fail closed on unsupported or invalid Rust. */
int gv3_lang_rust_parse(const char *src);

/* Parse src and emit canonical Rust. On failure, out is emptied. */
int gv3_lang_rust_emit(const char *src, char *out, u32 cap);

/* Evaluate a single integer function. Slice args are unused.
   src must contain exactly one function whose params are all integers. */
int gv3_lang_rust_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Evaluate a single function that takes exactly one borrowed slice,
   plus zero or more integer params after the slice in declaration order
   for integer params that appear before or after. Integer args bind to
   integer params in order; slice binds to the unique slice param. */
int gv3_lang_rust_eval_slice(const char *src, const i64 *args, u32 nargs,
                             const i64 *slice, u32 nslice, i64 *out);

/* Write ownership notes for the parsed module. Fail closed if src is bad. */
int gv3_lang_rust_own(const char *src, char *notes, u32 cap);

/* Discover rustc.exe: PATH, %USERPROFILE%\.cargo\bin, %CARGO_HOME%\bin,
   rustup toolchains, Program Files. Returns GV3_RS_OK or GV3_RS_MISSING. */
int gv3_lang_rust_find_rustc(char *path, u32 cap);

u32 gv3_lang_rust_nfn(void);
u32 gv3_lang_rust_fn_nparam(u32 fi);
u32 gv3_lang_rust_fn_pty(u32 fi, u32 pi);
u32 gv3_lang_rust_fn_rty(u32 fi);
int gv3_lang_rust_fn_name(u32 fi, char *out, u32 cap);

#endif
