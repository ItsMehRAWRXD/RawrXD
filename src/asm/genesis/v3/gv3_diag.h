/* Compiler-guided synthesis: structured MSVC diagnostics become violated
   programming constraints. A candidate is accepted only after recompile and
   independent tests succeed. Universal repair is not claimed. Kernel32 only. */
#ifndef GV3_DIAG_H
#define GV3_DIAG_H
#include "gv3.h"

enum {
    GV3_DIAG_OK = 0,
    GV3_DIAG_ARGS = 1,
    GV3_DIAG_IO = 2,
    GV3_DIAG_COMPILE_FAIL = 3,
    GV3_DIAG_TEST_FAIL = 4,
    GV3_DIAG_UNRESOLVED = 5,
    GV3_DIAG_STALL = 6,
    GV3_DIAG_CAPACITY = 7,
    GV3_DIAG_NO_COMPILER = 8
};

enum {
    GV3_CON_NONE = 0,
    GV3_CON_DECL = 1,
    GV3_CON_SCOPE = 2,
    GV3_CON_GRAMMAR = 3,
    GV3_CON_TYPE = 4,
    GV3_CON_ARITY = 5,
    GV3_CON_DUPDEF = 6,
    GV3_CON_LINK_DEF = 7,
    GV3_CON_LINK_OWN = 8,
    GV3_CON_SEVERITY = 9,
    GV3_CON_UNUSED = 10,
    GV3_CON_MISSING_RET = 11,
    GV3_CON_UNREACH = 12
};

enum { GV3_DIAG_MAX = 32, GV3_DIAG_SRC = 32768, GV3_DIAG_LOG = 65536 };

typedef struct {
    u32 line;
    u32 col;
    u32 severity; /* 1 warning, 2 error, 3 fatal */
    u32 constraint;
    char path[260];
    char code[16];
    char ident[64];
    char text[192];
} Gv3Diag;

typedef struct {
    u32 n;
    u32 errors;
    u32 warnings;
    Gv3Diag item[GV3_DIAG_MAX];
} Gv3DiagSet;

typedef struct {
    int compile_errors;
    int failed_tests;
    int regressions;
    int spec_delta;
    int loss;
} Gv3RepairScore;

typedef struct {
    int compiled;
    int tests_ok;
    int accepted;
    u32 attempts;
    Gv3RepairScore before;
    Gv3RepairScore after;
    Gv3DiagSet diags;
    char principle[160];
    char reason[192];
    char clog[2048];
} Gv3RepairResult;

int gv3_diagnostic_ir_parse(const char *log, Gv3DiagSet *out);
u32 gv3_language_constraint_of(const char *code);
const char *gv3_language_constraint_name(u32 c);
int gv3_symbol_reason(const char *src, const Gv3Diag *d, char *out, u32 cap);
int gv3_type_reason(const char *src, const Gv3Diag *d, char *out, u32 cap);
int gv3_dependency_reason(const char *src, const Gv3Diag *d, char *out, u32 cap);
int gv3_correction_rank(const Gv3DiagSet *set, u32 *order, u32 cap);
int gv3_build_verify(const char *src, u32 srclen, const char *workdir, char *log, u32 logcap, int *exit_code);
int gv3_semantic_verify(const char *src, u32 srclen, const char *driver, const char *workdir, char *log, u32 logcap);
int gv3_repair_memory_retain(const char *principle);
u32 gv3_repair_memory_count(void);
int gv3_progress_detect(const Gv3DiagSet *prev, const Gv3DiagSet *now);
int gv3_compiler_repair(const char *src, const char *driver, const char *workdir, char *out, u32 cap, Gv3RepairResult *res);

/* C:\ compiler toolchain discovery (MSVC, LLVM clang/clang-cl, LLVM-MinGW clang,
   llvm-ml64, lld-link, clangd, lldb-dap). Discovery does not imply execution. */
int gv3_toolchain_find(const char *name, char *path, u32 cap);
/* Compiles and links src (plus optional driver) with a C:\ compiler and runs it
   when driver is supplied. exit_code receives the test executable exit status
   (or compiler/linker exit status when build failed). */
int gv3_c_toolchain_verify(const char *src, u32 srclen, const char *driver, const char *workdir,
                           char *log, u32 logcap, int *exit_code, char *tool_used, u32 tcap);
/* Assembles MASM with C:\ llvm-ml64 or ml64 and links with lld-link or link.
   Links a console exe with /ENTRY:main when main PROC is defined, otherwise
   emits the .obj only. Returns GV3_DIAG_OK when assembly (and link if main) succeeded. */
/* Compile with warnings enabled (not promoted to /WX) so all warning classes
   (C4715 missing-return, C4189 unused, etc.) are reported together. */
int gv3_diagnose_all(const char *src, u32 srclen, Gv3DiagSet *out, char *log, u32 logcap);
int gv3_masm_toolchain_build(const char *src, u32 srclen, const char *workdir,
                             char *log, u32 logcap, int *exit_code, char *tool_used, u32 tcap);
#endif
