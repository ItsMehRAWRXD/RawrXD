/* Independent held-out programming evaluator. Kernel32 only, no CRT.
   Scores previously unseen programming tasks by compilation, independent
   behavioral tests, instruction adherence, and unsupported-request
   abstention. Expected generated sources are never embedded.

   Fail closed: missing artifacts, compile failure, test failure,
   instruction mismatch, unsupported languages.

   This is not HumanEval+, SWE-bench, or unrestricted programming
   evaluation. Isolated PASS is not Mind completion. Parent CMake/Mind
   wiring is required before canonical genesis.exe can expose these APIs. */
#ifndef GV3_PROG_EVAL_H
#define GV3_PROG_EVAL_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_PE_OK = 0,
    GV3_PE_ARGS = 1,
    GV3_PE_MISSING = 2,
    GV3_PE_COMPILE = 3,
    GV3_PE_TEST = 4,
    GV3_PE_ADHERE = 5,
    GV3_PE_ABSTAIN = 6,
    GV3_PE_IO = 7,
    GV3_PE_CAPACITY = 8,
    GV3_PE_PARSE = 9
};

enum {
    GV3_PE_C = 0
};

enum {
    GV3_PE_SRC_MAX = 16384,
    GV3_PE_INS_MAX = 2048,
    GV3_PE_CASE_MAX = 16,
    GV3_PE_ARG_MAX = 4,
    GV3_PE_NEED_MAX = 8,
    GV3_PE_NAME = 32,
    GV3_PE_TOK = 32
};

typedef struct {
    char lang[GV3_PE_NAME];
    char fn[GV3_PE_NAME];
    u32 nargs;
    u32 bits;
    char instruct[GV3_PE_INS_MAX];
    char need[GV3_PE_NEED_MAX][GV3_PE_TOK];
    char forbid[GV3_PE_NEED_MAX][GV3_PE_TOK];
    u32 nneed;
    u32 nforbid;
} Gv3PeTask;

typedef struct {
    i64 args[GV3_PE_ARG_MAX];
    i64 expect;
} Gv3PeCase;

typedef struct {
    int status;
    u32 compiled;
    u32 adhere;
    u32 abstain;
    u32 tests_run;
    u32 tests_pass;
    u32 tests_fail;
    i64 observed[GV3_PE_CASE_MAX];
} Gv3PeScore;

/* Resolve a language token. Supported: c. Unsupported languages return
   GV3_PE_ABSTAIN without writing a passing score. */
int gv3_prog_eval_id(const char *name, u32 *lang);

/* Parse a bounded instruction text into a task. Required keys: lang, fn.
   Optional: nargs, bits, need, forbid. Remaining text is retained as the
   instruction body used for adherence checks. */
int gv3_prog_eval_parse(const char *text, Gv3PeTask *task);

/* Load and parse an instruction file. Missing files fail closed. */
int gv3_prog_eval_load_task(const char *path, Gv3PeTask *task);

/* Score one candidate artifact against a task and independent test cases.
   The candidate source is read from disk, compiled, and run. Test cases
   supply inputs and expected outputs only; no expected source is used.
   workdir must be writable. On abstention, score->abstain is set. */
int gv3_prog_eval(const Gv3PeTask *task,
                  const char *artifact_path,
                  const Gv3PeCase *cases, u32 ncase,
                  const char *workdir,
                  Gv3PeScore *score);

#endif
