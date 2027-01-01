/* Independent test generation and bounded compiler/runtime correction.
   Kernel32 only, no CRT.

   Tests are derived from a behavioral spec or a reference program.
   Expected values are produced by a spec oracle or by executing the
   reference program. They are never copied from the candidate under test
   and never stored as held-out answer tables.

   Compiler diagnostics and runtime mismatches may drive a bounded
   correction attempt. A correction is retained only after recompile and
   independent tests succeed. Isolated PASS is not Mind completion.
   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. */
#ifndef GV3_TEST_GEN_H
#define GV3_TEST_GEN_H
#include "gv3.h"

enum {
    GV3_TG_OK = 0,
    GV3_TG_ARGS = 1,
    GV3_TG_PARSE = 2,
    GV3_TG_IO = 3,
    GV3_TG_COMPILE = 4,
    GV3_TG_TEST = 5,
    GV3_TG_CAPACITY = 6,
    GV3_TG_NO_COMPILER = 7,
    GV3_TG_CORRECTED = 8,
    GV3_TG_UNRESOLVED = 9,
    GV3_TG_INDEPENDENT = 10
};

enum {
    GV3_TG_RULE_NONE = 0,
    GV3_TG_RULE_ID = 1,
    GV3_TG_RULE_ABS = 2,
    GV3_TG_RULE_SIGN = 3,
    GV3_TG_RULE_SQUARE = 4,
    GV3_TG_RULE_ADD = 5,
    GV3_TG_RULE_SUB = 6,
    GV3_TG_RULE_MUL = 7,
    GV3_TG_RULE_MIN = 8,
    GV3_TG_RULE_MAX = 9,
    GV3_TG_RULE_CLAMP = 10
};

enum {
    GV3_TG_FROM_SPEC = 1,
    GV3_TG_FROM_PROGRAM = 2
};

enum {
    GV3_TG_SRC_MAX = 8192,
    GV3_TG_SPEC_MAX = 2048,
    GV3_TG_CASE_MAX = 24,
    GV3_TG_ARG_MAX = 4,
    GV3_TG_NAME = 32,
    GV3_TG_LOG_MAX = 4096,
    GV3_TG_SUITE_TEXT = 4096,
    GV3_TG_REASON = 192
};

typedef struct {
    char lang[GV3_TG_NAME];
    char fn[GV3_TG_NAME];
    char param[GV3_TG_ARG_MAX][GV3_TG_NAME];
    u32 nargs;
    u32 bits;
    u32 rule;
    u32 has_lo;
    u32 has_hi;
    i64 lo;
    i64 hi;
    char text[GV3_TG_SPEC_MAX];
} Gv3TgSpec;

typedef struct {
    i64 args[GV3_TG_ARG_MAX];
    i64 expect;
} Gv3TgCase;

typedef struct {
    u32 n;
    u32 derived_from;
    u32 independent;
    Gv3TgCase item[GV3_TG_CASE_MAX];
    char text[GV3_TG_SUITE_TEXT];
} Gv3TgSuite;

typedef struct {
    int status;
    u32 compiled;
    u32 tests_run;
    u32 tests_pass;
    u32 tests_fail;
    u32 bug_caught;
    u32 correction_attempted;
    u32 corrected;
    u32 compile_attempts;
    i64 observed[GV3_TG_CASE_MAX];
    char clog_before[GV3_TG_LOG_MAX];
    char clog_after[GV3_TG_LOG_MAX];
    char before_src[GV3_TG_SRC_MAX];
    char after_src[GV3_TG_SRC_MAX];
    char reason[GV3_TG_REASON];
} Gv3TgResult;

/* Parse a bounded behavioral spec. Required: fn, nargs.
   Optional: lang, bits, params, lo, hi, rule, English intent text.
   Unknown rules fail closed unless a later program oracle is used. */
int gv3_tg_spec_parse(const char *text, Gv3TgSpec *spec);

const char *gv3_tg_rule_name(u32 rule);

/* Evaluate the spec oracle. Independent of any candidate source. */
int gv3_tg_oracle(const Gv3TgSpec *spec, const i64 *args, u32 nargs, i64 *out);

/* Generate tests from the spec. Inputs come from a generator pool plus
   spec bounds. Expected values come from the spec oracle.
   cand_src is optional and is used only to refuse suites that copy
   candidate text. Generation never reads candidate literals. */
int gv3_tg_generate(const Gv3TgSpec *spec, const char *cand_src, Gv3TgSuite *suite);

/* Generate tests from a reference program. Inputs are generated
   independently; expected values are obtained by compiling and running
   the reference, not by copying literals. ref_src must not be the
   candidate under test. */
int gv3_tg_generate_from_program(const char *ref_src, const Gv3TgSpec *spec,
                                 const char *cand_src, const char *workdir,
                                 Gv3TgSuite *suite);

/* Compile and run the candidate against an already generated suite. */
int gv3_tg_run(const char *cand_src, const Gv3TgSpec *spec, const Gv3TgSuite *suite,
               const char *workdir, Gv3TgResult *res);

/* Use compiler or runtime failure to attempt a bounded correction.
   Records before/after source and logs. Retains a correction only after
   recompile and independent tests succeed. */
int gv3_tg_correct(const char *cand_src, const Gv3TgSpec *spec, const Gv3TgSuite *suite,
                   const char *workdir, Gv3TgResult *res);

/* Closed loop: parse spec, generate tests, run candidate, correct on
   compiler or runtime failure. */
int gv3_tg_closed_loop(const char *spec_text, const char *cand_src,
                       const char *workdir, Gv3TgSuite *suite, Gv3TgResult *res);

/* Nonzero if the suite was produced without copying candidate source. */
int gv3_tg_suite_independent(const Gv3TgSuite *suite, const char *cand_src);

#endif
