/* Independent BigDaddyG2 BD12 held-out scorer. Kernel32 only, no CRT.
   Scores candidate output against keys established by the harness, not by
   Genesis self-report. Indexing is not treated as learning.
   Isolated PASS is not Mind completion, not official frontier scoring,
   and not certification. */
#ifndef GV3_BD_EVAL_H
#define GV3_BD_EVAL_H
#include "gv3.h"

enum {
    GV3_BD_EVAL_OK = 1,
    GV3_BD_EVAL_MISS = 0,
    GV3_BD_EVAL_INVALID = -1
};

u32 gv3_bd_eval_len(const char *s);
char gv3_bd_eval_low(char c);
int gv3_bd_eval_eq(const char *a, const char *b);
int gv3_bd_eval_contains(const char *hay, const char *needle);
int gv3_bd_eval_contains_i(const char *hay, const char *needle);
int gv3_bd_eval_line_value(const char *text, const char *key, char *out, u32 cap);
int gv3_bd_eval_decision_accept(const char *text);
int gv3_bd_eval_decision_abstain(const char *text);
int gv3_bd_eval_answer_token(const char *text, char *out, u32 cap);
int gv3_bd_eval_exact_answer(const char *text, const char *expect);
int gv3_bd_eval_u64_line(const char *text, const char *key, u64 *out);
u64 gv3_bd_eval_fnv1a64(const void *p, u64 n);

#endif
