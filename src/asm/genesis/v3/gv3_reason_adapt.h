/* Adaptive thinking with fail-closed uncertainty. Kernel32 only, no CRT.
   Isolated from Mind, CLI, and CMake wiring.

   A reasoning attempt records the strategy used. If the attempt fails or
   abstains, a later retry must change strategy and record the change.
   Competing strategies that disagree cause abstention with confidence 0.

   This is not unrestricted natural-language intelligence and not continuous
   open-ended cognition. Unrestricted NL remains Partial.
*/
#ifndef GV3_REASON_ADAPT_H
#define GV3_REASON_ADAPT_H
#include "gv3.h"

enum {
    GV3_RA_OK = 1,
    GV3_RA_UNKNOWN = 0,
    GV3_RA_INVALID = -1,
    GV3_RA_CAPACITY = -2,
    GV3_RA_ABSTAIN = -3,
    GV3_RA_FAIL = -4,
    GV3_RA_CONFLICT = -5
};

enum {
    GV3_RA_STRAT_NONE = 0,
    GV3_RA_STRAT_FLAT = 1,
    GV3_RA_STRAT_NESTED = 2,
    GV3_RA_STRAT_ANALOGY = 3,
    GV3_RA_STRAT_CAUSAL = 4,
    GV3_RA_STRAT_CONSTRAINT = 5,
    GV3_RA_STRAT_ABSTAIN = 6
};

enum {
    GV3_RA_KIND_NONE = 0,
    GV3_RA_KIND_I64 = 1,
    GV3_RA_KIND_BOOL = 2,
    GV3_RA_KIND_INTENT = 3,
    GV3_RA_KIND_ABSTAIN = 4
};

#define GV3_RA_NOTE 96
#define GV3_RA_HIST 8

typedef struct {
    u32 strategy;
    u32 prev_strategy;
    u32 attempt;
    u32 changed;
    u32 conf;
    u32 kind;
    i64 value;
    int rc;
    char note[GV3_RA_NOTE];
    char change[GV3_RA_NOTE];
} Gv3RaResult;

void gv3_reason_adapt_clear(void);
const char *gv3_reason_adapt_strategy_name(u32 strategy);
int gv3_reason_adapt_try(const char *task, Gv3RaResult *out);
int gv3_reason_adapt_retry(const char *task, Gv3RaResult *out);
u32 gv3_reason_adapt_attempts(void);
u32 gv3_reason_adapt_last_strategy(void);
u32 gv3_reason_adapt_change_count(void);
int gv3_reason_adapt_last_change(char *out, u32 cap);

#endif
