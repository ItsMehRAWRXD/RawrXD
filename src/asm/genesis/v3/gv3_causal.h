/* Bounded causal and counterfactual reasoning over stored rules.
   Kernel32 only, no CRT. Isolated from Mind, CLI, and gv3_engine.

   A rule "A causes B" is a sufficient directed implication: if A holds,
   B is forced to hold. Multiple causes of the same effect combine with OR.
   The stored graph must be a DAG. Cycles are unsupported.

   Documented world evaluation:
     Each variable is unobserved, observed 0, or observed 1.
     Unobserved exogenous variables (no incoming rules) are UNKNOWN.
     An unobserved variable is 1 if any cause is 1; 0 if every cause is 0;
     UNKNOWN if no cause is 1 and some cause is UNKNOWN.
     Observed 1 holds even without a cause. Observed 0 with a cause that
     is 1 is a conflict.

   Forward causal query causes(A,B): a directed path of length >= 1 exists.
   Forward holds(V): the evaluated value of V, or fail if UNKNOWN.
   Counterfactual "if A had not occurred, would B still hold?":
     A must factually hold. Intervene do(A=0), drop observations of
     descendants of A, keep other observations, re-evaluate B.

   Fail closed on unknown variables, invalid names, capacity, cycles,
   conflicts, false counterfactual premises, and underdetermined queries.

   This is not general causal intelligence, not Pearl do-calculus, and not
   abduction from effects to unobserved causes. Mind wiring is not claimed.
*/
#ifndef GV3_CAUSAL_H
#define GV3_CAUSAL_H
#include "gv3.h"

#define GV3_CAUSAL_MAX_VAR 32
#define GV3_CAUSAL_MAX_RULE 64
#define GV3_CAUSAL_NAME 32

enum {
    GV3_CAUSAL_OK = 1,
    GV3_CAUSAL_NO = 0,
    GV3_CAUSAL_INVALID = -1,
    GV3_CAUSAL_CAPACITY = -2,
    GV3_CAUSAL_CONFLICT = -3,
    GV3_CAUSAL_CYCLE = -4,
    GV3_CAUSAL_UNDERDET = -5,
    GV3_CAUSAL_UNKNOWN = -6
};

enum {
    GV3_CAUSAL_UNOBS = 0,
    GV3_CAUSAL_OBS0 = 1,
    GV3_CAUSAL_OBS1 = 2
};

enum {
    GV3_CAUSAL_Q_NONE = 0,
    GV3_CAUSAL_Q_HOLDS = 1,
    GV3_CAUSAL_Q_CAUSES = 2,
    GV3_CAUSAL_Q_CF = 3
};

typedef struct {
    u32 nvar;
    u32 nrule;
    char name[GV3_CAUSAL_MAX_VAR][GV3_CAUSAL_NAME];
    u32 cause[GV3_CAUSAL_MAX_RULE];
    u32 effect[GV3_CAUSAL_MAX_RULE];
    u8 obs[GV3_CAUSAL_MAX_VAR];
} Gv3Causal;

void gv3_causal_init(Gv3Causal *m);
int gv3_causal_name_ok(const char *name);
int gv3_causal_find(const Gv3Causal *m, const char *name);
int gv3_causal_add_var(Gv3Causal *m, const char *name);
int gv3_causal_add_rule(Gv3Causal *m, const char *cause, const char *effect);
int gv3_causal_observe(Gv3Causal *m, const char *var, int value);
int gv3_causal_cyclic(const Gv3Causal *m);
int gv3_causal_causes(const Gv3Causal *m, const char *from, const char *to);
int gv3_causal_holds(const Gv3Causal *m, const char *var, int *value);
int gv3_causal_counterfactual(const Gv3Causal *m, const char *absent, const char *query, int *still_holds);
u32 gv3_causal_var_count(const Gv3Causal *m);
u32 gv3_causal_rule_count(const Gv3Causal *m);
const char *gv3_causal_var_name(const Gv3Causal *m, u32 i);
int gv3_causal_rule_at(const Gv3Causal *m, u32 i, u32 *cause, u32 *effect);
int gv3_causal_query_nl(const char *text, int *value, u32 *conf);
int gv3_causal_build_nl(const char *text, Gv3Causal *m, u32 *qkind, char *qa, u32 acap, char *qb, u32 bcap);
const char *gv3_causal_error(int code);

#endif
