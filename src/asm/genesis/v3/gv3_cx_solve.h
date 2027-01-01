/* Bounded integer constraint solving. Kernel32 only, no CRT.
 * Supports equalities, inequalities, and simple all-different sets
 * over small finite domains. Solutions are produced by domain
 * propagation and search. This is not a general SAT or SMT solver.
 */
#ifndef GV3_CX_SOLVE_H
#define GV3_CX_SOLVE_H
#include "gv3.h"

#define CX_VAR_MAX 8
#define CX_CON_MAX 48
#define CX_DOM_MAX 16
#define CX_AD_MAX 8
#define CX_ADSET_MAX 6
#define CX_NAME 8
#define CX_TEXT_MAX 2048
#define CX_NODE_MAX 250000u

enum {
    CX_OK = 1,
    CX_UNKNOWN = 0,
    CX_UNSAT = -1,
    CX_UNDERDET = -2,
    CX_CAPACITY = -3,
    CX_INVALID = -4,
    CX_OVERFLOW = -5
};

enum {
    CX_EQ_C = 1,
    CX_NE_C,
    CX_LT_C,
    CX_LE_C,
    CX_GT_C,
    CX_GE_C,
    CX_EQ_V,
    CX_NE_V,
    CX_LT_V,
    CX_LE_V,
    CX_GT_V,
    CX_GE_V,
    CX_ALLDIFF
};

enum { CX_REQUIRE_UNIQUE = 1u };

typedef struct {
    u32 kind;
    u32 a;
    u32 b;
    i64 c;
    u32 n;
    u32 set[CX_AD_MAX];
} Gv3CxCon;

typedef struct {
    char name[CX_NAME];
    i64 lo;
    i64 hi;
} Gv3CxVar;

typedef struct {
    u32 nvar;
    u32 ncon;
    Gv3CxVar var[CX_VAR_MAX];
    Gv3CxCon con[CX_CON_MAX];
} Gv3CxProb;

typedef struct {
    u32 nvar;
    u32 nsol;
    i64 val[CX_VAR_MAX];
} Gv3CxSol;

void gv3_cx_init(Gv3CxProb *p);
int gv3_cx_add_var(Gv3CxProb *p, const char *name, i64 lo, i64 hi);
int gv3_cx_add_rel_c(Gv3CxProb *p, u32 kind, u32 v, i64 c);
int gv3_cx_add_rel_v(Gv3CxProb *p, u32 kind, u32 a, u32 b);
int gv3_cx_add_alldiff(Gv3CxProb *p, const u32 *vars, u32 n);
int gv3_cx_find_var(const Gv3CxProb *p, const char *name, u32 *idx);
int gv3_cx_parse(const char *text, Gv3CxProb *p);
int gv3_cx_solve(const Gv3CxProb *p, u32 flags, Gv3CxSol *out);
int gv3_cx_solve_text(const char *text, u32 flags, Gv3CxProb *prob, Gv3CxSol *out);
int gv3_cx_solve_calibrated(const Gv3CxProb *p, Gv3CxSol *out, u32 *conf, u32 *nsol);
int gv3_cx_parse_nl(const char *text, Gv3CxProb *p);
const char *gv3_cx_error(int code);

#endif
