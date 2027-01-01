/* Bounded program IR evaluation and symbol/type resolution. Kernel32 only.
   Shared language-independent programming core is gv3_aixd_ir. Frontends lower
   into AixdIr; this module evaluates SemGraph programs and lowers them onto
   that shared IR. Isolated PASS is not Mind completion. */
#ifndef GV3_PROGRAM_IR_H
#define GV3_PROGRAM_IR_H
#include "gv3_sem.h"
#include "gv3_aixd_ir.h"

int gv3_program_eval(const SemGraph *g, i64 arg, i64 *out);
int gv3_program_eval_n(const SemGraph *g, const i64 *args, u32 nargs, i64 *out);
int gv3_program_resolve(const SemGraph *g);
int gv3_program_typecheck(const SemGraph *g);
int gv3_program_eval_expr(const SemGraph *g, const char *const *names, const i64 *vals, u32 nbind, i64 *out);
int gv3_program_eval_expr_ty(const SemGraph *g, const char *const *names, const i64 *vals, u32 nbind, i64 *out, u32 *ty);

/* Lower a SemGraph program (C/C++ integer subset) into the shared AIXD IR. */
int gv3_program_lower(const SemGraph *g, AixdIr *ir);
/* Evaluate a SemGraph program by lowering then running the shared IR. */
int gv3_program_eval_shared(const SemGraph *g, const i64 *args, u32 nargs, i64 *out);
int gv3_program_validate_shared(const AixdIr *ir);
#endif
