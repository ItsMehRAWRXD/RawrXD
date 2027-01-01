/* Mind-callable bounded program ask adapter. Kernel32 only. */
#ifndef GV3_PROGRAM_ASK_H
#define GV3_PROGRAM_ASK_H
#include "gv3_sem.h"
#include "gv3_ast.h"
#include "gv3_program_ir.h"

/* Full programs, general expressions, variables, and operators. */
int gv3_program_ask(const char *text, char *answer, u32 cap);
int gv3_program_ask_n(const char *source, const i64 *args, u32 nargs, i64 *out);
int Gv3_ProgAskW(const wchar_t *query);
#endif
