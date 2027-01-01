/* IDE and Cursor/Copilot parity operations for Genesis Mind. Kernel32 only, no CRT.
   Code transformations are verified by an external compiler and, where a
   driver or interpretable integer oracle exists, independent execution. */
#ifndef GV3_IDE_PARITY_H
#define GV3_IDE_PARITY_H
#include "gv3.h"

int gv3_ide_parity_known(const char *head);

/* Dispatches explain-code, refactor-code, fix-code, code-action, hover,
   masm-toolchain and toolchain-status. Appends Mind-style lines to out at *pos
   and advances *pos. On success (decision accept written) returns 1; on abstain
   (decision abstain written) returns -1; on hard arg refusal returns 2. */
int gv3_ide_parity_run(const char *head, const char *args, const wchar_t *mind_root,
                       const char *session, char *out, u32 cap, u32 *pos);

/* Safe lexical-mask identifier rename on C source: never touches comments or
   string/char literals. Returns number of replacements, or -1 on bad args. */
int gv3_c_rename_ident(const char *src, const char *from, const char *to, char *out, u32 cap);

/* Answers a question from the session's loaded context document and context index.
   Returns 1 when an answer grounded in the loaded context was written. */
int gv3_ide_context_answer(const wchar_t *mind_root, const char *session, const char *question,
                           char *answer, u32 acap);

#endif
