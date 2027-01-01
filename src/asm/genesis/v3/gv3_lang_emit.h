/* Reconstruct source from shared AIXD IR using a language definition.
   Kernel32 only. No complete-program templates. Unsupported IR abstains. */
#ifndef GV3_LANG_EMIT_H
#define GV3_LANG_EMIT_H
#include "gv3_lang_schema.h"

int gv3_lang_emit_ir(const UlLangDef *d, const AixdIr *ir, char *out, u32 cap);

#endif
