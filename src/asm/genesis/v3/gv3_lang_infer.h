/* Infer missing types and reject ambiguous semantics. Kernel32 only. */
#ifndef GV3_LANG_INFER_H
#define GV3_LANG_INFER_H
#include "gv3_lang_schema.h"

int gv3_lang_infer_ir(const UlLangDef *d, AixdIr *ir);
int gv3_lang_infer_ambiguous(const UlLangDef *d, const AixdIr *ir);

#endif
