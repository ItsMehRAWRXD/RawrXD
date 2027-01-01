/* Type mapping from shared AIXD types onto a registered language definition.
   Kernel32 only. Unmapped types fail closed. */
#ifndef GV3_LANG_TYPES_H
#define GV3_LANG_TYPES_H
#include "gv3_lang_schema.h"

int gv3_lang_types_ok(const UlLangDef *d, u32 ty);
int gv3_lang_types_spell(const UlLangDef *d, u32 ty, char *out, u32 cap);
int gv3_lang_types_array_param(const UlLangDef *d, const char *name, u32 ety, char *out, u32 cap);
int gv3_lang_types_scalar_param(const UlLangDef *d, const char *name, u32 ty, char *out, u32 cap);
int gv3_lang_types_check_ir(const UlLangDef *d, const AixdIr *ir);

#endif
