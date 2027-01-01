/* Lower registered-language source into shared AIXD IR using the definition
   grammar. Kernel32 only. Unsupported or ambiguous source abstains. */
#ifndef GV3_LANG_LOWER_H
#define GV3_LANG_LOWER_H
#include "gv3_lang_schema.h"

int gv3_lang_lower_src(const UlLangDef *d, const char *src, AixdIr *ir);

#endif
