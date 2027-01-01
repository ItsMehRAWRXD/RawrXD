/* Universal language generator orchestrator. Kernel32 only, no CRT.
   Generation reconstructs source from shared AIXD IR and a registered
   language definition. Isolated PASS is not Mind completion. MIND_WIRED=0. */
#ifndef GV3_LANG_UNIVERSAL_H
#define GV3_LANG_UNIVERSAL_H
#include "gv3_lang_schema.h"

int gv3_lang_universal_init(void);
int gv3_lang_universal_register(const UlLangDef *d);
int gv3_lang_universal_generate(const char *lang, const AixdIr *ir, char *out, u32 cap);
int gv3_lang_universal_lower(const char *lang, const char *src, AixdIr *ir);
u32 gv3_lang_universal_count(void);
const UlLangDef *gv3_lang_universal_find(const char *lang);

#endif
