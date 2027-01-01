/* Dynamically registered language definitions. Kernel32 only, no CRT.
   Capacity is a buffer bound: overflow returns SEM_CAPACITY. There is no
   architectural language-count ceiling beyond that explicit abstain. */
#ifndef GV3_LANG_REGISTRY_H
#define GV3_LANG_REGISTRY_H
#include "gv3_lang_schema.h"

int gv3_lang_registry_reset(void);
int gv3_lang_registry_add(const UlLangDef *d);
int gv3_lang_registry_replace(const UlLangDef *d);
const UlLangDef *gv3_lang_registry_find(const char *name);
u32 gv3_lang_registry_count(void);
int gv3_lang_registry_name(u32 index, char *name, u32 cap);

#endif
