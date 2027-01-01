/* Learn/register a language from a definition record, not from a complete
   program template. Kernel32 only. Ambiguous observations abstain. */
#ifndef GV3_LANG_LEARN_H
#define GV3_LANG_LEARN_H
#include "gv3_lang_schema.h"

int gv3_lang_learn_text(const char *text, UlLangDef *out);
int gv3_lang_learn_register(const char *text);
int gv3_lang_learn_observe(UlLangDef *d, const char *snippet);
int gv3_lang_learn_complete(UlLangDef *d, const char *snippet);
int gv3_lang_learn_incomplete(const char *text, const char *snippet, UlLangDef *out);
int gv3_lang_learn_register_incomplete(const char *text, const char *snippet);

#endif
