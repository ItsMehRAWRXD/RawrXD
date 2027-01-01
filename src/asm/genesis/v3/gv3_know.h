/* Product functional knowledge beyond unit conversion.
   Digests conditionals, logic, classification, time, procedures and math
   questions, persists records the product CLI reloads, and fail-closes.
   Kernel32 only. No CRT. */
#ifndef GV3_KNOW_H
#define GV3_KNOW_H
#include "gv3.h"

int gv3_know_learn_sentence(const char *sent);
u32 gv3_know_learn_text(const char *text);
int gv3_know_query(const char *q, char *out, u32 cap);
int gv3_know_bind_mind(const wchar_t *root);
int gv3_know_save_mind(void);
int gv3_know_load_mind(void);

int Gv3_KnowLearnW(const wchar_t *path);
int Gv3_KnowLearnSourceW(const wchar_t *path);
int Gv3_KnowSaveW(const wchar_t *ramf);
int Gv3_KnowLoadW(const wchar_t *ramf);
int Gv3_KnowAskW(const wchar_t *query);

#endif
