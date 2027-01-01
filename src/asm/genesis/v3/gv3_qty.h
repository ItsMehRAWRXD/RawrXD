/* Product quantity/equals conversion records for Genesis.
   Graph RAMF cannot carry quantity payloads, so these records persist
   beside --save/--load RAMF files and inside a --mind root.
   Kernel32 only. No CRT. */
#ifndef GV3_QTY_H
#define GV3_QTY_H
#include "gv3.h"

int gv3_qty_learn_sentence(const char *sent);
u32 gv3_qty_learn_text(const char *text);
/* 0 = not a conversion query (later engines may run);
   1 = conversion answered; -1 = conversion fail-closed. */
int gv3_qty_query(const char *q, char *out, u32 cap);
int gv3_qty_bind_mind(const wchar_t *root);
int gv3_qty_save_mind(void);
int gv3_qty_load_mind(void);

int Gv3_QtyLearnW(const wchar_t *path);
int Gv3_QtyLearnSourceW(const wchar_t *path);
int Gv3_QtySaveW(const wchar_t *ramf);
int Gv3_QtyLoadW(const wchar_t *ramf);
int Gv3_QtyAskW(const wchar_t *query);

#endif
