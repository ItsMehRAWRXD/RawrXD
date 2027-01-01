/* Additive Mind commands for BigDaddyGenesis integration.
   Kernel32 only. Isolated package PASS is not product completion. */
#ifndef GV3_MIND_INT_H
#define GV3_MIND_INT_H
#include "gv3.h"

int gv3_mind_int_known(const char *head);
int gv3_mind_int(const wchar_t *root, const char *head, const char *args,
                 char *out, u32 cap, int *accepted, char *why, u32 why_cap);

#endif
