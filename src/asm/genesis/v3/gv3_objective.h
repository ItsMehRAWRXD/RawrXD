/* Native G17 objective generation from retained knowledge. Kernel32 only. */
#ifndef GV3_OBJECTIVE_H
#define GV3_OBJECTIVE_H
#include "gv3.h"

int gv3_objective_run(const wchar_t *root, const char *spec, int list_only, char *report, u32 cap, char *why, u32 wcap);

#endif
