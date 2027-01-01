/* Autonomous candidate generation and independent verification. Kernel32 only. */
#ifndef GV3_DISCOVER_H
#define GV3_DISCOVER_H
#include "gv3.h"

int gv3_discover_run(const wchar_t *root, const char *spec, char *report, u32 cap, char *why, u32 wcap);

#endif
