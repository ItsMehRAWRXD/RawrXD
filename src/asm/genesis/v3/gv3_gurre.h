/* Genesis Universal Reverse Reasoning Engine.
   One goal-directed entry reconstructs unknowns, induces algorithms from
   examples, induces affine procedures from observations, composes retained
   skills, applies retained procedures to unfamiliar inputs, retrieves
   retained evidence, then independently verifies the reconstructed result.
   Forward solvers remain computational primitives.
   Kernel32 only. No CRT. */
#ifndef GV3_GURRE_H
#define GV3_GURRE_H
#include "gv3.h"

enum {
    GURRE_NONE = 0,
    GURRE_OK = 1,
    GURRE_FAIL = -1
};

int gv3_gurre_query(const char *q, char *out, u32 cap);
int Gv3_GurreAskW(const wchar_t *query);

#endif
