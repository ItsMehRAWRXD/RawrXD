/* Learned compatibility across independent Genesis knowledge stores.
   Readers, observation, induction and equivalence checks are the substrate.
   Pairwise hardcoded translators are not used. Kernel32 only. */
#ifndef GV3_COMPAT_H
#define GV3_COMPAT_H
#include "gv3.h"

int gv3_compat_query(const char *q, char *out, u32 cap);

#endif
