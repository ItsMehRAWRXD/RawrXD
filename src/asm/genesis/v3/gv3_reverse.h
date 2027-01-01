/* Reverse equation reconstruction for one unknown.
   Affine, repeated-unknown and square constraints are reconstructed,
   then independently verified by forward evaluation.
   Kernel32 only. No CRT. */
#ifndef GV3_REVERSE_H
#define GV3_REVERSE_H
#include "gv3.h"

enum {
    RV_NONE = 0,
    RV_OK = 1,
    RV_AMBIGUOUS = -2,
    RV_IMPOSSIBLE = -3,
    RV_OVERFLOW = -4,
    RV_DIV0 = -5,
    RV_REMAINDER = -6,
    RV_INSUFFICIENT = -7,
    RV_SYNTAX = -8,
    RV_VERIFY = -9
};

int gv3_reverse_query(const char *q, char *out, u32 cap);

#endif
