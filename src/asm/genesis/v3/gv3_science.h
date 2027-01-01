/* Bounded unit-aware quantitative reasoning. Kernel32 only.
 * Integer and documented rational arithmetic. No CRT libm.
 * Isolated module: conversion factors and relations live here;
 * held-out problem statements and answers are not embedded.
 */
#ifndef GV3_SCIENCE_H
#define GV3_SCIENCE_H
#include "gv3.h"

#define SCI_ANS 192
#define SCI_TRACE 384
#define SCI_UNIT_NAME 24

enum {
    SCI_OK = 1,
    SCI_UNKNOWN = 0,
    SCI_INVALID = -1,
    SCI_CAPACITY = -2,
    SCI_CONFLICT = -3,
    SCI_UNIT = -4,
    SCI_UNDERDET = -5,
    SCI_OVERFLOW = -6
};

typedef struct {
    i64 num;
    i64 den;
    char unit[SCI_UNIT_NAME];
} SciAnswer;

int gv3_science_unit_known(const char *unit);
int gv3_science_convert(i64 num, i64 den, const char *from, const char *to, i64 *onum, i64 *oden);
int gv3_science_solve(const char *problem, char *answer, u32 acap, char *trace, u32 tcap);
const char *gv3_science_error(int code);

#endif
