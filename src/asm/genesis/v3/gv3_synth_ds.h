/* Specification-driven C synthesis for arrays, collections, and small data
   structures. Kernel32 only, no CRT.

   Parses a bounded array/stack/pair spec into an IR of names, capacity, element
   type, and requested operations, then emits original C whose storage names,
   bounds, and bodies come from that spec.

   This module is isolated from gv3_synthesize, which continues to fail-close
   array requests until a parent wires gv3_synth_ds.

   Supported:
     lang c
     kind array | collection | stack | pair
     typed integer elements, fixed capacity 1..64
     array ops: fill, get, set, length, sum, min, max, first, last, count,
                contains, reverse, clear, capacity
     stack ops: push, pop, peek, size, empty, clear, capacity
     pair ops:  getx, gety, setx, sety, length, sumx, sumy, dot, add
     custom function names via "fn NAME OPKIND"

   Fail closed:
     missing kind/name/capacity/ops, unknown types, duplicate names,
     unsupported languages/features, mixed incompatible kinds, leftover
     unknown identifiers, capacity overflow

   Parent CMake/Mind wiring is required before canonical genesis.exe can expose
   these APIs.
*/
#ifndef GV3_SYNTH_DS_H
#define GV3_SYNTH_DS_H
#include "gv3_sem.h"

enum {
    GV3_DS_KIND_ARRAY = 1,
    GV3_DS_KIND_STACK = 2,
    GV3_DS_KIND_PAIR = 3
};
enum {
    GV3_DS_TY_INT = 0,
    GV3_DS_TY_I64 = 1,
    GV3_DS_TY_U32 = 2,
    GV3_DS_TY_LONG = 3
};

#define GV3_DS_WORD 32
#define GV3_DS_OP_MAX 16
#define GV3_DS_CAP_MAX 64

int gv3_synth_ds(const char *spec, char *out, u32 cap);

#endif
