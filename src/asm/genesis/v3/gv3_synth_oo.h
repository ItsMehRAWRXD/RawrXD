/* Specification-driven C++ class and C struct synthesis. Kernel32 only, no CRT.
   Parses a bounded class/struct spec into an IR of fields and methods, then emits
   original source whose names, state, and method bodies come from that spec.

   This module is isolated from gv3_synthesize, which continues to fail-close
   class/struct requests until a parent wires gv3_synth_oo.

   Supported:
     lang c | cpp
     class | struct
     typed integer fields with optional init
     methods with typed params, integer return, and a bounded statement body
     C++ emits a class/struct with constructor-initialized state and methods
     C emits a typedef struct, init function, and methods taking a self pointer

   Fail closed:
     missing kind/name/fields/methods, unknown types, duplicate names,
     unsupported languages/features, incomplete method bodies, capacity overflow

   Parent CMake/Mind wiring is required before canonical genesis.exe can expose
   these APIs.
*/
#ifndef GV3_SYNTH_OO_H
#define GV3_SYNTH_OO_H
#include "gv3_sem.h"

enum {
    GV3_OO_LANG_C = 0,
    GV3_OO_LANG_CPP = 1
};
enum {
    GV3_OO_KIND_CLASS = 1,
    GV3_OO_KIND_STRUCT = 2
};
enum {
    GV3_OO_TY_INT = 0,
    GV3_OO_TY_I64 = 1,
    GV3_OO_TY_U32 = 2,
    GV3_OO_TY_LONG = 3
};

#define GV3_OO_WORD 32
#define GV3_OO_FIELD_MAX 8
#define GV3_OO_METHOD_MAX 8
#define GV3_OO_PARAM_MAX 4
#define GV3_OO_STMT_MAX 16
#define GV3_OO_EXPR_MAX 48

int gv3_synth_oo(const char *spec, char *out, u32 cap);

#endif
