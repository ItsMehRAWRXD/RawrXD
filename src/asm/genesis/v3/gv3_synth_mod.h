/* Specification-driven multi-function, multi-file C module synthesis.
   Kernel32 only, no CRT.

   Parses a bounded module spec into IR of state, functions, and examples,
   then emits original C: a header, a matching implementation, and an
   optional tiny driver contract. Names, signatures, and bodies come from
   the spec. This is isolated module generation, not repository-scale
   generation.

   This module is isolated from gv3_synthesize until a parent wires it.

   Supported:
     lang c
     module <Name>
     files header implementation [driver]
     optional integer state with init
     two or more functions with typed params, integer return, and bodies
     prefix expressions, comparisons, if/then/else, and calls to sibling
     functions
     optional examples used to emit a driver contract

   Fail closed:
     missing module name, fewer than two functions, missing header or
     implementation request, single-file-only mismatch, unsupported
     language, unknown names, duplicate names, incomplete bodies,
     capacity overflow

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs.
*/
#ifndef GV3_SYNTH_MOD_H
#define GV3_SYNTH_MOD_H
#include "gv3_sem.h"

enum {
    GV3_MOD_LANG_C = 0
};
enum {
    GV3_MOD_TY_INT = 0,
    GV3_MOD_TY_I64 = 1,
    GV3_MOD_TY_U32 = 2,
    GV3_MOD_TY_LONG = 3
};

#define GV3_MOD_WORD 32
#define GV3_MOD_FN_MAX 8
#define GV3_MOD_PARAM_MAX 4
#define GV3_MOD_STATE_MAX 4
#define GV3_MOD_EX_MAX 8
#define GV3_MOD_SRC 8192

typedef struct {
    char module[GV3_MOD_WORD];
    char hname[GV3_MOD_WORD];
    char cname[GV3_MOD_WORD];
    char dname[GV3_MOD_WORD];
    u32 nfn;
    u32 nstate;
    u32 nex;
    u32 has_driver;
    u32 hlen;
    u32 clen;
    u32 dlen;
} Gv3ModInfo;

int gv3_synth_mod(const char *spec,
                  char *hsrc, u32 hcap,
                  char *csrc, u32 ccap,
                  char *dsrc, u32 dcap,
                  Gv3ModInfo *info);

#endif
