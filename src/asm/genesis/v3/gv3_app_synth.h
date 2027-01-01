/* Specification-driven application generation. Kernel32 only, no CRT.

   Parses a bounded application spec of named commands, integer state, and a
   simple CLI loop, then emits original multi-function C: a header, a matching
   implementation, and a tiny driver. Names and bodies come from the spec.
   This is bounded application generation, not unrestricted software
   engineering.

   This module is isolated from gv3_synthesize until a parent wires it.

   Supported:
     lang c
     app <Name>
     files header implementation driver
     integer state with init
     two or more named commands with typed params, integer return, and bodies
     prefix expressions, comparisons, if/then/else
     loop cli
     examples used to emit a driver script and contract

   Fail closed:
     incomplete specs, missing app name, fewer than two commands, missing
     state or CLI loop, missing header/implementation/driver request,
     unsupported language, leftover tokens, unknown names, duplicate names,
     incomplete bodies, capacity overflow

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs.
*/
#ifndef GV3_APP_SYNTH_H
#define GV3_APP_SYNTH_H
#include "gv3_sem.h"

enum {
    GV3_APP_LANG_C = 0
};
enum {
    GV3_APP_TY_INT = 0,
    GV3_APP_TY_I64 = 1,
    GV3_APP_TY_U32 = 2,
    GV3_APP_TY_LONG = 3
};

#define GV3_APP_WORD 32
#define GV3_APP_CMD_MAX 8
#define GV3_APP_PARAM_MAX 4
#define GV3_APP_STATE_MAX 4
#define GV3_APP_EX_MAX 8
#define GV3_APP_SRC 12288

typedef struct {
    char app[GV3_APP_WORD];
    char hname[GV3_APP_WORD];
    char cname[GV3_APP_WORD];
    char dname[GV3_APP_WORD];
    u32 ncmd;
    u32 nstate;
    u32 nex;
    u32 has_loop;
    u32 hlen;
    u32 clen;
    u32 dlen;
} Gv3AppInfo;

int gv3_app_synth(const char *spec,
                  char *hsrc, u32 hcap,
                  char *csrc, u32 ccap,
                  char *dsrc, u32 dcap,
                  Gv3AppInfo *info);

#endif
