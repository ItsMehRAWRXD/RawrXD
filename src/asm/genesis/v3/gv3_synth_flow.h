/* Specification-driven C synthesis for branching, iteration, and recursion.
   Kernel32 only, no CRT.

   Parses a bounded control-flow spec into an IR of typed params, locals,
   expressions, conditions, if/else, while, for, and recursive calls, then
   emits original C whose names, predicates, loop bounds, and bodies come
   from that spec.

   This module is isolated from gv3_synthesize, which continues to emit
   arithmetic and a few canned loops until a parent wires gv3_synth_flow.

   Supported:
     lang c
     function NAME takes PARAM TYPE ... returns TYPE [recursive]
     optional C-like signature: TYPE NAME ( TYPE PARAM , ... )
     locals NAME TYPE init NUM ...
     statements: set/add/sub/mul/inc/dec, return, if/then/else, while/do, for
     prefix expressions: add sub mul div mod neg, names, integers
     prefix comparisons: eq ne lt gt le ge, and or not
     recursive self-call: call NAME ARG ...

   Fail closed:
     python and other unsupported languages, class/struct requests,
     missing do-body or incomplete if/while/for clauses, unknown names,
     duplicate names, recursive flag without a self-call, leftover tokens,
     capacity overflow, missing return on any reachable path of a non-void
     function, if without else that returns only in the then-branch,
     loop body return used as the sole proof of function return,
     statements after an unconditional return

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose this API.
*/
#ifndef GV3_SYNTH_FLOW_H
#define GV3_SYNTH_FLOW_H
#include "gv3_sem.h"

enum {
    GV3_FLOW_TY_INT = 0,
    GV3_FLOW_TY_I64 = 1,
    GV3_FLOW_TY_U32 = 2,
    GV3_FLOW_TY_LONG = 3
};

#define GV3_FLOW_WORD 32

int gv3_synth_flow(const char *spec, char *out, u32 cap);

#endif
