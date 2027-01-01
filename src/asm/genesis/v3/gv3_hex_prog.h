/* Hex Mag-style parallel programming split. Kernel32 only, no CRT.
   Splits a bounded programming task across architect, codegen, and
   verification roles, collects their independent results, and accepts a
   program only when the specialists agree and an independent held-out
   check passes. Fail closed on disagreement, timeout, missing specialist
   output, unsupported languages, and unverified programs.

   This is not general parallel programming intelligence. Hex Mag
   throughput is not measured or claimed. Parent CMake/Mind wiring is
   required before canonical genesis.exe can expose these APIs.
   Isolated PASS is not Mind completion. */
#ifndef GV3_HEX_PROG_H
#define GV3_HEX_PROG_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_HP_OK = 0,
    GV3_HP_ARGS = 1,
    GV3_HP_PARSE = 2,
    GV3_HP_UNSUPPORTED = 3,
    GV3_HP_CAPACITY = 4,
    GV3_HP_UNKNOWN_LANG = 5,
    GV3_HP_DISAGREE = 6,
    GV3_HP_TIMEOUT = 7,
    GV3_HP_MISSING = 8,
    GV3_HP_UNVERIFIED = 9,
    GV3_HP_UNDERDET = 10,
    GV3_HP_NOT_FOUND = 11
};

enum {
    GV3_HP_ROLE_ARCHITECT = 0,
    GV3_HP_ROLE_CODEGEN = 1,
    GV3_HP_ROLE_VERIFICATION = 2,
    GV3_HP_ROLE_COUNT = 3
};

enum {
    GV3_HP_LANG_C = 0
};

enum {
    GV3_HP_FAULT_NONE = 0,
    GV3_HP_FAULT_ARCH_WRONG = 1,
    GV3_HP_FAULT_CODEGEN_WRONG = 2,
    GV3_HP_FAULT_VERIFY_WRONG = 3,
    GV3_HP_FAULT_ARCH_TIMEOUT = 4,
    GV3_HP_FAULT_CODEGEN_MISSING = 5,
    GV3_HP_FAULT_VERIFY_MISSING = 6,
    GV3_HP_FAULT_CODEGEN_TIMEOUT = 7
};

enum {
    GV3_HP_EX_MAX = 12,
    GV3_HP_HO_MAX = 8,
    GV3_HP_NAME = 32,
    GV3_HP_SRC = 2048,
    GV3_HP_DESIGN = 160,
    GV3_HP_TIMEOUT_MS = 4000
};

typedef struct {
    u32 accepted;
    u32 status;
    u32 lang;
    u32 arity;
    u32 proc;
    u32 roles_done;
    u32 agree;
    u32 hold_pass;
    u32 ntrain;
    u32 nhold;
    u32 fault;
    i64 arch_train[GV3_HP_EX_MAX];
    i64 code_train[GV3_HP_EX_MAX];
    i64 ver_train[GV3_HP_EX_MAX];
    i64 hold_got[GV3_HP_HO_MAX];
    char name[GV3_HP_NAME];
    char arch_design[GV3_HP_DESIGN];
    char proc_name[GV3_HP_NAME];
} GvHexProgResult;

/* Resolve a language token. Only "c" is accepted. */
int gv3_hex_prog_lang(const char *name, u32 *lang);

/* Split spec across specialist roles, require agreement, then held-out check.
   On failure, src is emptied when src and cap allow. */
int gv3_hex_prog(const char *spec, char *src, u32 cap, GvHexProgResult *out);

/* Same path with an injected specialist fault and a wait budget in ms.
   timeout_ms of 0 uses GV3_HP_TIMEOUT_MS. Fault injection is for fail-closed
   tests; production callers use gv3_hex_prog. */
int gv3_hex_prog_ex(const char *spec, char *src, u32 cap, GvHexProgResult *out,
                    u32 fault, u32 timeout_ms);

/* Interpret accepted C source on one argument row. Independent of induction. */
int gv3_hex_prog_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

const char *gv3_hex_prog_proc_name(u32 proc);

#endif
