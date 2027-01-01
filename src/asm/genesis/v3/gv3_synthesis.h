/* Specification-driven synthesis IR. Kernel32 only. */
#ifndef GV3_SYNTHESIS_H
#define GV3_SYNTHESIS_H
#include "gv3_sem.h"

#define SYN_NODE_MAX 96
#define SYN_PARAM_MAX 4
#define SYN_LOCAL_MAX 8
#define SYN_FN_MAX 8

enum { SYN_LANG_C = 0, SYN_LANG_CPP = 1, SYN_LANG_MASM = 2 };
enum { SYN_TY_INT = 0, SYN_TY_I64 = 1, SYN_TY_U32 = 2, SYN_TY_LONG = 3 };

enum {
    SYN_NUM = 1, SYN_VAR, SYN_BIN, SYN_UN, SYN_CMP, SYN_LOGIC, SYN_CALL,
    SYN_RET, SYN_DECL, SYN_ASSIGN, SYN_IF, SYN_WHILE, SYN_SEQ
};

typedef struct {
    u32 kind, op, ty;
    i64 num;
    int a, b, c;
    char name[SEM_WORD];
} SynNode;

typedef struct {
    SynNode node[SYN_NODE_MAX];
    u32 count;
    u32 lang, rty, nparam, nlocal;
    int body;
    char fname[SEM_WORD];
    char pname[SYN_PARAM_MAX][SEM_WORD];
    u32 ptype[SYN_PARAM_MAX];
    char lname[SYN_LOCAL_MAX][SEM_WORD];
} SynProg;

int syn_prog_init(SynProg *p);
int syn_node(SynProg *p, u32 kind, u32 op, i64 num, int a, int b, const char *name, u32 ty);
int gv3_synth_emit(const SynProg *p, char *out, u32 cap);
int gv3_synth_emit_many(const SynProg *p, u32 nfn, char *out, u32 cap);
int gv3_synth_eval(const SynProg *p, const i64 *args, u32 nargs, i64 *out);
int gv3_synthesize(const char *spec, char *out, u32 cap);

#endif
