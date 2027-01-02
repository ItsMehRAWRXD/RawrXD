/* Independent transformation synthesis, counterexample-driven refinement,
   multi-file C semantic reasoning and verified multi-function code generation.
   Kernel32 only, zero CRT.
   Grammar search is bounded expression synthesis, not unrestricted G19 invention.
   Expected holdout behavior always comes from an independent specification oracle
   or caller-supplied examples, never from the candidate's own outputs. */
#ifndef GV3_XFORM_H
#define GV3_XFORM_H
#include "gv3.h"

enum {
    GV3_XF_OK = 0,
    GV3_XF_ARGS = 1,
    GV3_XF_UNVERIFIED = 2,
    GV3_XF_AMBIGUOUS = 3,
    GV3_XF_TOOLCHAIN = 4,
    GV3_XF_OOM = 5
};

/* Persistent transformation knowledge store under <mind_root> (bounded budget). */
int gv3_xform_bind(const wchar_t *mind_root);

/* Independent AST synthesis from NL description and/or I/O examples.
   args forms:
     <natural language description>
     spec <arith_expr_in_x> [io <x> <y> ...]
     io <x1> <y1> io <x2> <y2> ...
   Expected outputs for holdouts come from spec oracle or explicit io pairs. */
int gv3_xform_run(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap);

/* Counterexample-driven mechanism refinement against an independent specification oracle. */
int gv3_xform_refine(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap);

/* Multi-file C semantic reasoning and link-level verification. */
int gv3_xform_multifile(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap);

/* Verified multi-function multiline code generation (fn name spec expr ; fn name2 ...). */
int gv3_xform_multiline(const wchar_t *mind_root, const char *args, char *out, u32 cap, char *why, u32 wcap);

/* Recall previously verified retained transformations from <mind_root>. */
int gv3_xform_recall(const wchar_t *mind_root, const char *query, char *out, u32 cap, char *why, u32 wcap);

/* Unified Mind command entry point. */
int gv3_xform_cmd(const wchar_t *mind_root, const char *head, const char *args,
                  char *out, u32 cap, int *accepted, char *why, u32 why_cap);

#endif
