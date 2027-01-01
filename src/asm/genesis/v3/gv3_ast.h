/* Bounded C/C++/MASM AST, symbol, and type queries. Kernel32 only. */
#ifndef GV3_AST_H
#define GV3_AST_H
#include "gv3_sem.h"

enum { GV3_LANG_NONE = 0, GV3_LANG_C = 1, GV3_LANG_CPP = 2, GV3_LANG_MASM = 3 };

u32 gv3_ast_detect(const char *source);
u32 gv3_ast_graph_lang(const SemGraph *g);
int gv3_ast_parse(const char *source, SemGraph *g);
u32 gv3_ast_fn_count(const SemGraph *g);
int gv3_ast_fn_name(const SemGraph *g, u32 index, char *name, u32 cap);
int gv3_ast_fn_nparam(const SemGraph *g, u32 index, u32 *nparam);
int gv3_ast_fn_rtype(const SemGraph *g, u32 index, u32 *ty);
int gv3_ast_fn_param(const SemGraph *g, u32 index, u32 p, char *name, u32 cap, u32 *ty);
int gv3_ast_find_sym(const SemGraph *g, const char *name, u32 *kind, u32 *ty, int *node);
int gv3_ast_extract_named(const char *source, const char *name, char *out, u32 cap);

/* Typed expression graphs. Root is node[0] (value, variable, call, or operator). */
int gv3_ast_parse_expr(const char *source, SemGraph *g);
int gv3_ast_parse_expr_bind(const char *source, const char *const *names, const u32 *types, u32 nbind, SemGraph *g);
int gv3_ast_root_type(const SemGraph *g, u32 *ty);
int gv3_ast_node_type(const SemGraph *g, int id, u32 *ty);
int gv3_ast_is_expr_graph(const SemGraph *g);
#endif
