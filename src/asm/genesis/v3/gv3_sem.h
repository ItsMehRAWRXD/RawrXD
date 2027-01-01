/* Universal semantic IR and frontier intelligence foundations. Kernel32 only. */
#ifndef GV3_SEM_H
#define GV3_SEM_H
#include "gv3.h"

#define SEM_TOK_MAX 160
#define SEM_WORD 48
#define SEM_NODE_MAX 192
#define SEM_TEXT 2048
#define SEM_ANS 256
#define SEM_TRACE 1536

enum {
    SEM_ENTITY, SEM_CONCEPT, SEM_VALUE, SEM_VARIABLE, SEM_EXPRESSION, SEM_RELATION,
    SEM_CONSTRAINT, SEM_CONDITION, SEM_QUANTIFIER, SEM_FUNCTION, SEM_PROCEDURE,
    SEM_HYPOTHESIS, SEM_EVIDENCE, SEM_GOAL, SEM_RESULT
};
enum {
    SEM_OP_NONE, SEM_OP_ADD, SEM_OP_SUB, SEM_OP_MUL, SEM_OP_DIV, SEM_OP_MOD,
    SEM_OP_PERCENT, SEM_OP_EQ, SEM_OP_LT, SEM_OP_GT, SEM_OP_NE, SEM_OP_LE,
    SEM_OP_GE, SEM_OP_AND, SEM_OP_OR, SEM_OP_NOT
};
enum { SEM_OK = 1, SEM_UNKNOWN = 0, SEM_INVALID = -1, SEM_CAPACITY = -2, SEM_CONFLICT = -3 };
/* Recorded in SemNode.unit. Layout of SemNode/SemGraph is unchanged. */
enum { SEM_TY_NONE = 0, SEM_TY_I64 = 1, SEM_TY_U32 = 2 };

typedef struct {
    char text[SEM_WORD];
    i64 num;
    u32 kind, flags;
} SemTok;

typedef struct {
    u32 kind, op, unit;
    i64 num, den;
    int a, b, c;
    char name[SEM_WORD];
} SemNode;

typedef struct {
    SemNode node[SEM_NODE_MAX];
    u32 count;
} SemGraph;

u32 sem_len(const char *s);
int sem_eq(const char *a, const char *b);
int sem_ieq(const char *a, const char *b);
int sem_starts(const char *s, const char *p);
void sem_copy(char *d, u32 cap, const char *s);
void sem_lower(char *d, u32 cap, const char *s);
int sem_word_num(const char *s, i64 *out);
int sem_parse_i64(const char *s, i64 *out);
int sem_parse_scaled(const char *s, i64 *out);
#define SEM_SCALE 1000000LL
void sem_i64(i64 v, char *out, u32 cap);
int gv3_semantic_result_check(const char *question, const char *answer);

int sem_tokenize(const char *text, SemTok *tok, u32 cap, u32 *n);
int sem_graph_init(SemGraph *g);
int sem_graph_add(SemGraph *g, u32 kind, u32 op, i64 num, i64 den, int a, int b, const char *name);
int sem_graph_eval(const SemGraph *g, int id, i64 *num, i64 *den);

int gv3_grammar_parse(const char *text, SemTok *tok, u32 cap, u32 *n);
int gv3_bind_quantities(const SemTok *tok, u32 n, SemGraph *g);
int gv3_compose_question(const char *text, i64 *answer, char *trace, u32 tcap);
int gv3_constraint_check(const char *instruction, const char *answer);
int gv3_induce_next(const i64 *seq, u32 n, i64 *next);
int gv3_transfer_analogy(const i64 *a, const i64 *b, u32 n);
int gv3_knowledge_ingest(const char *text);
int gv3_knowledge_ask(const char *question, char *answer, u32 cap);
int gv3_generate_answer(i64 value, const char *unit, char *out, u32 cap);
int gv3_ast_parse(const char *source, SemGraph *g);
int gv3_program_eval(const SemGraph *g, i64 arg, i64 *out);
int gv3_program_eval_n(const SemGraph *g, const i64 *args, u32 nargs, i64 *out);
int gv3_program_emit(const SemGraph *g, char *out, u32 cap);
int gv3_repo_index(const char *root);
int gv3_repo_find(const char *symbol, char *file, u32 cap, u32 *hits);
u32 gv3_repo_files(void);
u32 gv3_repo_symbols(void);
int gv3_synthesize(const char *spec, char *out, u32 cap);
int gv3_program_ask(const char *text, char *answer, u32 cap);
int gv3_program_ask_n(const char *source, const i64 *args, u32 nargs, i64 *out);
int gv3_vision_count(const char *grid, i64 *objects);
int gv3_verify_i64(i64 expected, i64 observed);
int gv3_eval_adapt(const char *raw, char *out, u32 cap);
int gv3_sem_solve(const char *text, char *answer, u32 acap, char *trace, u32 tcap);
int Gv3_SemAskW(const wchar_t *query);
#endif
