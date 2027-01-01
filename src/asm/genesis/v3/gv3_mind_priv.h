/* Authoritative Genesis mind state. One slot per live session. Kernel32 only. */
#ifndef GV3_MIND_PRIV_H
#define GV3_MIND_PRIV_H
#include "gv3.h"

#define MIND_WMAX 96
#define MIND_SRCW 128
#define MIND_FACTMAX 4096
#define MIND_RULEMAX 64
#define MIND_SESSMAX 16
#define MIND_DOCMAX 524288

typedef struct { char s[MIND_WMAX], r[MIND_WMAX], o[MIND_WMAX], src[MIND_SRCW]; u32 conf; } MindFact;
typedef struct { char a[MIND_WMAX], b[MIND_WMAX], c[MIND_WMAX]; } MindRule;

int mind_bind(const wchar_t *root);
int mind_select(const char *session);
int mind_save(void);
const char *mind_session(void);
const char *mind_focus(void);
const char *mind_role(void);
u32 mind_nfact(void);
MindFact *mind_fact(u32 i);
int mind_add(const char *s, const char *r, const char *o, const char *src, u32 conf);
u32 mind_drop_triple(const char *s, const char *r, const char *o);
u32 mind_est_bytes(void);
const char *mind_find(const char *s, const char *r);
MindFact *mind_have(const char *s, const char *r, const char *o);
u32 mind_gather(const char *s, const char *r, const char **hits, u32 cap);
u32 mind_nrules(void);
MindRule *mind_rule(u32 i);

/* Reusable intelligence primitives over the active session. */
u32 mind_overlap(const char *query, u32 *idx, u32 cap);
u32 mind_activate(const char *query, u32 *idx, u32 cap);
u32 mind_support(const char *goal, u32 *idx, u32 cap);
u32 mind_gaps(const char *subj, const char **rel, u32 cap);
const char *mind_chain(const char *s, const char *r, const char **via);
int mind_prove(const char *s, const char *r, const char *o, const char **via);
int mind_negates(const char *s, const char *r, const char *o);
void mind_reset_used(void);
int mind_chain_exhausted(void);
u32 mind_conflicts(u32 *a, u32 *b, u32 cap);
u32 mind_nhyp(void);
const char *mind_hyp_s(u32 i);
const char *mind_hyp_r(u32 i);
const char *mind_hyp_o(u32 i);
u32 mind_hyp_support(u32 i);
u32 mind_hyp_conf(u32 i);
int mind_inherit_from(const char *session, const char *filter);
u32 mind_delta_from(const char *session, char *out, u32 cap);
u32 mind_session_dump(const char *session, char *out, u32 cap);
u32 mind_expired(char *out, u32 cap);
u32 mind_sorted_facts(char *out, u32 cap);
int mind_best_cause(const char *obs, char *cause, u32 cap, u32 *support);
u32 mind_hypothesize(const char *obs, char *out, u32 cap);
u32 mind_literature(char *out, u32 cap);
int mind_generate(const char *brief, char *out, u32 cap);
u32 mind_think(void);
u32 mind_hops(void);
u32 mind_alts(void);
u32 mind_verifies(void);
u32 mind_effort(void);
u32 mind_alloc_alts(void);
u32 mind_alloc_hops(void);
const char *mind_think_name(void);

/* Experimental structural kernel. Isolated research primitive. */
u32 genesis_structure_bytes(void);
void genesis_structure_init(void *g);
int genesis_structure_learn(void *g, i64 x, i64 y, u32 effort);
int genesis_structure_observe(void *g, i64 x, i64 y);
void genesis_structure_discover(void *g, u32 effort);
int genesis_structure_predict(const void *g, i64 x, i64 *result);
int genesis_structure_verify(const void *g, i64 x, i64 expected);
int genesis_structure_reconstruct(const void *g, i64 first, i64 last, i64 *output, u32 capacity);
int genesis_structure_analogy(const i64 *a, const i64 *b, u32 n);
u32 genesis_structure_samples(const void *g);
u32 genesis_structure_nodes(const void *g);
u64 genesis_structure_error(const void *g);
u32 genesis_structure_cost(const void *g);
int genesis_structure_best(const void *g);
int genesis_structure_sort_obs(void *g);
int genesis_structure_next(const i64 *seq, u32 n, i64 *next, u32 *degree);
int genesis_structure_recur(const i64 *seq, u32 n, i64 *next);
#endif
