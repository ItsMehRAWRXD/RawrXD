/* Product weighted-route planning for Genesis.
   Learns directed transition costs, persists them beside graph RAMF,
   answers cheapest-cost queries by Dijkstra, certifies optimality with an
   independent Bellman-Ford pass, and reconstructs reverse origins or
   prerequisite hops from the learned graph. Kernel32 only. No CRT. */
#ifndef GV3_PLAN_H
#define GV3_PLAN_H
#include "gv3.h"

int gv3_plan_learn_sentence(const char *sent);
u32 gv3_plan_learn_text(const char *text);
int gv3_plan_query(const char *q, char *out, u32 cap);
int gv3_plan_bind_mind(const wchar_t *root);
int gv3_plan_save_mind(void);
int gv3_plan_load_mind(void);
u32 gv3_plan_weight_q16(const char *src, u32 sn, const char *dst, u32 dn);
void gv3_plan_hydrate_edge(const char *src, u32 sn, const char *dst, u32 dn, u32 weight_q16, u32 flags);
u32 gv3_plan_edge_count(void);

int Gv3_PlanLearnW(const wchar_t *path);
int Gv3_PlanLearnSourceW(const wchar_t *path);
int Gv3_PlanSaveW(const wchar_t *ramf);
int Gv3_PlanLoadW(const wchar_t *ramf);
int Gv3_PlanAskW(const wchar_t *query);

#endif
