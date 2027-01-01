/* Generalized categorical and propositional deduction for Genesis.
   Learns is-a, all, some, no, and if-then from study sentences, answers
   previously unseen queries, fail-closes on unknown, and persists a sidecar.
   After a conclusion is produced, an independent checker validates that each
   proof step follows from retained premises and rules. Reverse queries
   reconstruct sufficient premises and report ambiguity or insufficiency.
   Kernel32 only. No CRT. */
#ifndef GV3_LOGIC_H
#define GV3_LOGIC_H
#include "gv3.h"

void gv3_logic_reset(void);
int gv3_logic_learn_sentence(const char *sent);
u32 gv3_logic_learn_text(const char *text);
int gv3_logic_query(const char *q, char *out, u32 cap);
int gv3_logic_save(const wchar_t *path);
int gv3_logic_load(const wchar_t *path);
int gv3_logic_bind_mind(const wchar_t *root);
int gv3_logic_save_mind(void);
int gv3_logic_load_mind(void);

int Gv3_LogicLearnW(const wchar_t *path);
int Gv3_LogicLearnSourceW(const wchar_t *path);
int Gv3_LogicSaveW(const wchar_t *ramf);
int Gv3_LogicLoadW(const wchar_t *ramf);
int Gv3_LogicAskW(const wchar_t *query);

#endif
