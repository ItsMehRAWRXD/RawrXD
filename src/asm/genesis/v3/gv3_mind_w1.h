/* Wave 1 Mind commands: independent scoring, live conversation, SVG,
   Dungeon Master, and predictive world rendering. Kernel32 only. */
#ifndef GV3_MIND_W1_H
#define GV3_MIND_W1_H
#include "gv3.h"

typedef int (*Gv3MindW1AnswerFn)(const char *question, char *out, u32 cap);

void gv3_mind_w1_set_answer(Gv3MindW1AnswerFn fn);
int gv3_mind_w1_known(const char *head);
int gv3_mind_w1(const wchar_t *root, const char *head, const char *args,
                char *out, u32 cap, int *accepted, char *why, u32 why_cap);

#endif
