/* GUURU universal reverse categorization. Content-first, not extension-first.
   Unknown content stays unresolved. Independent stores are not unified.
   Kernel32 only. */
#ifndef GV3_GUURU_H
#define GV3_GUURU_H
#include "gv3.h"

#define GUURU_NONE 0
#define GUURU_OK 1
#define GUURU_FAIL -1

int gv3_guuru_classify_path(const char *path, char *out, u32 cap);
int gv3_guuru_query(const char *q, char *out, u32 cap);
int gv3_guuru_supported_digest(const char *path);
int gv3_guuru_categories(const char *path, char *cats, u32 cap);
int gv3_guuru_infer_route(const char *cats, char *route, u32 cap);
int gv3_guuru_learned_route(const char *cats, char *route, u32 cap);
int gv3_guuru_learn_route(const char *cats, const char *route);
int gv3_guuru_queue_unresolved(const wchar_t *mind_root, const char *path, const char *cats);

#endif
