/* Persistent verified-skill, composition and mechanism store. Kernel32 only.
   Independently verified records reload in a later process. The same
   capability is credited once. Knowledge target is 52428800 bytes. */
#ifndef GV3_SKILL_MEMORY_H
#define GV3_SKILL_MEMORY_H
#include "gv3.h"

#define GV3_SKILL_KNOW_BYTES 52428800ull

enum {
    GV3_SKILL_CORRECTION = 1,
    GV3_SKILL_COMPOSITION = 2,
    GV3_SKILL_MECHANISM = 3
};

int gv3_correct_bind(const wchar_t *root);
int gv3_skill_memory_retain(const char *rule, const char *prov, char *why, u32 cap);
int gv3_skill_memory_has(const char *rule);
u32 gv3_skill_memory_list(char *out, u32 cap);
u32 gv3_correct_retained(void);

int gv3_skill_memory_retain_verified(u32 kind, const char *key, const char *spec,
    const char *prov, int verified, char *why, u32 cap);
int gv3_skill_memory_has_kind(u32 kind, const char *key);
int gv3_skill_memory_lookup(u32 kind, const char *key, char *spec, u32 scap, char *prov, u32 pcap);
u32 gv3_skill_memory_list_kind(u32 kind, char *out, u32 cap);
u32 gv3_skill_memory_credit(void);
u64 gv3_skill_memory_bytes(void);
u64 gv3_skill_memory_capacity(void);
int gv3_skill_memory_reload(void);
#endif
