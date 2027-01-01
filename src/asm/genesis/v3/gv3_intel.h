/* Digest, compress, retrieve, undigest, run and learn lifecycle. Kernel32 only. */
#ifndef GV3_INTEL_H
#define GV3_INTEL_H
#include "gv3.h"

#define INTEL_BUDGET 52428800ull

int gv3_intel_bind(const wchar_t *root);
u64 gv3_intel_bytes(void);
u64 gv3_intel_physical_bytes(void);
u64 gv3_intel_backup_bytes(void);
int gv3_intel_room(u64 extra);
u32 gv3_intel_records(void);
int gv3_intel_append(const char *text, u32 n);
char *gv3_intel_load(u32 *n);
void gv3_intel_note_us(u64 us);
u64 gv3_intel_last_us(void);

int gv3_digest_one(const wchar_t *mind_root, const char *path, char *out, u32 cap);
int gv3_digest_inventory(const wchar_t *mind_root, const char *root, char *out, u32 cap);
int gv3_digest_scrape(const wchar_t *mind_root, const char *root, char *out, u32 cap);
int gv3_digest_reevaluate(const wchar_t *mind_root, char *out, u32 cap);
int gv3_digest_1111x(const wchar_t *mind_root, const char *args, char *out, u32 cap);
void gv3_digest_1111x_load(const wchar_t *mind_root);
u32 gv3_digest_1111x_demonstrated(void);

u32 gv3_compress_store(char *out, u32 cap);
int gv3_undigest(const char *query, char *out, u32 cap);
int gv3_retrieve(const char *query, char *out, u32 cap);
int gv3_retrieve_ask(const char *query, char *answer, u32 acap, char *why, u32 wcap);
int gv3_run(const char *request, char *answer, u32 acap, char *why, u32 wcap);
int gv3_reconstruct(const char *query, char *out, u32 cap);
int gv3_instantiate(const char *query, char *bound, u32 cap);
int gv3_anagenesis_verify(const char *question, const char *answer);
int gv3_anagenesis_eval(const char *query, i64 *value);
int gv3_generalize(const char *question, char *answer, u32 acap, char *why, u32 wcap);
int gv3_consolidate(const char *question, const char *answer, char *why, u32 cap);
u32 gv3_account(char *out, u32 cap);
u64 gv3_anagenesis_us(void);
int gv3_learn_retain(const char *spec, char *why, u32 cap);
#endif
