/* BigDaddyG2 BD09: persistent knowledge records on existing RAMF.
   50 MiB is an efficiency target, not a storage ceiling. Kernel32 only.
   Isolated PASS is not Mind completion. */
#ifndef GV3_BD_RAMF_H
#define GV3_BD_RAMF_H
#include "gv3.h"

#define BD_RAMF_EFFICIENCY_TARGET (50ull << 20)
#define BD_RAMF_KEYMAX 48
#define BD_RAMF_PATHMAX 260
#define BD_RAMF_WHOMAX 47
#define BD_RAMF_PAYLOAD_MAX (1u << 20)
#define BD_RAMF_VOL_MAX 16
#define BD_RAMF_REC_MAX 4096

enum {
    BD_K_DOC = 1,
    BD_K_FACT = 2,
    BD_K_DIGEST = 3,
    BD_K_PRINCIPLE = 4,
    BD_K_MODEL = 5
};

typedef struct {
    char key[BD_RAMF_KEYMAX + 1];
    u32 kind;
    u32 payload_len;
    u64 ingested_bytes;
    u64 ramf_version;
    char source[BD_RAMF_PATHMAX];
    char source_sha[65];
    char actor[BD_RAMF_WHOMAX + 1];
    char provenance[BD_RAMF_WHOMAX + 1];
    char payload_sha[65];
} BdRamfMeta;

typedef struct {
    u64 ingested_bytes;
    u64 retained_bytes;
    u64 payload_bytes;
    u64 records;
    u64 ramf_head;
    u32 volumes;
    u32 over_efficiency_target;
} BdRamfStats;

int gv3_bd_ramf_open(const wchar_t *root, int *err);
void gv3_bd_ramf_close(void);
int gv3_bd_ramf_ingest_path(const char *path, const char *actor, const char *prov);
int gv3_bd_ramf_put(const char *key, u32 kind, const void *payload, u32 n,
                    const char *source, const char *source_sha, u64 ingested,
                    const char *actor, const char *prov);
int gv3_bd_ramf_get(const char *key, void *out, u32 cap, u32 *n, BdRamfMeta *meta);
int gv3_bd_ramf_reconstruct(char *out, u32 cap, u32 *nrec);
int gv3_bd_ramf_retain_principle(u32 gsr_id, const char *source, const char *actor, const char *prov);
int gv3_bd_ramf_restore_principle(const char *key, void *rule_out);
int gv3_bd_ramf_stats(BdRamfStats *st);
int gv3_bd_ramf_backup(void);
#endif
