/* BigDaddyG2 content hashes, duplicate detection, and change tracking.
   Kernel32 only, no CRT. Reuses gv3_sha.c. Does not replace SHA or RAMF.
*/
#ifndef GV3_BD_DEDUP_H
#define GV3_BD_DEDUP_H
#include "gv3.h"

enum {
    GV3_BD_OK = 0,
    GV3_BD_ARGS = 1,
    GV3_BD_IO = 2,
    GV3_BD_CAPACITY = 7,
    GV3_BD_FAIL = 9
};

enum {
    GV3_BD_MAX_FILES = 64,
    GV3_BD_PATH_CCH = 260,
    GV3_BD_HASH_LEN = 32
};

enum {
    GV3_BD_CHG_UNCHANGED = 0,
    GV3_BD_CHG_ADDED = 1,
    GV3_BD_CHG_REMOVED = 2,
    GV3_BD_CHG_CONTENT = 3,
    GV3_BD_CHG_META = 4
};

typedef struct {
    wchar_t path[GV3_BD_PATH_CCH];
    u8 hash[32];
    u64 size;
    u64 mtime;
} Gv3BdFile;

typedef struct {
    u32 n;
    Gv3BdFile files[GV3_BD_MAX_FILES];
} Gv3BdIndex;

typedef struct {
    u32 canonical;
    u32 count;
    u32 member[GV3_BD_MAX_FILES];
} Gv3BdGroup;

typedef struct {
    u32 kind;
    u32 prev_i;
    u32 cur_i;
    wchar_t path[GV3_BD_PATH_CCH];
    u8 old_hash[32];
    u8 new_hash[32];
    u64 old_size;
    u64 new_size;
    u64 old_mtime;
    u64 new_mtime;
} Gv3BdChange;

void gv3_bd_index_clear(Gv3BdIndex *ix);
int gv3_bd_hash_bytes(const void *data, u64 n, u8 out[32]);
int gv3_bd_hash_file(const wchar_t *path, u8 out[32], u64 *size, u64 *mtime);
int gv3_bd_index_add(Gv3BdIndex *ix, const wchar_t *path);
int gv3_bd_index_dir(Gv3BdIndex *ix, const wchar_t *dir);
int gv3_bd_same_hash(const u8 a[32], const u8 b[32]);
void gv3_bd_hash_hex(const u8 in[32], char out[65]);
int gv3_bd_files_equal(const wchar_t *a, const wchar_t *b, int *equal);
int gv3_bd_find_dups(const Gv3BdIndex *ix, Gv3BdGroup *groups, u32 cap, u32 *ngroups, u32 *ndup_files);
int gv3_bd_dedup(Gv3BdIndex *ix, u32 *removed);
int gv3_bd_track(const Gv3BdIndex *prev, const Gv3BdIndex *cur, Gv3BdChange *out, u32 cap, u32 *n);

#endif
