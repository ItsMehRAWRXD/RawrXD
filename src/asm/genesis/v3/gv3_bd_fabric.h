/* BigDaddyG2 Fabric integration adapter. Kernel32 C ABI.
   Storage-backed knowledge indexing, paging and residency over existing
   Fabric stores, page tables, leases and FabricSpace. Does not replace
   Fabric. Does not impose a knowledge-capacity ceiling: records and
   postings live on disk and grow by chaining stores. RAM stays bounded
   by a configurable memory budget enforced through Fabric residency.

   FabricStore keeps a fixed per-store page arena (128 x 4096). That is a
   Fabric residency bound, not a knowledge ceiling. Full CMake Fabric
   still links bcrypt because fabric_integrity.asm uses BCrypt SHA-256.
   This adapter hashes with FabricSHA256 from fabric_physical.asm, which
   is Kernel32-only.

   Isolated PASS is not Mind wiring, CMake wiring, or certification.
*/
#ifndef GV3_BD_FABRIC_H
#define GV3_BD_FABRIC_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gv3_bd_u64;
typedef unsigned int gv3_bd_u32;
typedef unsigned char gv3_bd_u8;

enum {
    GV3_BD_FAB_OK = 1,
    GV3_BD_FAB_UNKNOWN = 0,
    GV3_BD_FAB_INVALID = -1,
    GV3_BD_FAB_BUDGET = -2,
    GV3_BD_FAB_IO = -3,
    GV3_BD_FAB_CLOSED = -4,
    GV3_BD_FAB_MISSING = -5,
    GV3_BD_FAB_OOM = -6,
    GV3_BD_FAB_PINNED = -7
};

enum {
    GV3_BD_FAB_PAGE = 4096,
    GV3_BD_FAB_KEY = 96,
    GV3_BD_FAB_VAL = 512,
    GV3_BD_FAB_PATH = 260,
    GV3_BD_FAB_TOKEN = 32,
    GV3_BD_FAB_HIT = 32
};

typedef struct {
    gv3_bd_u64 budget_bytes;
    gv3_bd_u64 page_budget_bytes;
    gv3_bd_u64 lease_budget_bytes;
    gv3_bd_u64 view_budget_bytes;
    gv3_bd_u64 store_resident_bytes;
    gv3_bd_u64 peak_store_resident_bytes;
    gv3_bd_u64 adapter_bytes;
    gv3_bd_u64 peak_adapter_bytes;
    gv3_bd_u64 lease_used_hint;
    gv3_bd_u64 space_peak_view_bytes;
    gv3_bd_u64 record_count;
    gv3_bd_u64 store_count;
    gv3_bd_u64 posting_count;
    gv3_bd_u64 fabric_capacity;
    gv3_bd_u32 page_slots;
    gv3_bd_u32 open;
} Gv3BdFabricStats;

int gv3_bd_fabric_open(const wchar_t *dir, gv3_bd_u64 budget_bytes, gv3_bd_u64 store_bytes);
int gv3_bd_fabric_close(void);
int gv3_bd_fabric_set_budget(gv3_bd_u64 budget_bytes);
int gv3_bd_fabric_put(const char *key, const char *value, gv3_bd_u64 *id_out);
int gv3_bd_fabric_get(const char *key, char *out, gv3_bd_u32 cap);
int gv3_bd_fabric_read(gv3_bd_u64 id, char *key, gv3_bd_u32 kcap, char *val, gv3_bd_u32 vcap);
int gv3_bd_fabric_find(const char *query, gv3_bd_u64 *ids, gv3_bd_u32 cap, gv3_bd_u32 *n_out);
gv3_bd_u64 gv3_bd_fabric_count(void);
int gv3_bd_fabric_stats(Gv3BdFabricStats *out);
int gv3_bd_fabric_map_shard(const wchar_t *path, gv3_bd_u64 *logical_base, gv3_bd_u64 *size_out);
int gv3_bd_fabric_space_read(gv3_bd_u64 logical, void *dst, gv3_bd_u64 length);
int gv3_bd_fabric_open_lease_shard(const wchar_t *path, gv3_bd_u32 *slot_out);
int gv3_bd_fabric_lease_roundtrip(gv3_bd_u32 page_id, gv3_bd_u32 shard_slot,
                                  gv3_bd_u64 offset, gv3_bd_u32 length);
int gv3_bd_fabric_sha256_file(const wchar_t *path, gv3_bd_u8 out32[32]);
int gv3_bd_fabric_runtime_probe(void);

#endif
