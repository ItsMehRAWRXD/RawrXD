#pragma once
#include <stdint.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FabricSpaceLease {
    uint64_t id;
    uint64_t generation;
} FabricSpaceLease;

typedef struct FabricSpaceStatsBlock {
    uint64_t capacity;
    uint64_t view_budget;
    uint64_t shards;
    uint64_t mapped_bytes;
    uint64_t view_bytes;
    uint64_t peak_view_bytes;
    uint64_t views;
    uint64_t pins;
    uint64_t acquires;
    uint64_t hits;
    uint64_t evictions;
    uint64_t read_bytes;
} FabricSpaceStatsBlock;

int FabricLeaseInit(uint64_t budget_bytes);
int FabricLeaseShutdown(void);
void* FabricLeaseAcquireEx(uint32_t page_id, uint32_t shard_slot, uint64_t shard_offset,
                           uint32_t length, uint64_t* generation);
int FabricLeaseRelease(uint32_t page_id, uint64_t generation);
int FabricLeaseEvict(uint32_t page_id, uint64_t generation);
int FabricLeaseQuery(uint32_t page_id, uint64_t* generation);

int FabricSpaceInit(uint64_t view_budget_bytes);
int64_t FabricSpaceMapShard(const wchar_t* path);
int FabricSpaceShardInfo(uint64_t shard, uint64_t* logical_base, uint64_t* size);
const void* FabricSpaceResolve(uint64_t logical, uint64_t length);
const void* FabricSpaceAcquire(uint64_t logical, uint64_t length, FabricSpaceLease* lease);
int FabricSpaceRelease(uint64_t lease_id, uint64_t generation);
int FabricSpaceRead(uint64_t logical, void* dst, uint64_t length);
uint64_t FabricSpaceTrim(void);
int FabricSpaceStats(FabricSpaceStatsBlock* stats);
uint64_t FabricSpaceWholeShardViews(void);
uint64_t FabricSpaceRejects(void);
int FabricSpaceForbidResolve(void);
int FabricSpaceDestroy(void);

#ifdef __cplusplus
}
#endif
