#pragma once
#include <stdint.h>
#include <wchar.h>

// C ABI for fabric_core.asm, fabric_shard_table.asm and fabric_manifest.asm.
// ReadAt lengths are 64-bit: the assembly inspects the full register and
// rejects any length above 0xFFFFFFFF.
#ifdef __cplusplus
extern "C" {
#endif

uint64_t FabricGetCapacity(void);
int FabricValidateRange(uint64_t offset, uint64_t length);
int FabricOpenShard(const wchar_t* path, void* handle_out, void* size_out);
int FabricReadAt(uint64_t offset, void* dest, uint64_t length, uint64_t* bytes_read);
int FabricCloseShard(void);
int FabricGetShardSize(uint64_t* size_out);

int FabricShardTableInit(void);
int64_t FabricShardTableOpen(const wchar_t* path);
int FabricShardTableReadAt(int64_t slot, uint64_t offset, void* dest, uint64_t length,
                           uint64_t* bytes_read);
int FabricShardTableClose(int64_t slot);
int FabricShardTableGetSize(int64_t slot, uint64_t* size_out);
int FabricShardTableShutdown(void);
int FabricShardTableDumpSlot(int64_t slot, void* out_buf);

int FabricManifestValidate(void* manifest_base, uint64_t buffer_bytes);
int FabricManifestGetTensor(void* manifest_base, uint64_t desc_index, void* out_descriptor_64);

#ifdef __cplusplus
}
#endif
