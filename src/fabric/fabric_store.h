#pragma once

#include <cstdint>

// C ABI for the per-store entry points in fabric_physical.asm.
extern "C" {
    void*         FabricStoreCreate(const wchar_t* path, std::uint64_t capacity_bytes);
    void*         FabricStoreOpen(const wchar_t* path);
    std::uint64_t FabricStoreClose(void* store);
    std::uint64_t FabricStoreQuerySize(void* store);
    std::uint64_t FabricStoreQueryResidency(void* store);
    std::uint64_t FabricStoreReadAt(void* store, std::uint64_t offset, void* buffer,
                                    std::uint64_t length, std::uint64_t* bytes_read);
    std::uint64_t FabricStoreWriteAt(void* store, std::uint64_t offset, const void* buffer,
                                     std::uint64_t length, std::uint64_t* bytes_written);
    void*         FabricStorePageAcquire(void* store, std::uint64_t page_id);
    std::uint64_t FabricStorePageRelease(void* store, std::uint64_t page_id);
    std::uint64_t FabricStorePageEvict(void* store, std::uint64_t page_id);
    void          FabricSHA256(const void* input, std::uint64_t len, void* output_32B);
}
