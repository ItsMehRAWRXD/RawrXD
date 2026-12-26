// RawrXD Fabric Core — Runtime Verification Test
// Tests FabricGetCapacity, FabricValidateRange, FabricOpenShard,
// FabricReadAt, FabricGetShardSize, FabricCloseShard,
// FabricShardTableInit, FabricShardTableOpen, FabricShardTableReadAt,
// FabricShardTableClose, FabricShardTableGetSize, FabricShardTableShutdown
//
// Build: cl.exe /EHsc /std:c++20 /I F:\rawrxd\src\fabric fabric_test.cpp
//        F:\rawrxd\build\Release\rawrxd_fabric.lib kernel32.lib

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <windows.h>

extern "C" {
    uint64_t FabricGetCapacity();
    int FabricValidateRange(uint64_t offset, uint64_t length);
    int FabricOpenShard(const wchar_t* path, void* handle_out, void* size_out);
    int FabricReadAt(uint64_t offset, void* dest, uint32_t length, uint64_t* bytes_read);
    int FabricCloseShard();
    int FabricGetShardSize(uint64_t* size_out);
    int FabricShardTableInit();
    int64_t FabricShardTableOpen(const wchar_t* path);
    int FabricShardTableReadAt(int64_t slot, uint64_t offset, void* dest, uint32_t length, uint64_t* bytes_read);
    int FabricShardTableClose(int64_t slot);
    int FabricShardTableGetSize(int64_t slot, uint64_t* size_out);
    int FabricShardTableShutdown();
    int FabricShardTableDumpSlot(int64_t slot, void* out_buf);
    extern void* g_shard_table_base;
    extern uint64_t g_shard_table_count;
}

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        printf("  PASS: %s\n", msg); \
        g_passed++; \
    } else { \
        printf("  FAIL: %s\n", msg); \
        g_failed++; \
    } \
} while (0)

int main() {
    printf("=== RawrXD Fabric Core Runtime Verification ===\n\n");

    // --- Test 1: FabricGetCapacity ---
    printf("Test 1: FabricGetCapacity\n");
    uint64_t cap = FabricGetCapacity();
    CHECK(cap == 3435973836800ULL, "Capacity equals 3,435,973,836,800 (3,200 GiB)");
    printf("  Capacity = %llu bytes\n", cap);

    // --- Test 2: FabricValidateRange ---
    printf("\nTest 2: FabricValidateRange\n");
    CHECK(FabricValidateRange(0, 100) == 1, "Range [0, 100) is valid");
    CHECK(FabricValidateRange(0, cap) == 1, "Range [0, capacity) is valid");
    CHECK(FabricValidateRange(cap, 0) == 1, "Zero-length range at capacity boundary is valid");
    CHECK(FabricValidateRange(cap + 1, 1) == 0, "Range beyond capacity is invalid");
    CHECK(FabricValidateRange(cap, 1) == 0, "Range starting at capacity with length 1 is invalid");
    CHECK(FabricValidateRange(100, cap - 100 + 1) == 0, "Range overflow beyond capacity is invalid");
    CHECK(FabricValidateRange(0, cap + 1) == 0, "Length exceeding capacity is invalid");

    // --- Test 3: FabricOpenShard / FabricReadAt / FabricCloseShard ---
    printf("\nTest 3: FabricOpenShard / FabricReadAt / FabricCloseShard\n");

    // Create a test shard file
    const wchar_t* test_path = L"fabric_test_shard.bin";
    {
        FILE* f = nullptr;
        _wfopen_s(&f, test_path, L"wb");
        if (f) {
            const char data[] = "RawrXD Fabric Test Data - 3200GiB Logical Memory";
            fwrite(data, 1, sizeof(data) - 1, f);
            fclose(f);
        }
    }

    void* handle_out = nullptr;
    uint64_t size_out = 0;
    int open_rc = FabricOpenShard(test_path, &handle_out, &size_out);
    CHECK(open_rc == 1, "FabricOpenShard returns success");
    if (open_rc == 1) {
        HANDLE h = (HANDLE)handle_out;
        CHECK(h != INVALID_HANDLE_VALUE, "Opened shard handle is valid");
        CHECK(size_out > 0, "Shard size is non-zero");
        printf("  Shard size = %llu bytes\n", size_out);

        // Test FabricGetShardSize
        uint64_t retrieved_size = 0;
        int size_rc = FabricGetShardSize(&retrieved_size);
        CHECK(size_rc == 1, "FabricGetShardSize returns success");
        CHECK(retrieved_size == size_out, "Retrieved size matches opened size");

        // Test FabricReadAt - read first 16 bytes
        char read_buf[64] = {0};
        uint64_t bytes_read = 0;
        int read_rc = FabricReadAt(0, read_buf, 16, &bytes_read);
        DWORD read_err = GetLastError();
        CHECK(read_rc == 1, "FabricReadAt returns success");
        if (read_rc != 1) {
            printf("  DEBUG: FabricReadAt failed, GetLastError = %lu\n", read_err);
        }
        CHECK(bytes_read == 16, "Read exactly 16 bytes");
        CHECK(memcmp(read_buf, "RawrXD Fabric ", 14) == 0, "Read data matches expected content");

        // Test FabricReadAt - read beyond file (should fail)
        char read_buf2[64] = {0};
        uint64_t bytes_read2 = 0;
        int read_rc2 = FabricReadAt(size_out, read_buf2, 1, &bytes_read2);
        CHECK(read_rc2 == 0, "Reading beyond shard size fails");

        // Test FabricReadAt - null buffer (should fail)
        uint64_t bytes_read3 = 0;
        int read_rc3 = FabricReadAt(0, nullptr, 16, &bytes_read3);
        CHECK(read_rc3 == 0, "Reading with null buffer fails");

        // Test FabricCloseShard
        int close_rc = FabricCloseShard();
        CHECK(close_rc == 1, "FabricCloseShard returns success");

        // Verify handle is closed
        uint64_t size_after_close = 0;
        int size_after_rc = FabricGetShardSize(&size_after_close);
        CHECK(size_after_rc == 0, "FabricGetShardSize returns failure after close");
    }

    // Clean up test file
    DeleteFileW(test_path);

    // --- Test 4: FabricValidateRange overflow safety ---
    printf("\nTest 4: Overflow safety\n");
    CHECK(FabricValidateRange(0xFFFFFFFFFFFFFFF0ULL, 0x20ULL) == 0, "Offset near u64 max is invalid");
    CHECK(FabricValidateRange(0, 0xFFFFFFFFFFFFFFFFULL) == 0, "Max length is invalid");

    // --- Test 5: FabricShardTable ---
    printf("\nTest 5: FabricShardTable\n");

    const wchar_t* shard_path = L"fabric_test_shard.bin";
    int init_rc = FabricShardTableInit();
    printf("  FabricShardTableInit returned %d\n", init_rc); fflush(stdout);
    printf("  after FabricShardTableInit\n"); fflush(stdout);
    CHECK(init_rc == 1, "FabricShardTableInit returns success");
    printf("  DBG base=%p count=%llu\n", g_shard_table_base,
           static_cast<unsigned long long>(g_shard_table_count)); fflush(stdout);
    if (g_shard_table_base) {
        uint64_t lock; uint32_t state;
        memcpy(&lock, g_shard_table_base, 8);
        memcpy(&state, (char*)g_shard_table_base + 0x18, 4);
        printf("  DBG lock=%016llx state=%u\n", (unsigned long long)lock, state); fflush(stdout);
    }
    printf("  about to call FabricShardTableOpen\n"); fflush(stdout);

    // Create test shard file before opening
    {
        FILE* f = nullptr;
        _wfopen_s(&f, shard_path, L"wb");
        if (f) {
            const char data[] = "RawrXD Fabric Test Data - 3200GiB Logical Memory";
            fwrite(data, 1, sizeof(data) - 1, f);
            fclose(f);
        }
    }

    int64_t slot = FabricShardTableOpen(shard_path);
    printf("  after FabricShardTableOpen, slot=%lld\n", slot); fflush(stdout);
    CHECK(slot >= 0, "FabricShardTableOpen returns valid slot index");
    CHECK(slot < 64, "Slot index is within table bounds");

    // Re-open through table now that file exists
    int64_t slot2 = FabricShardTableOpen(shard_path);
    printf("  after re-open, slot2=%lld\n", slot2); fflush(stdout);
    CHECK(slot2 >= 0, "Re-open returns valid slot index");

    if (slot2 >= 0) {
        unsigned char raw[64] = {};
        int dump_rc = FabricShardTableDumpSlot(slot2, raw);
        printf("  raw slot after open rc=%d\n", dump_rc);
        for (int i = 0; i < 64; i += 8) {
            uint64_t v = 0;
            memcpy(&v, raw + i, sizeof(v));
            printf("    +%02x: %016llx\n", i, static_cast<unsigned long long>(v));
        }
        uint64_t size = 0;
        int size_rc = FabricShardTableGetSize(slot2, &size);
        printf("  FabricShardTableGetSize rc=%d size=%llu\n", size_rc, size); fflush(stdout);
        CHECK(size_rc == 1, "FabricShardTableGetSize returns success");
        CHECK(size > 0, "Shard size is non-zero");
        printf("  Shard size = %llu bytes\n", size);

        char read_buf[64] = {0};
        uint64_t bytes_read = 0;
        int read_rc = FabricShardTableReadAt(slot2, 0, read_buf, 16, &bytes_read);
        printf("  FabricShardTableReadAt rc=%d bytes_read=%llu\n", read_rc, bytes_read); fflush(stdout);
        CHECK(read_rc == 1, "FabricShardTableReadAt returns success");
        CHECK(bytes_read == 16, "Read exactly 16 bytes");
        CHECK(memcmp(read_buf, "RawrXD Fabric ", 14) == 0, "Read data matches expected content");

        // Reading beyond shard size should fail
        char read_buf2[64] = {0};
        uint64_t bytes_read2 = 0;
        int read_rc2 = FabricShardTableReadAt(slot2, size, read_buf2, 1, &bytes_read2);
        CHECK(read_rc2 == 0, "Reading beyond shard size fails through table");

        // Invalid slot should fail
        int read_rc3 = FabricShardTableReadAt(100, 0, read_buf2, 1, &bytes_read2);
        CHECK(read_rc3 == 0, "Reading with invalid slot fails");

        // GetSize with invalid slot should fail
        int size_rc2 = FabricShardTableGetSize(100, &size);
        CHECK(size_rc2 == 0, "GetSize with invalid slot fails");

        // Close the slot
        int close_rc = FabricShardTableClose(slot2);
        printf("  after FabricShardTableClose, rc=%d\n", close_rc); fflush(stdout);
        CHECK(close_rc == 1, "FabricShardTableClose returns success");

        // GetSize after close should fail
        int size_rc3 = FabricShardTableGetSize(slot2, &size);
        CHECK(size_rc3 == 0, "GetSize after close fails");
    }

    // Close nonexistent slot should fail
    int close_bad = FabricShardTableClose(99);
    CHECK(close_bad == 0, "Close with invalid slot fails");

    int shutdown_rc = FabricShardTableShutdown();
    CHECK(shutdown_rc == 1, "FabricShardTableShutdown returns success");

    // Clean up test file
    DeleteFileW(shard_path);

    // --- Summary ---
    printf("\n=== Summary ===\n");
    printf("  Passed: %d\n", g_passed);
    printf("  Failed: %d\n", g_failed);

    if (g_failed > 0) {
        printf("\nRESULT: SOME TESTS FAILED\n");
        return 1;
    }
    printf("\nRESULT: ALL TESTS PASSED\n");
    return 0;
}
