// RawrXD Fabric Physical Storage Acceptance Test

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>

extern "C" {
    // Core
    uint64_t FabricGetCapacity();
    int FabricValidateRange(uint64_t offset, uint64_t length);

    // Physical storage
    int FabricPhysicalInit();
    int FabricPhysicalCreate(const wchar_t* path, uint64_t size);
    int FabricPhysicalOpen(const wchar_t* path);
    int FabricPhysicalClose();
    int FabricPhysicalReadAt(uint64_t offset, void* buffer, uint64_t length, uint64_t* bytes_read);
    int FabricPhysicalWriteAt(uint64_t offset, const void* buffer, uint64_t length, uint64_t* bytes_written);

    // Pages
    uint64_t FabricPageAcquire(uint64_t page_id, uint64_t shard_slot, uint64_t shard_offset, uint64_t length);
    int FabricPageRelease(uint64_t page_id);
    int FabricPageEvict(uint64_t page_id);

    // Per-store handles
    void* FabricStoreCreate(const wchar_t* path, uint64_t size);
    void* FabricStoreOpen(const wchar_t* path);
    int FabricStoreClose(void* store);
    uint64_t FabricStoreQuerySize(void* store);
    int FabricStoreReadAt(void* store, uint64_t offset, void* buffer, uint64_t length, uint64_t* bytes_read);
    int FabricStoreWriteAt(void* store, uint64_t offset, const void* buffer, uint64_t length, uint64_t* bytes_written);
    void* FabricStorePageAcquire(void* store, uint64_t page_id);
    int FabricStorePageRelease(void* store, uint64_t page_id);
    int FabricStorePageEvict(void* store, uint64_t page_id);

    // Integrity and GPU backend modules
    int FabricPageTableInit(uint32_t page_count, uint64_t initial_cursor);
    int FabricPageTableShutdown();
    extern uint8_t* g_page_table_base;
    int FabricIntegrityInit();
    int FabricPageVerifySHA256(uint32_t page_id, const void* expected);
    int FabricIntegrityShutdown();
    int FabricGpuInit(uint32_t backend);
    uint64_t FabricGpuAllocate(uint64_t bytes);
    int FabricGpuFree(uint64_t handle);
    int FabricGpuUpload(uint64_t handle, const void* src, uint64_t bytes);
    int FabricGpuDownload(uint64_t handle, void* dst, uint64_t bytes);
    int FabricGpuResidencyQuery(uint64_t handle, uint64_t* resident);
    int FabricGpuShutdown();

    // Queries
    uint64_t FabricQueryResidency();
    uint64_t FabricQueryPhysicalSize();

    // Memory
    void* FabricMemoryCopy(void* dst, const void* src, uint64_t count);

    // SHA-256
    int FabricSHA256(const void* input, uint64_t length, void* output);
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

// FIPS 180-4 test vector: SHA-256 of "abc" (3 bytes)
static const uint8_t RFC4231_CASE1_INPUT[] = "abc";
static const uint8_t RFC4231_CASE1_DIGEST[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

// SHA-256 of 50 bytes of 'a'
static const uint8_t RFC4231_CASE2_INPUT[50] = {
    0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,
    0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,
    0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,
    0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,
    0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61,0x61
};
static const uint8_t RFC4231_CASE2_DIGEST[32] = {
    0x16, 0x0b, 0x4e, 0x43, 0x3e, 0x38, 0x4e, 0x05,
    0xe5, 0x37, 0xdc, 0x59, 0xb4, 0x67, 0xf7, 0xcb,
    0x24, 0x03, 0xf0, 0x21, 0x4d, 0xb1, 0x5c, 0x5d,
    0xb5, 0x88, 0x62, 0xa3, 0xf1, 0x15, 0x6d, 0x2e
};

// Padding-boundary vectors over the pattern byte[i] = (i * 7 + 3) & 0xff.
struct ShaVector {
    uint32_t length;
    uint8_t digest[32];
};
static const ShaVector SHA_BOUNDARY_VECTORS[] = {
    {55, {0xe7, 0x31, 0x3d, 0x33, 0x3c, 0x27, 0x2e, 0x63, 0x9f, 0x79, 0x09, 0x78, 0x28, 0x3f, 0x9e, 0xb3, 0x92, 0xe8, 0x43, 0xd0, 0xf2, 0x9b, 0x70, 0x16, 0x82, 0x8b, 0xb1, 0xda, 0xa4, 0xaa, 0xc7, 0x0b}},
    {56, {0x43, 0x24, 0xd6, 0x5f, 0x3c, 0x10, 0x35, 0x67, 0xf5, 0x58, 0x9c, 0x71, 0x0b, 0xc0, 0x8f, 0x85, 0x23, 0xf9, 0x29, 0xa9, 0x27, 0x2e, 0x3a, 0xf3, 0x6f, 0xc9, 0x68, 0xe5, 0x2a, 0xbc, 0x6c, 0x27}},
    {64, {0x39, 0xe3, 0xd7, 0xb6, 0xb5, 0xd0, 0x75, 0xd3, 0x7d, 0x05, 0x3a, 0xd8, 0x9b, 0x24, 0xb4, 0x1b, 0xef, 0x4f, 0x3c, 0x29, 0x76, 0x0c, 0x84, 0x44, 0x7c, 0xab, 0x3f, 0x3b, 0xe1, 0x88, 0x22, 0x41}},
    {4064, {0x93, 0xc1, 0x79, 0x09, 0xd9, 0xb1, 0x69, 0x7c, 0xb3, 0x5d, 0xd2, 0x30, 0xb8, 0x80, 0x5e, 0xf2, 0x25, 0x67, 0xf5, 0x22, 0xfa, 0xce, 0x2f, 0xb3, 0x96, 0xdd, 0x68, 0xd0, 0xb4, 0x07, 0xa8, 0xf2}},
};

int main() {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== RawrXD Fabric Physical Storage Acceptance Test ===\n\n");

    // ========================================================================
    // Test 1: Core capacity and range validation
    // ========================================================================
    printf("Test 1: Core capacity and range validation\n");
    uint64_t cap = FabricGetCapacity();
    printf("  Logical capacity: %llu bytes (3,200 GiB)\n",
           static_cast<unsigned long long>(cap));
    CHECK(cap == 3435973836800ULL, "Capacity equals 3,200 GiB");
    CHECK(FabricValidateRange(0, 256) == 1, "Range [0, 256) valid");
    CHECK(FabricValidateRange(0, cap) == 1, "Full capacity range valid");
    CHECK(FabricValidateRange(cap, 1) == 0, "Range beyond capacity invalid");

    // ========================================================================
    // Test 2: Physical storage create/open/close
    // ========================================================================
    printf("\nTest 2: Physical storage create/open/close\n");
    const wchar_t* phys_path = L"fabric_phys_test.bin";
    DeleteFileW(phys_path);

    int init_rc = FabricPhysicalInit();
    CHECK(init_rc == 1, "FabricPhysicalInit returns success");
    if (init_rc != 1) {
        return 1;
    }

    const uint64_t PHYS_SIZE = 4096;
    int create_rc = FabricPhysicalCreate(phys_path, PHYS_SIZE);
    CHECK(create_rc == 1, "FabricPhysicalCreate returns success");

    uint64_t phys_size = FabricQueryPhysicalSize();
    printf("  Physical storage size: %llu bytes\n",
           static_cast<unsigned long long>(phys_size));
    CHECK(phys_size == PHYS_SIZE, "Physical size matches requested size");

    // Re-open existing file
    int open_rc = FabricPhysicalOpen(phys_path);
    CHECK(open_rc == 1, "FabricPhysicalOpen returns success");
    CHECK(FabricQueryPhysicalSize() == PHYS_SIZE, "Opened storage reports its size");

    int close_rc = FabricPhysicalClose();
    CHECK(close_rc == 1, "FabricPhysicalClose returns success");

    // ========================================================================
    // Test 3: Physical read/write
    // ========================================================================
    printf("\nTest 3: Physical read/write\n");
    create_rc = FabricPhysicalCreate(phys_path, PHYS_SIZE);
    CHECK(create_rc == 1, "FabricPhysicalCreate (fresh) returns success");

    const uint32_t WRITE_SIZE = 256;
    uint8_t write_buf[WRITE_SIZE];
    for (uint32_t i = 0; i < WRITE_SIZE; ++i) {
        write_buf[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xffu);
    }

    uint64_t bytes_written = 0;
    int write_rc = FabricPhysicalWriteAt(0, write_buf, WRITE_SIZE, &bytes_written);
    CHECK(write_rc == 1, "FabricPhysicalWriteAt returns success");
    CHECK(bytes_written == WRITE_SIZE, "Bytes written matches requested");

    uint8_t read_buf[WRITE_SIZE] = {};
    uint64_t bytes_read = 0;
    int read_rc = FabricPhysicalReadAt(0, read_buf, WRITE_SIZE, &bytes_read);
    CHECK(read_rc == 1, "FabricPhysicalReadAt returns success");
    CHECK(bytes_read == WRITE_SIZE, "Bytes read matches requested");
    CHECK(memcmp(read_buf, write_buf, WRITE_SIZE) == 0, "Read data matches written data");

    // Read at offset
    uint8_t read_buf2[16] = {};
    bytes_read = 0;
    read_rc = FabricPhysicalReadAt(100, read_buf2, 16, &bytes_read);
    CHECK(read_rc == 1, "FabricPhysicalReadAt at offset returns success");
    CHECK(bytes_read == 16, "Read 16 bytes at offset");
    CHECK(read_buf2[0] == write_buf[100], "Offset read data matches");

    FabricPhysicalClose();

    // ========================================================================
    // Test 4: Page acquire / release / evict
    // ========================================================================
    printf("\nTest 4: Page acquire / release / evict\n");
    create_rc = FabricPhysicalCreate(phys_path, PHYS_SIZE);
    CHECK(create_rc == 1, "FabricPhysicalCreate returns success");

    // Write some data to physical storage first
    write_rc = FabricPhysicalWriteAt(0, write_buf, WRITE_SIZE, &bytes_written);
    CHECK(write_rc == 1, "Write test data to physical storage");

    // Acquire page 0 (maps to physical offset 0)
    uint64_t fabric_addr = FabricPageAcquire(0, 0, 0, WRITE_SIZE);
    CHECK(fabric_addr != 0, "FabricPageAcquire returns non-zero address");
    printf("  Fabric address: 0x%llx\n",
           static_cast<unsigned long long>(fabric_addr));

    if (fabric_addr == 0) {
        return 1;
    }

    // Verify page contents
    CHECK(memcmp((void*)fabric_addr, write_buf, WRITE_SIZE) == 0,
          "Page fabric memory matches physical storage data");
    CHECK(FabricPageEvict(0) == 0, "Pinned page cannot be evicted");
    static_cast<uint8_t*>((void*)fabric_addr)[0] ^= 0xff;
    write_buf[0] ^= 0xff;

    // Query residency
    uint64_t resident = FabricQueryResidency();
    printf("  Resident bytes: %llu\n",
           static_cast<unsigned long long>(resident));
    CHECK(resident == 4096, "Resident bytes equal page size (4096)");

    // Release page
    int release_rc = FabricPageRelease(0);
    CHECK(release_rc == 1, "FabricPageRelease returns success");

    // Evict page (writes back to physical storage)
    int evict_rc = FabricPageEvict(0);
    CHECK(evict_rc == 1, "FabricPageEvict returns success");

    resident = FabricQueryResidency();
    printf("  Resident bytes after eviction: %llu\n",
           static_cast<unsigned long long>(resident));
    CHECK(resident == 0, "Resident bytes zero after eviction");

    // Verify evicted data was written back
    uint8_t verify_buf[WRITE_SIZE] = {};
    bytes_read = 0;
    read_rc = FabricPhysicalReadAt(0, verify_buf, WRITE_SIZE, &bytes_read);
    CHECK(read_rc == 1, "Read back evicted data");
    CHECK(memcmp(verify_buf, write_buf, WRITE_SIZE) == 0,
          "Evicted data written back correctly");

    FabricPhysicalClose();

    // ========================================================================
    // Test 5: SHA-256 known-answer tests
    // ========================================================================
    printf("\nTest 5: SHA-256 known-answer tests\n");

    uint8_t digest1[32] = {};
    int sha_rc1 = FabricSHA256(RFC4231_CASE1_INPUT, 3, digest1);
    CHECK(sha_rc1 == 1, "FabricSHA256 returns success for case 1");
    CHECK(memcmp(digest1, RFC4231_CASE1_DIGEST, 32) == 0,
          "SHA-256('abc') matches FIPS 180-4 test vector");

    uint8_t digest2[32] = {};
    int sha_rc2 = FabricSHA256(RFC4231_CASE2_INPUT, 50, digest2);
    CHECK(sha_rc2 == 1, "FabricSHA256 returns success for case 2");
    CHECK(memcmp(digest2, RFC4231_CASE2_DIGEST, 32) == 0,
          "SHA-256(50x'a') matches known test vector");

    // SHA-256 of empty input
    uint8_t digest_empty[32] = {};
    int sha_rc_empty = FabricSHA256(nullptr, 0, digest_empty);
    CHECK(sha_rc_empty == 1, "FabricSHA256 with zero length returns success");
    // SHA-256 of empty string = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    static const uint8_t SHA256_EMPTY[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    CHECK(memcmp(digest_empty, SHA256_EMPTY, 32) == 0,
          "SHA-256('') matches known test vector");

    for (const ShaVector& v : SHA_BOUNDARY_VECTORS) {
        std::vector<uint8_t> input(v.length);
        for (uint32_t i = 0; i < v.length; ++i) {
            input[i] = static_cast<uint8_t>((i * 7u + 3u) & 0xffu);
        }
        uint8_t digest[32] = {};
        char label[64];
        snprintf(label, sizeof(label), "SHA-256 of %u-byte input matches", v.length);
        CHECK(FabricSHA256(input.data(), v.length, digest) == 1 &&
              memcmp(digest, v.digest, 32) == 0, label);
    }

    // ========================================================================
    // Test 6: Memory copy
    // ========================================================================
    printf("\nTest 6: Memory copy\n");
    uint8_t mc_src[64];
    uint8_t mc_dst[64];
    for (int i = 0; i < 64; ++i) mc_src[i] = static_cast<uint8_t>(i);
    void* mc_ret = FabricMemoryCopy(mc_dst, mc_src, 64);
    CHECK(mc_ret == mc_dst, "FabricMemoryCopy returns destination pointer");
    CHECK(memcmp(mc_dst, mc_src, 64) == 0, "FabricMemoryCopy copies data correctly");

    printf("\nTest 7: Independent stores\n");
    const wchar_t* path_a = L"fabric_store_a.bin";
    const wchar_t* path_b = L"fabric_store_b.bin";
    void* store_a = FabricStoreCreate(path_a, 8192);
    void* store_b = FabricStoreCreate(path_b, 8192);
    CHECK(store_a != nullptr && store_b != nullptr, "Two stores created");
    if (store_a && store_b) {
        auto* pa = static_cast<uint8_t*>(FabricStorePageAcquire(store_a, 1));
        auto* pb = static_cast<uint8_t*>(FabricStorePageAcquire(store_b, 1));
        CHECK(pa && pb && pa != pb, "Same page id maps to distinct memory");
        if (pa && pb) {
            pa[0] = 0xa1;
            pb[0] = 0xb2;
            CHECK(FabricStorePageRelease(store_a, 1) == 1 && FabricStorePageEvict(store_a, 1) == 1,
                  "Store A page written back");
            CHECK(FabricStorePageRelease(store_b, 1) == 1 && FabricStorePageEvict(store_b, 1) == 1,
                  "Store B page written back");
        }
        CHECK(FabricStorePageAcquire(store_a, 2) == nullptr, "Page past end of store rejected");
        uint8_t va = 0, vb = 0;
        uint64_t n = 0;
        CHECK(FabricStoreReadAt(store_a, 4096, &va, 1, &n) == 1 &&
              FabricStoreReadAt(store_b, 4096, &vb, 1, &n) == 1 && va == 0xa1 && vb == 0xb2,
              "Stores keep separate contents");
        va = 0x5a;
        CHECK(FabricStoreWriteAt(store_a, 0, &va, 1, &n) == 1 && n == 1, "Store write succeeds");
        CHECK(FabricStoreClose(store_a) == 1 && FabricStoreClose(store_b) == 1, "Stores closed");
        store_a = FabricStoreOpen(path_a);
        CHECK(store_a && FabricStoreQuerySize(store_a) == 8192, "Reopened store reports size");
        CHECK(FabricStoreClose(store_a) == 1, "Reopened store closed");
    }
    DeleteFileW(path_a);
    DeleteFileW(path_b);

    printf("\nTest 8: Integrity and GPU backend modules\n");
    CHECK(FabricPageTableInit(4, 0) == 0 && g_page_table_base != nullptr, "Page table initialized");
    CHECK(FabricIntegrityInit() == 0, "Integrity module initialized");
    if (g_page_table_base) {
        uint8_t abc[3] = {'a', 'b', 'c'};
        uint64_t addr = reinterpret_cast<uint64_t>(abc);
        uint32_t len = 3, state = 2;
        memcpy(g_page_table_base + 0x00, &addr, 8);
        memcpy(g_page_table_base + 0x14, &len, 4);
        memcpy(g_page_table_base + 0x18, &state, 4);
        CHECK(FabricPageVerifySHA256(0, RFC4231_CASE1_DIGEST) == 1, "BCrypt digest matches");
        CHECK(FabricPageVerifySHA256(0, SHA256_EMPTY) == 0, "BCrypt digest mismatch rejected");
    }
    CHECK(FabricIntegrityShutdown() == 0 && FabricPageTableShutdown() == 0, "Integrity shutdown");

    CHECK(FabricGpuInit(2) == 1 && FabricGpuInit(3) == 1, "device backends are refused");
    CHECK(FabricGpuInit(1) == 0, "host-memory backend initialized");
    uint64_t gpu = FabricGpuAllocate(64);
    CHECK(gpu != 0, "GPU allocation succeeds");
    uint8_t gpu_back[64] = {};
    uint64_t gpu_resident = 0;
    CHECK(FabricGpuUpload(gpu, mc_src, 64) == 1 && FabricGpuDownload(gpu, gpu_back, 64) == 1 &&
          memcmp(gpu_back, mc_src, 64) == 0, "GPU upload/download round trip");
    CHECK(FabricGpuResidencyQuery(gpu, &gpu_resident) == 1 && gpu_resident == 64, "GPU residency");
    CHECK(FabricGpuFree(gpu) == 1 && FabricGpuFree(gpu) == 0, "GPU free rejects double free");
    CHECK(FabricGpuShutdown() == 0, "GPU shutdown");

    // ========================================================================
    // Summary
    // ========================================================================
    printf("\n=== Summary ===\n");
    printf("  Passed: %d\n", g_passed);
    printf("  Failed: %d\n", g_failed);

    DeleteFileW(phys_path);

    if (g_failed > 0) {
        printf("\nRESULT: SOME TESTS FAILED\n");
        return 1;
    }
    printf("\nRESULT: ALL TESTS PASSED\n");
    return 0;
}
