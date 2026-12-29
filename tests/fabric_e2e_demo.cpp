// RawrXD Fabric End-to-End Demonstration
//
// Demonstrates a small, real tensor flowing through the complete chain:
//   manifest validation -> shard open/read -> page acquire -> residency
//   -> SHA-256 integrity -> GPU upload/download -> inference readback
//
// All measurements are independent: physical storage (file bytes), memory
// residency (page table + GPU allocation), and inference access (readback
// byte-for-byte match against the source tensor).
//
// Build:
//   cl /EHsc /std:c++20 /W4 /I src\fabric tests\fabric_e2e_demo.cpp
//     build_fabric\rawrxd_fabric.lib bcrypt.lib kernel32.lib user32.lib
//     advapi32.lib legacy_stdio_definitions.lib /link /OUT:fabric_e2e_demo.exe

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>
#include <bcrypt.h>

extern "C" {
    // Capacity / range
    uint64_t FabricGetCapacity();
    int FabricValidateRange(uint64_t offset, uint64_t length);

    // Shard table
    int FabricShardTableInit();
    int64_t FabricShardTableOpen(const wchar_t* path);
    int FabricShardTableReadAt(int64_t slot, uint64_t offset, void* dest, uint32_t length, uint64_t* bytes_read);
    int FabricShardTableClose(int64_t slot);
    int FabricShardTableGetSize(int64_t slot, uint64_t* size_out);
    int FabricShardTableShutdown();

    // Manifest
    int FabricManifestValidate(void* manifest_base, uint64_t buffer_bytes);
    int FabricManifestGetTensor(void* manifest_base, uint32_t desc_index, void* out_descriptor_64);

    // Paging
    int FabricPageTableInit(uint32_t page_count, uint64_t initial_cursor);
    uint64_t FabricPageAcquire(uint32_t page_id, uint32_t shard_slot, uint64_t shard_offset, uint32_t length);
    int FabricPageRelease(uint32_t page_id);
    int FabricPageEvict(uint32_t page_id);
    int FabricPageTableShutdown();

    // Integrity
    int FabricIntegrityInit();
    int FabricPageVerifySHA256(uint32_t page_id, const void* expected_digest_32);
    int FabricIntegrityShutdown();

    // GPU
    int FabricGpuInit(uint32_t backend_id);
    uint64_t FabricGpuAllocate(uint64_t bytes);
    int FabricGpuUpload(uint64_t handle, const void* src, uint32_t bytes);
    int FabricGpuDownload(uint64_t handle, void* dst, uint32_t bytes);
    int FabricGpuResidencyQuery(uint64_t handle, uint64_t* bytes_resident);
    int FabricGpuFree(uint64_t handle);
    int FabricGpuShutdown();
}

// Manifest constants (must match fabric_manifest.asm)
static const uint64_t MF_MAGIC = 0x5241574641423031ULL; // "RAWFAB01" LE
static const uint32_t MF_VERSION = 1;
static const uint32_t MF_HEADER_SIZE = 64;
static const uint32_t MF_RECORD_SIZE = 64;
static const uint32_t MF_MAX_TENSORS = 1000000;
static const uint64_t FABRIC_CAPACITY = 0x0000032000000000ULL; // 3,200 GiB

// Manifest header offsets
static const uint32_t MFH_MAGIC = 0;
static const uint32_t MFH_VERSION = 8;
static const uint32_t MFH_HEADER_SIZE = 12;
static const uint32_t MFH_RECORD_SIZE = 16;
static const uint32_t MFH_TENSOR_COUNT = 20;
static const uint32_t MFH_CAPACITY = 24;
static const uint32_t MFH_RECORDS_OFFSET = 32;
static const uint32_t MFH_MANIFEST_BYTES = 40;

// Tensor descriptor offsets
static const uint32_t MFT_ID = 0;
static const uint32_t MFT_LOGICAL_OFFSET = 8;
static const uint32_t MFT_LENGTH = 16;
static const uint32_t MFT_SHARD_ID = 24;
static const uint32_t MFT_DTYPE = 28;
static const uint32_t MFT_SHARD_OFFSET = 32;
static const uint32_t MFT_FLAGS = 40;
static const uint32_t MFT_HASH_OFFSET = 48;
static const uint32_t MFT_HASH_LENGTH = 56;

// GPU backend
static const uint32_t GPU_BACKEND_CPU = 1;

// Tensor size (small enough for a clean demo, large enough to be meaningful)
static const uint32_t TENSOR_SIZE = 256;
static const uint32_t PAGE_ID = 0;
static const uint32_t SHARD_SLOT = 0;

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

// Compute SHA-256 of a buffer using Windows BCrypt
static bool compute_sha256(const uint8_t* data, uint32_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS status;
    DWORD hashLen = 0;
    bool ok = false;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != 0) goto done;

    status = BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)&hashLen, sizeof(DWORD), nullptr, 0);
    if (status != 0 || hashLen != 32) goto done;

    status = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    if (status != 0) goto done;

    status = BCryptHashData(hHash, (PBYTE)data, len, 0);
    if (status != 0) goto done;

    status = BCryptFinishHash(hHash, out, 32, 0);
    if (status != 0) goto done;

    ok = true;

done:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

int main() {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== RawrXD Fabric End-to-End Demonstration ===\n\n");

    // ========================================================================
    // Step 1: Create a small real tensor file (physical backing)
    // ========================================================================
    printf("Step 1: Create physical tensor shard\n");
    const wchar_t* shard_path = L"fabric_e2e_tensor.bin";
    std::vector<uint8_t> tensor_data(TENSOR_SIZE);
    for (uint32_t i = 0; i < TENSOR_SIZE; ++i) {
        tensor_data[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xffu);
    }

    FILE* f = nullptr;
    _wfopen_s(&f, shard_path, L"wb");
    CHECK(f != nullptr, "Tensor file created for write");
    if (f) {
        size_t wrote = fwrite(tensor_data.data(), 1, tensor_data.size(), f);
        fclose(f);
        CHECK(wrote == tensor_data.size(), "Tensor data written to disk");
    }

    // Measure physical storage
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    GetFileAttributesExW(shard_path, GetFileExInfoStandard, &fad);
    uint64_t physical_size = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    printf("  Physical storage: %llu bytes (file size)\n",
           static_cast<unsigned long long>(physical_size));
    CHECK(physical_size == TENSOR_SIZE, "Physical file size matches tensor size");

    // Compute expected SHA-256 for integrity verification
    uint8_t expected_digest[32] = {};
    CHECK(compute_sha256(tensor_data.data(), TENSOR_SIZE, expected_digest),
          "SHA-256 computed for source tensor");

    // ========================================================================
    // Step 2: Fabric capacity and range validation (logical addressing)
    // ========================================================================
    printf("\nStep 2: Logical capacity and range validation\n");
    uint64_t cap = FabricGetCapacity();
    printf("  Logical capacity: %llu bytes (3,200 GiB)\n",
           static_cast<unsigned long long>(cap));
    CHECK(cap == 3435973836800ULL, "Capacity equals 3,200 GiB");
    CHECK(FabricValidateRange(0, TENSOR_SIZE) == 1,
          "Tensor range [0, 256) is valid within logical capacity");
    CHECK(FabricValidateRange(0, cap) == 1, "Full logical capacity range is valid");

    // ========================================================================
    // Step 3: Manifest construction and validation
    // ========================================================================
    printf("\nStep 3: Manifest construction and validation\n");
    // Manifest: 64-byte header + 64-byte tensor descriptor = 128 bytes
    std::vector<uint8_t> manifest(MF_HEADER_SIZE + MF_RECORD_SIZE, 0);

    // Header
    *(uint64_t*)(manifest.data() + MFH_MAGIC) = MF_MAGIC;
    *(uint32_t*)(manifest.data() + MFH_VERSION) = MF_VERSION;
    *(uint32_t*)(manifest.data() + MFH_HEADER_SIZE) = MF_HEADER_SIZE;
    *(uint32_t*)(manifest.data() + MFH_RECORD_SIZE) = MF_RECORD_SIZE;
    *(uint32_t*)(manifest.data() + MFH_TENSOR_COUNT) = 1;
    *(uint64_t*)(manifest.data() + MFH_CAPACITY) = FABRIC_CAPACITY;
    *(uint64_t*)(manifest.data() + MFH_RECORDS_OFFSET) = MF_HEADER_SIZE;
    *(uint64_t*)(manifest.data() + MFH_MANIFEST_BYTES) = MF_HEADER_SIZE + MF_RECORD_SIZE;

    // Tensor descriptor (index 0)
    // Tensor ID = 1, logical_offset = 0, length = 256, shard_id = 0,
    // dtype = 1 (float32), shard_offset = 0, hash at offset 96, length 32
    *(uint64_t*)(manifest.data() + MF_HEADER_SIZE + MFT_ID) = 1;
    *(uint64_t*)(manifest.data() + MF_HEADER_SIZE + MFT_LOGICAL_OFFSET) = 0;
    *(uint64_t*)(manifest.data() + MF_HEADER_SIZE + MFT_LENGTH) = TENSOR_SIZE;
    *(uint64_t*)(manifest.data() + MF_HEADER_SIZE + MFT_SHARD_ID) = 0;
    *(uint32_t*)(manifest.data() + MF_HEADER_SIZE + MFT_DTYPE) = 1;
    *(uint64_t*)(manifest.data() + MF_HEADER_SIZE + MFT_SHARD_OFFSET) = 0;
    *(uint32_t*)(manifest.data() + MF_HEADER_SIZE + MFT_FLAGS) = 0;
    *(uint64_t*)(manifest.data() + MF_HEADER_SIZE + MFT_HASH_OFFSET) = MF_HEADER_SIZE + MF_RECORD_SIZE; // hash appended after descriptor
    *(uint32_t*)(manifest.data() + MF_HEADER_SIZE + MFT_HASH_LENGTH) = 32;

    // Append SHA-256 digest after the descriptor (at manifest offset 128)
    manifest.resize(MF_HEADER_SIZE + MF_RECORD_SIZE + 32);
    memcpy(manifest.data() + MF_HEADER_SIZE + MF_RECORD_SIZE, expected_digest, 32);

    int manifest_rc = FabricManifestValidate(manifest.data(), manifest.size());
    CHECK(manifest_rc == 1, "Manifest validates successfully");

    // Get tensor descriptor
    uint8_t descriptor[64] = {};
    int get_rc = FabricManifestGetTensor(manifest.data(), 0, descriptor);
    CHECK(get_rc == 1, "FabricManifestGetTensor returns descriptor");
    if (get_rc == 1) {
        uint64_t desc_id = *(uint64_t*)(descriptor + MFT_ID);
        uint64_t desc_len = *(uint64_t*)(descriptor + MFT_LENGTH);
        uint64_t desc_offset = *(uint64_t*)(descriptor + MFT_LOGICAL_OFFSET);
        printf("  Tensor: id=%llu logical_offset=%llu length=%llu\n",
               static_cast<unsigned long long>(desc_id),
               static_cast<unsigned long long>(desc_offset),
               static_cast<unsigned long long>(desc_len));
        CHECK(desc_id == 1, "Tensor ID matches");
        CHECK(desc_len == TENSOR_SIZE, "Tensor length matches");
        CHECK(desc_offset == 0, "Tensor logical offset matches");
    }

    // ========================================================================
    // Step 4: Shard table open and physical read
    // ========================================================================
    printf("\nStep 4: Shard table open and physical read\n");
    int init_rc = FabricShardTableInit();
    CHECK(init_rc == 1, "FabricShardTableInit returns success");

    int64_t slot = FabricShardTableOpen(shard_path);
    CHECK(slot >= 0, "FabricShardTableOpen returns valid slot index");
    CHECK(slot < 64, "Slot index within table bounds");

    uint64_t shard_size = 0;
    int size_rc = FabricShardTableGetSize(slot, &shard_size);
    CHECK(size_rc == 1, "FabricShardTableGetSize returns success");
    CHECK(shard_size == TENSOR_SIZE, "Shard size matches tensor size");
    printf("  Shard size: %llu bytes\n",
           static_cast<unsigned long long>(shard_size));

    // Read tensor data directly from shard (physical backing access)
    uint8_t shard_buf[256] = {};
    uint64_t bytes_read = 0;
    int read_rc = FabricShardTableReadAt(slot, 0, shard_buf, TENSOR_SIZE, &bytes_read);
    CHECK(read_rc == 1, "FabricShardTableReadAt reads full tensor from shard");
    CHECK(bytes_read == TENSOR_SIZE, "Read exactly tensor_size bytes from shard");
    CHECK(memcmp(shard_buf, tensor_data.data(), TENSOR_SIZE) == 0,
          "Shard read data matches source tensor");
    printf("  Shard read: %llu bytes, data matches source\n",
           static_cast<unsigned long long>(bytes_read));

    // ========================================================================
    // Step 5: Page table init and page acquire (residency)
    // ========================================================================
    printf("\nStep 5: Page table init and page acquire (residency)\n");
    int page_init_rc = FabricPageTableInit(64, 0);
    CHECK(page_init_rc == 0, "FabricPageTableInit returns success (0)");

    uint64_t fabric_addr = FabricPageAcquire(PAGE_ID, (uint32_t)slot, 0, TENSOR_SIZE);
    CHECK(fabric_addr != 0, "FabricPageAcquire returns non-zero fabric address");
    printf("  Fabric address: 0x%llx\n",
           static_cast<unsigned long long>(fabric_addr));

    // Verify page contents match source tensor
    CHECK(memcmp((void*)fabric_addr, tensor_data.data(), TENSOR_SIZE) == 0,
          "Page fabric memory matches source tensor");
    printf("  Page contents verified against source tensor\n");

    // ========================================================================
    // Step 6: SHA-256 integrity verification
    // ========================================================================
    printf("\nStep 6: SHA-256 integrity verification\n");
    int integrity_init_rc = FabricIntegrityInit();
    CHECK(integrity_init_rc == 0, "FabricIntegrityInit returns success (0)");

    int verify_rc = FabricPageVerifySHA256(PAGE_ID, expected_digest);
    CHECK(verify_rc == 1, "FabricPageVerifySHA256: digest matches");
    printf("  Page SHA-256 verified against manifest digest\n");

    // ========================================================================
    // Step 7: GPU upload/download (inference access path)
    // ========================================================================
    printf("\nStep 7: GPU upload/download (inference access path)\n");
    int gpu_init_rc = FabricGpuInit(GPU_BACKEND_CPU);
    CHECK(gpu_init_rc == 0, "FabricGpuInit returns success (CPU backend)");

    uint64_t gpu_handle = FabricGpuAllocate(TENSOR_SIZE);
    CHECK(gpu_handle != 0, "FabricGpuAllocate returns non-zero handle");
    printf("  GPU handle allocated: %llu bytes\n",
           static_cast<unsigned long long>(TENSOR_SIZE));

    uint64_t resident_bytes = 0;
    int query_rc = FabricGpuResidencyQuery(gpu_handle, &resident_bytes);
    CHECK(query_rc == 1, "FabricGpuResidencyQuery returns success");
    printf("  GPU residency before upload: %llu bytes\n",
           static_cast<unsigned long long>(resident_bytes));

    int upload_rc = FabricGpuUpload(gpu_handle, (void*)fabric_addr, TENSOR_SIZE);
    CHECK(upload_rc == 1, "FabricGpuUpload succeeds");

    query_rc = FabricGpuResidencyQuery(gpu_handle, &resident_bytes);
    CHECK(query_rc == 1, "FabricGpuResidencyQuery returns success after upload");
    printf("  GPU residency after upload: %llu bytes\n",
           static_cast<unsigned long long>(resident_bytes));
    CHECK(resident_bytes == TENSOR_SIZE, "GPU resident bytes equal tensor size");

    // Download back (inference readback)
    uint8_t download_buf[256] = {};
    int download_rc = FabricGpuDownload(gpu_handle, download_buf, TENSOR_SIZE);
    CHECK(download_rc == 1, "FabricGpuDownload succeeds");
    CHECK(memcmp(download_buf, tensor_data.data(), TENSOR_SIZE) == 0,
          "Downloaded data matches source tensor (inference access)");
    printf("  GPU download: %llu bytes, data matches source\n",
           static_cast<unsigned long long>(TENSOR_SIZE));

    // ========================================================================
    // Step 8: Cleanup (release, evict, free, shutdown)
    // ========================================================================
    printf("\nStep 8: Cleanup and shutdown\n");

    int release_rc = FabricPageRelease(PAGE_ID);
    CHECK(release_rc == 1, "FabricPageRelease returns success");

    int evict_rc = FabricPageEvict(PAGE_ID);
    CHECK(evict_rc == 1, "FabricPageEvict returns success");

    int gpu_free_rc = FabricGpuFree(gpu_handle);
    CHECK(gpu_free_rc == 1, "FabricGpuFree returns success");

    int gpu_shutdown_rc = FabricGpuShutdown();
    CHECK(gpu_shutdown_rc == 0, "FabricGpuShutdown returns success (0)");

    int close_rc = FabricShardTableClose(slot);
    CHECK(close_rc == 1, "FabricShardTableClose returns success");

    int shutdown_rc = FabricShardTableShutdown();
    CHECK(shutdown_rc == 1, "FabricShardTableShutdown returns success");

    int page_shutdown_rc = FabricPageTableShutdown();
    CHECK(page_shutdown_rc == 0, "FabricPageTableShutdown returns success (0)");

    int integrity_shutdown_rc = FabricIntegrityShutdown();
    CHECK(integrity_shutdown_rc == 0, "FabricIntegrityShutdown returns success (0)");

    // Delete test file
    DeleteFileW(shard_path);

    // ========================================================================
    // Summary
    // ========================================================================
    printf("\n=== Summary ===\n");
    printf("  Passed: %d\n", g_passed);
    printf("  Failed: %d\n", g_failed);
    printf("  Physical storage: %llu bytes\n",
           static_cast<unsigned long long>(physical_size));
    printf("  Memory residency: page table + GPU allocation (%llu bytes GPU)\n",
           static_cast<unsigned long long>(TENSOR_SIZE));
    printf("  GPU transfer: %llu bytes upload + %llu bytes download\n",
           static_cast<unsigned long long>(TENSOR_SIZE),
           static_cast<unsigned long long>(TENSOR_SIZE));
    printf("  Logical capacity: %llu bytes (3,200 GiB)\n",
           static_cast<unsigned long long>(cap));

    if (g_failed > 0) {
        printf("\nRESULT: SOME TESTS FAILED\n");
        return 1;
    }
    printf("\nRESULT: ALL TESTS PASSED\n");
    return 0;
}
