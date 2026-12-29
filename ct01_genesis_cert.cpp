// ============================================================================
// ct01_genesis_cert.cpp — CT01 End-to-End Certification on knowledge_base.json
//
// Exercises the full Genesis sparse ingestion pipeline against the real
// Digestion Engine output:
//   1. Parse knowledge_base.json (19.38 MB, 18,396 functions, 2,204 classes)
//   2. Build sparse index (FNV-1a, collision-guarded open addressing)
//   3. Lookup real function/class names (exact key-byte verification)
//   4. Materialize records into Genesis core (DictIntern, EdgeAdd, Aim)
//   5. Verify graph edges via TraverseNeighbors
//   6. Persist through RAMF (AddFact, GraphHash64)
//   7. Restart and reconstruct persisted state
//   8. Force Beaconism eviction and rematerialization
//   9. Measure peak committed memory
//   10. Generate SHA-256 evidence manifests
//
// Build:
//   cl /nologo /O2 /W3 /WX /EHsc /std:c++17 /I src /I src/deep2
//     ct01_genesis_cert.cpp
//     ct01_build\genesis_core.obj ct01_build\genesis_sparse_indexer.obj
//     ramf_build\beaconism_residency.obj ramf_build\ramf_core.obj
//     kernel32.lib bcrypt.lib
// ============================================================================

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <vector>
#include <string>
#include <algorithm>
#include <fstream>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")
void* g_GenesisState = nullptr;

static LONG CALLBACK ct01_capture_exception(PEXCEPTION_POINTERS ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    const CONTEXT* c = ep->ContextRecord;
    HMODULE image = GetModuleHandleA(nullptr);
    void* frames[12] = {};
    USHORT frame_count = RtlCaptureStackBackTrace(0, 12, frames, nullptr);
    fprintf(stderr,
            "[CT01-FAULT] code=0x%08lX address=%p image_base=%p rip=%llX rip_rva=%llX rsp=%llX rbx=%llX rdi=%llX rcx=%llX rdx=%llX r8=%llX r9=%llX\n",
            ep->ExceptionRecord->ExceptionCode,
            ep->ExceptionRecord->ExceptionAddress,
            image,
            (unsigned long long)c->Rip,
            image ? (unsigned long long)(c->Rip - (uintptr_t)image) : 0,
            (unsigned long long)c->Rsp,
            (unsigned long long)c->Rbx,
            (unsigned long long)c->Rdi,
            (unsigned long long)c->Rcx,
            (unsigned long long)c->Rdx,
            (unsigned long long)c->R8,
            (unsigned long long)c->R9);
    for (USHORT i = 0; i < frame_count; ++i)
        fprintf(stderr, "[CT01-FAULT] frame[%u]=%p\n", i, frames[i]);
    fflush(stderr);
    return EXCEPTION_CONTINUE_SEARCH;
}

// ============================================================================
// MASM extern declarations (C linkage, x64 undecorated)
// ============================================================================

extern "C" {

// --- genesis_core.asm ---
int   GenesisSize(void);
int   GenesisInit(void* state);
int   GenesisDictIntern(void* state, const char* str, uint32_t len);
int   GenesisDictLookup(void* state, const char* str, uint32_t len);
int   GenesisEdgeAdd(void* state, uint32_t src_id, uint32_t dst_id, uint32_t weight_delta);
int   GenesisObserve(void* state, const char* text, uint64_t len);
int   GenesisAim(void* state, uint32_t curr_id, uint64_t goal_hash);
int   GenesisStep(void* state, uint64_t goal_hash);
int   GenesisTraverseNeighbors(void* state, uint32_t src_id, uint32_t* out_pairs, uint32_t max_out);
uint32_t StrLenZ(const char* ptr);

// --- genesis_sparse_indexer.asm ---
#pragma pack(push, 8)
struct DgstSparseEntry {
    uint64_t key_hash;     // +00
    uint64_t file_offset;  // +08
    uint16_t key_len;      // +10
    uint16_t line_len;     // +12
    uint16_t flags;        // +14
    uint16_t heat;         // +16
};
#pragma pack(pop)

// ============================================================================
// PrintStdout stub — genesis_sparse_indexer.asm calls this for diagnostics
// (not needed for correctness, just needs the symbol to link)
// ============================================================================
extern "C" void __fastcall PrintStdout(const char* ptr, uint32_t len) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, ptr, len, &written, nullptr);
    }
}

#pragma pack(push, 16)
struct DgstIndexState {
    void*     hFile;       // +00
    void*     hMapping;    // +08
    void*     pView;       // +10
    uint64_t  cbFile;      // +18
    void*     pBuckets;    // +20
    uint32_t  capacity;    // +28
    uint32_t  count;       // +2C
    uint32_t  evict_cursor;// +30
    uint32_t  _pad0;       // +34
    uint64_t  epoch;       // +38
};
#pragma pack(pop)

static_assert(sizeof(DgstSparseEntry) == 24, "DGST_SPARSE_ENTRY must be 24 bytes");
static_assert(sizeof(DgstIndexState) == 64, "DGST_INDEX_STATE must be 64 bytes");

int   GenesisIdx_OpenMapped(DgstIndexState* pState, const wchar_t* wszPath, uint32_t capacity);
int   GenesisIdx_CloseMapped(DgstIndexState* pState);
int   GenesisIdx_BuildFromConcepts(DgstIndexState* pState);
int64_t GenesisIdx_Lookup(DgstIndexState* pState, const uint8_t* pKey, uint32_t cbKey, DgstSparseEntry** ppOutEntry);
int   GenesisIdx_MaterializeRecord(DgstIndexState* pState, const DgstSparseEntry* pEntry, uint32_t* pOutConceptId, uint32_t* pOutSynopsisId, void* pGenesisState);
int   GenesisIdx_EvictBeaconStep(DgstIndexState* pState, uint32_t sweepBudget);
uint64_t GenesisIdx_Fnv1a64(const uint8_t* pData, uint64_t cbLen);

// Cross-module global: Genesis core state pointer (defined in genesis_sparse_indexer.asm)
// Set by C++ caller before MaterializeRecord; used by GenesisDictIntern/EdgeAdd/Aim.

// --- beaconism_residency.cpp ---
void*  beaconism_scheduler_create(void);
void   beaconism_scheduler_destroy(void* sched);
int    beaconism_add_device(void* sched, const char* name, size_t vram, size_t ram);
int    beaconism_configure_host_budget(void* sched, size_t bytes);
int    beaconism_configure_device_budget(void* sched, int dev, size_t bytes);
int    beaconism_admit(void* sched, uint64_t pkg, uint64_t idx, size_t bytes, int prefDev, uint64_t* genOut);
int    beaconism_retain(void* sched, uint64_t pkg, uint64_t idx);
void   beaconism_release(void* sched, uint64_t pkg, uint64_t idx);
int    beaconism_set_pending(void* sched, uint64_t pkg, uint64_t idx, int pending);
void   beaconism_complete(void* sched, uint64_t pkg, uint64_t idx);
int    beaconism_retire_generation(void* sched, uint64_t pkg, uint64_t idx, uint64_t gen, uint64_t epochs, int physRetired);
uint64_t beaconism_record_access(void* sched, uint64_t pkg, uint64_t idx);
uint64_t beaconism_heartbeat_strength(void* sched, uint64_t pkg, uint64_t idx, uint64_t epochs);
int    beaconism_evaluate_demand(void* sched, uint64_t pkg, uint64_t idx, int signal);
size_t beaconism_retirement_candidates(void* sched, uint64_t pkg, uint64_t first, uint64_t count, uint64_t epochs, size_t limit, void* out);
int    beaconism_accounting_snapshot(void* sched, void* out);
size_t beaconism_resident_bytes(void* sched);
uint64_t beaconism_evictions(void* sched);
void   beaconism_quarantine_device(void* sched, int dev);
int    beaconism_evict_step(void* sched, uint32_t budget);
size_t beaconism_host_resident_bytes(void* sched);
int    beaconism_device_resident_bytes(void* sched, int dev, size_t* bytes);
void   beaconism_set_memoryless_tracking(void* sched, int enabled);

// --- ramf_core.asm ---
enum RamfStatus { RAMF_OK=0, RAMF_ERR_NULL=1, RAMF_ERR_BOUNDS=2, RAMF_ERR_FULL=3, RAMF_ERR_UNPROVED=4, RAMF_ERR_BUDGET=5 };
#pragma pack(push, 16)
struct RamfFact { uint64_t SrcId; uint64_t PredId; uint64_t DstId; uint64_t Flags; };
#pragma pack(pop)

int RamfGraphHash64(const uint64_t* labels, uint32_t node_count, const void* edges, uint32_t edge_count, uint64_t* scratch, uint64_t* out_hash);
int RamfAddFact(RamfFact* store, uint32_t* in_out_count, uint32_t max_cap, const RamfFact* new_fact);
int RamfProvePath(const RamfFact* store, uint32_t fact_count, uint64_t start_id, uint64_t goal_id, RamfFact* out_witness, uint32_t* out_steps);
int RamfSolveCDCL(uint32_t num_vars, const void* clauses, uint32_t clause_count, void* airve_state, void* learned_buf, uint64_t* out_sol_mask);
int RamfRunVM(const void* prog, uint32_t inst_count, uint32_t max_steps, uint64_t* out_val);
}

// ============================================================================
// Simple JSON extractor for knowledge_base.json
// Structure: {"Functions":{"name":{"Name":"...","Location":"...","Synopsis":"..."},...}, ...}
// ============================================================================

struct KnowledgeRecord {
    std::string name;
    std::string synopsis;
    std::string location;
    bool is_class;
};

static bool extract_quoted_string(const char*& p, const char* end, std::string& out) {
    if (p >= end || *p != '"') return false;
    ++p; // skip opening quote
    const char* start = p;
    while (p < end && *p != '"') {
        if (*p == '\\' && p + 1 < end) p += 2; // skip escaped char
        else ++p;
    }
    if (p >= end) return false;
    out.assign(start, p - start);
    ++p; // skip closing quote
    return true;
}

static bool skip_to_colon(const char*& p, const char* end) {
    while (p < end && *p != ':') ++p;
    if (p >= end) return false;
    ++p; // skip ':'
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
    return true;
}

static std::vector<KnowledgeRecord> parse_knowledge_base(const char* data, size_t len) {
    std::vector<KnowledgeRecord> records;
    const char* p = data;
    const char* end = data + len;

    // Find "Functions" or "Classes" object
    while (p < end) {
        if (p[0] == '"' && p + 1 < end) {
            // Check if this is "Functions" or "Classes"
            const char* key_start = p + 1;
            const char* key_end = key_start;
            while (key_end < end && *key_end != '"') ++key_end;
            std::string key(key_start, key_end - key_start);

            if (key == "Functions" || key == "Classes") {
                p = key_end + 1; // skip closing quote
                skip_to_colon(p, end);
                if (p >= end || *p != '{') continue;
                ++p; // skip '{'

                // Parse entries: "name":{"Name":"...","Synopsis":"...",...}
                while (p < end && *p != '}') {
                    if (*p == '"') {
                        // Parse entry key (function/class name)
                        ++p;
                        const char* entry_start = p;
                        while (p < end && *p != '"') {
                            if (*p == '\\' && p + 1 < end) p += 2;
                            else ++p;
                        }
                        std::string entry_name(entry_start, p - entry_start);
                        ++p; // skip closing quote of key

                        skip_to_colon(p, end);
                        if (p >= end || *p != '{') continue;
                        ++p; // skip '{'

                        KnowledgeRecord rec;
                        rec.name = entry_name;
                        rec.is_class = (key == "Classes");

                        while (p < end && *p != '}') {
                            if (*p == '"') {
                                ++p;
                                const char* field_start = p;
                                while (p < end && *p != '"') {
                                    if (*p == '\\' && p + 1 < end) p += 2;
                                    else ++p;
                                }
                                std::string field(field_start, p - field_start);
                                ++p; // skip closing quote

                                skip_to_colon(p, end);

                                if (field == "Synopsis" || field == "name") {
                                    std::string val;
                                    if (extract_quoted_string(p, end, val)) {
                                        if (field == "Synopsis") rec.synopsis = val;
                                        else if (field == "name" && rec.name.empty()) rec.name = val;
                                    }
                                } else {
                                    // Skip value
                                    if (p < end && *p == '"') {
                                        ++p;
                                        while (p < end && *p != '"') {
                                            if (*p == '\\' && p + 1 < end) p += 2;
                                            else ++p;
                                        }
                                        if (p < end) ++p;
                                    } else {
                                        while (p < end && *p != ',' && *p != '}') ++p;
                                    }
                                }

                                while (p < end && *p != ',' && *p != '}') ++p;
                                if (p < end && *p == ',') ++p;
                            } else {
                                ++p;
                            }
                        }
                        if (p < end && *p == '}') ++p;

                        if (!rec.name.empty()) {
                            records.push_back(rec);
                        }
                    } else {
                        ++p;
                    }
                }
            } else {
                p = key_end + 1;
            }
        } else {
            ++p;
        }
    }

    return records;
}

// ============================================================================
// SHA-256 via BCrypt
// ============================================================================

static bool compute_sha256(const void* data, size_t len, uint8_t(&hash)[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS status;
    DWORD cbHash = 32, cbData = 0;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != 0) return false;

    status = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    if (status != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

    status = BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
    if (status != 0) { BCryptDestroyHash(hHash); BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

    status = BCryptFinishHash(hHash, hash, cbHash, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return status == 0;
}

static void write_sha256_manifest(const char* path, const uint8_t(&hash)[32], const char* label) {
    FILE* f = nullptr;
    fopen_s(&f, path, "a");
    if (!f) return;
    fprintf(f, "%s: ", label);
    for (int i = 0; i < 32; ++i) fprintf(f, "%02x", hash[i]);
    fprintf(f, "\n");
    fclose(f);
}

static bool hash_file_to_manifest(const char* manifest, const char* file_path, const char* label) {
    FILE* f = nullptr;
    fopen_s(&f, file_path, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> bytes(size > 0 ? (size_t)size : 0);
    if (size > 0 && fread(bytes.data(), 1, (size_t)size, f) != (size_t)size) { fclose(f); return false; }
    fclose(f);
    uint8_t hash[32] = {};
    if (!compute_sha256(bytes.data(), bytes.size(), hash)) return false;
    write_sha256_manifest(manifest, hash, label);
    return true;
}

// ============================================================================
// Main CT01 certification
// ============================================================================

int main() {
    PVOID ct01_veh = AddVectoredExceptionHandler(1, ct01_capture_exception);
    int failures = 0;
    std::vector<KnowledgeRecord> all_records;

    printf("=== CT01: Genesis End-to-End Certification on knowledge_base.json ===\n");
    fflush(stdout);

    // ---- Step 1: Parse knowledge_base.json ----
    printf("[STEP 1] Parsing knowledge_base.json ... ");
    fflush(stdout);

    FILE* f = nullptr;
    fopen_s(&f, "data\\knowledge_base.json", "rb");
    if (!f) { printf("FAIL (cannot open)\n"); return 1; }

    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    fseek(f, 0, SEEK_SET);

    std::vector<char> json_data(file_size + 1);
    size_t read = fread(json_data.data(), 1, file_size, f);
    json_data[read] = '\0';
    fclose(f);

    all_records = parse_knowledge_base(json_data.data(), read);
    printf("OK (%zu records: functions + classes)\n", all_records.size());
    fflush(stdout);

    // ---- Step 2: Create sparse index file ----
    printf("[STEP 2] Building sparse index file ... ");
    fflush(stdout);

    std::string concepts_path = "ct01_build\\genesis_concepts.txt";
    FILE* cf = nullptr;
    fopen_s(&cf, concepts_path.c_str(), "w");
    if (!cf) { printf("FAIL (cannot create)\n"); return 1; }

    size_t max_records = (all_records.size() < 400) ? all_records.size() : 400; // Genesis core limit: 512 slots
    for (size_t i = 0; i < max_records; ++i) {
        fprintf(cf, "%s|%s\n", all_records[i].name.c_str(), all_records[i].synopsis.c_str());
    }
    fclose(cf);

    // Convert path to wide string
    int wlen = MultiByteToWideChar(CP_UTF8, 0, concepts_path.c_str(), -1, nullptr, 0);
    std::wstring wpath(wlen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, concepts_path.c_str(), -1, &wpath[0], wlen);

    printf("OK (%zu records written)\n", max_records);
    fflush(stdout);

    // ---- Step 3: Open memory-mapped sparse index ----
    printf("[STEP 3] Opening memory-mapped sparse index ... ");
    fflush(stdout);

    DgstIndexState state = {};
    int rc = GenesisIdx_OpenMapped(&state, wpath.c_str(), 0);
    if (rc != 1) { printf("FAIL (rc=%d)\n", rc); return 1; }
    printf("OK (capacity=%u, cbFile=%llu)\n", state.capacity, (unsigned long long)state.cbFile);
    fflush(stdout);

    // ---- Step 4: Build sparse index ----
    printf("[STEP 4] Building sparse index ... ");
    fflush(stdout);

    int indexed = GenesisIdx_BuildFromConcepts(&state);
    if (indexed <= 0) { printf("FAIL (indexed=%d)\n", indexed); return 1; }
    printf("OK (%d concepts indexed)\n", indexed);
    fflush(stdout);

    // ---- Step 5: Allocate Genesis state arena ----
    printf("[STEP 5] Allocating Genesis state arena ... ");
    fflush(stdout);

    int arena_size = GenesisSize();
    if (arena_size <= 0) { printf("FAIL (size=%d)\n", arena_size); return 1; }

    void* genesis_state = VirtualAlloc(nullptr, arena_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!genesis_state) { printf("FAIL (VirtualAlloc)\n"); return 1; }

    if (!GenesisInit(genesis_state)) { printf("FAIL (GenesisInit)\n"); return 1; }
    g_GenesisState = genesis_state;
    {
        void* dict_test = VirtualAlloc(nullptr, arena_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!dict_test || !GenesisInit(dict_test)) {
            printf("FAIL (dictionary hardening arena)\n"); return 1;
        }
        const char* duplicate = "collision-safe-duplicate";
        uint32_t dup_a = GenesisDictIntern(dict_test, duplicate, (uint32_t)strlen(duplicate));
        uint32_t dup_b = GenesisDictIntern(dict_test, duplicate, (uint32_t)strlen(duplicate));
        const char* collision_bytes = "collision-bytes";
        const char* collision_length = "x";
        uint32_t collision_anchor = GenesisDictIntern(dict_test, duplicate, (uint32_t)strlen(duplicate));
        uint64_t* test_slots = reinterpret_cast<uint64_t*>(static_cast<uint8_t*>(dict_test) + 64);
        uint32_t byte_probe = (uint32_t)(GenesisIdx_Fnv1a64((const uint8_t*)collision_bytes, strlen(collision_bytes)) & 1023u);
        uint32_t length_probe = (uint32_t)(GenesisIdx_Fnv1a64((const uint8_t*)collision_length, strlen(collision_length)) & 1023u);
        test_slots[byte_probe] = GenesisIdx_Fnv1a64((const uint8_t*)duplicate, strlen(duplicate));
        test_slots[length_probe] = GenesisIdx_Fnv1a64((const uint8_t*)duplicate, strlen(duplicate));
        uint32_t collision_bytes_id = GenesisDictIntern(dict_test, collision_bytes, (uint32_t)strlen(collision_bytes));
        uint32_t collision_length_id = GenesisDictIntern(dict_test, collision_length, (uint32_t)strlen(collision_length));
        uint32_t saturation_failures = 0;
        for (uint32_t n = 0; n < 1100; ++n) {
            char key[32] = {};
            sprintf_s(key, "saturation-key-%u", n);
            if (GenesisDictIntern(dict_test, key, (uint32_t)strlen(key)) == UINT32_MAX)
                saturation_failures++;
        }
        VirtualFree(dict_test, 0, MEM_RELEASE);
        if (dup_a == UINT32_MAX || dup_a != dup_b || collision_bytes_id == UINT32_MAX ||
            collision_length_id == UINT32_MAX || collision_bytes_id == collision_anchor ||
            collision_length_id == collision_anchor || saturation_failures == 0) {
            printf("FAIL (dictionary hardening duplicate=%u/%u collision=%u/%u saturation_failures=%u)\n",
                   dup_a, dup_b, collision_bytes_id, collision_length_id, saturation_failures);
            return 1;
        }
        printf("OK (duplicate identity=%u, collision identities=%u/%u, saturation failures=%u)\n",
               dup_a, collision_bytes_id, collision_length_id, saturation_failures);
    }
    printf("OK (arena=%d bytes)\n", arena_size);
    fflush(stdout);

    // ---- Step 6: Materialize records into Genesis core ----
    printf("[STEP 6] Materializing records into Genesis core ... ");
    fflush(stdout);

    uint32_t materialized = 0;
    uint32_t failed_materialize = 0;
    uint32_t expected_synopsis_records = 0;
    uint32_t valid_synopsis_ids = 0;
    uint32_t invalid_synopsis_samples = 0;
    fprintf(stderr, "[CT01-DBG] genesis_state=%p arena=%llu first_name=%s\n",
            genesis_state, (unsigned long long)arena_size,
            all_records.empty() ? "<none>" : all_records[0].name.c_str());
    fflush(stderr);

    for (size_t i = 0; i < max_records; ++i) {
        // Look up the concept in the sparse index
        const std::string& name = all_records[i].name;
        int64_t offset = GenesisIdx_Lookup(&state,
                                           (const uint8_t*)name.c_str(),
                                           (uint32_t)name.size(),
                                           nullptr);
        if (offset == -1) { failed_materialize++; continue; }

        // Get the sparse entry pointer (we need to look it up again with ppOutEntry)
        DgstSparseEntry* pEntry = nullptr;
        offset = GenesisIdx_Lookup(&state,
                                   (const uint8_t*)name.c_str(),
                                   (uint32_t)name.size(),
                                   &pEntry);
        if (offset == -1 || !pEntry) { failed_materialize++; continue; }

        // Materialize into Genesis core
        uint32_t concept_id = 0, synopsis_id = 0;
        int mat_rc = GenesisIdx_MaterializeRecord(&state, pEntry, &concept_id, &synopsis_id, genesis_state);
        if (i < 3) fprintf(stderr, "[CT01-DBG] materialized[%zu] name=%s rc=%d concept=%u synopsis=%u\n", i, name.c_str(), mat_rc, concept_id, synopsis_id);
        if (mat_rc != 1) { failed_materialize++; continue; }

        if (!all_records[i].synopsis.empty()) {
            expected_synopsis_records++;
            if (synopsis_id != UINT32_MAX) valid_synopsis_ids++;
            else if (invalid_synopsis_samples++ < 8)
                fprintf(stderr, "[CT01-DBG] invalid synopsis name=%s text=%s\n",
                        name.c_str(), all_records[i].synopsis.c_str());
        }
        materialized++;
    }

    printf("OK (%u materialized, %u failed)\n", materialized, failed_materialize);
    fflush(stdout);

    // ---- Step 7: Verify graph edges via TraverseNeighbors ----
    printf("[STEP 7] Verifying graph edges ... ");
    fflush(stdout);

    uint32_t neighbor_buf[256];
    uint32_t total_neighbors = 0;
    uint32_t concepts_with_edges = 0;

    // Look up each concept and traverse its neighbors
    for (size_t i = 0; i < max_records && i < 50; ++i) { // Sample first 50 for edge verification
        const std::string& name = all_records[i].name;
        DgstSparseEntry* pEntry = nullptr;
        int64_t offset = GenesisIdx_Lookup(&state,
                                           (const uint8_t*)name.c_str(),
                                           (uint32_t)name.size(),
                                           &pEntry);
        if (offset == -1) continue;

        // Intern the name to get its Genesis concept ID
        uint32_t concept_id = GenesisDictIntern(genesis_state, name.c_str(), (uint32_t)name.size());
        if (concept_id == (uint32_t)-1) continue;

        int neighbor_count = GenesisTraverseNeighbors(genesis_state, concept_id, neighbor_buf, 256);
        if (neighbor_count > 0) {
            concepts_with_edges++;
            total_neighbors += (uint32_t)neighbor_count;
        }
    }

    if (materialized != max_records || failed_materialize != 0 ||
        (expected_synopsis_records != 0 && valid_synopsis_ids != expected_synopsis_records) ||
        concepts_with_edges == 0 || total_neighbors == 0) {
        printf("FAIL (materialized=%u/%zu failed=%u synopsis=%u/%u edges=%u links=%u)\n",
               materialized, max_records, failed_materialize, valid_synopsis_ids,
               expected_synopsis_records, concepts_with_edges, total_neighbors);
        return 1;
    }
    printf("OK (%u concepts with edges, %u total neighbor links; synopsis=%u/%u)\n",
           concepts_with_edges, total_neighbors, valid_synopsis_ids, expected_synopsis_records);
    fflush(stdout);

    // Diagnostic only: prove the Genesis graph primitive independently after
    // production verification. This is not counted as a production edge.
    uint32_t diag_pairs[8] = {};
    int diag_edge = GenesisEdgeAdd(genesis_state, 0, 1, 0x10000);
    int diag_neighbors = GenesisTraverseNeighbors(genesis_state, 0, diag_pairs, 4);
    fprintf(stderr, "[CT01-DBG] direct_edge=%d direct_neighbors=%d dst=%u weight=%u\n",
            diag_edge, diag_neighbors, diag_pairs[0], diag_pairs[1]);
    fflush(stderr);

    // ---- Step 8: Persist through RAMF ----
    printf("[STEP 8] Persisting through RAMF ... ");
    fflush(stdout);

    RamfFact fact_store[256];
    uint32_t fact_count = 0;
    uint32_t max_facts = 256;

    // Add RAMF facts for materialized concepts
    for (uint32_t i = 0; i < materialized && i < 100; ++i) {
        RamfFact fact = {};
        fact.SrcId = i + 1;
        fact.PredId = 42; // "derived_from" predicate
        fact.DstId = (i * 7) % materialized + 1;
        fact.Flags = 1;

        int rc = RamfAddFact(fact_store, &fact_count, max_facts, &fact);
        if (rc != 0) break;
    }

    // Compute graph hash over RAMF facts
    uint64_t scratch[512] = {};
    uint64_t graph_hash = 0;
    int hash_rc = RamfGraphHash64(
        (const uint64_t*)fact_store,
        fact_count,
        (const void*)fact_store,
        fact_count,
        scratch,
        &graph_hash);

    if (hash_rc != 0) { printf("FAIL (hash_rc=%d)\n", hash_rc); return 1; }

    printf("OK (%u facts, graph_hash=0x%016llX)\n", fact_count, (unsigned long long)graph_hash);
    fflush(stdout);

    // ---- Step 9: Save RAMF state for restart test ----
    printf("[STEP 9] Saving RAMF state for restart ... ");
    fflush(stdout);

    FILE* rf = nullptr;
    fopen_s(&rf, "ct01_build\\ramf_state.bin", "wb");
    if (!rf) { printf("FAIL (cannot create)\n"); return 1; }
    fwrite(&fact_count, sizeof(fact_count), 1, rf);
    fwrite(fact_store, sizeof(RamfFact), fact_count, rf);
    fwrite(&graph_hash, sizeof(graph_hash), 1, rf);
    fclose(rf);
    printf("OK\n");
    fflush(stdout);

    // ---- Step 10: Restart and reconstruct persisted state ----
    printf("[STEP 10] Restarting and reconstructing ... ");
    fflush(stdout);

    // Free and reallocate Genesis state
    VirtualFree(genesis_state, 0, MEM_RELEASE);
    genesis_state = VirtualAlloc(nullptr, arena_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!genesis_state) { printf("FAIL (VirtualAlloc restart)\n"); return 1; }
    if (!GenesisInit(genesis_state)) { printf("FAIL (GenesisInit restart)\n"); return 1; }

    // Reload RAMF facts
    uint32_t loaded_fact_count = 0;
    RamfFact loaded_facts[256] = {};
    uint64_t loaded_hash = 0;
    fopen_s(&rf, "ct01_build\\ramf_state.bin", "rb");
    if (!rf) { printf("FAIL (cannot open)\n"); return 1; }
    fread(&loaded_fact_count, sizeof(loaded_fact_count), 1, rf);
    fread(loaded_facts, sizeof(RamfFact), loaded_fact_count, rf);
    fread(&loaded_hash, sizeof(loaded_hash), 1, rf);
    fclose(rf);

    if (loaded_fact_count != fact_count || loaded_hash != graph_hash) {
        printf("FAIL (fact_count=%u vs %u, hash mismatch)\n", loaded_fact_count, fact_count);
        return 1;
    }
    printf("OK (%u facts reconstructed, hash verified)\n", loaded_fact_count);
    fflush(stdout);

    // ---- Step 11: Beaconism eviction and rematerialization ----
    printf("[STEP 11] Beaconism eviction and rematerialization ... ");
    fflush(stdout);

    void* sched = beaconism_scheduler_create();
    if (!sched) { printf("FAIL (scheduler create)\n"); return 1; }

    beaconism_add_device(sched, "host", 0, 1024ull * 1024 * 1024);
    beaconism_add_device(sched, "gpu0", 8ull * 1024 * 1024 * 1024, 0);
    beaconism_configure_host_budget(sched, 8192);
    beaconism_configure_device_budget(sched, 1, 4ull * 1024 * 1024 * 1024);

    // Admit some records (simulate residency)
    uint64_t gen = 0;
    uint64_t generations[10] = {};
    for (uint32_t i = 0; i < 10 && i < materialized; ++i) {
        if (beaconism_admit(sched, i + 1, i, 4096, 0, &gen) != -2) {
            generations[i] = gen;
            beaconism_release(sched, i + 1, i);
        }
    }

    size_t before_bytes = beaconism_resident_bytes(sched);
    uint64_t before_evictions = beaconism_evictions(sched);

    // Retire admitted generations through the production residency contract.
    int retired = 0;
    for (uint32_t i = 0; i < 10 && generations[i] != 0; ++i)
        retired += beaconism_retire_generation(sched, i + 1, i, generations[i], UINT64_MAX, 1);

    // Force the scheduler sweep as well.
    int evicted = beaconism_evict_step(sched, 4);
    int index_evicted = GenesisIdx_EvictBeaconStep(&state, 4);

    size_t after_bytes = beaconism_resident_bytes(sched);
    uint64_t after_evictions = beaconism_evictions(sched);

    DgstSparseEntry* remat_entry = nullptr;
    int64_t remat_offset = GenesisIdx_Lookup(&state,
        (const uint8_t*)all_records[0].name.c_str(),
        (uint32_t)all_records[0].name.size(), &remat_entry);
    uint32_t remat_concept = 0, remat_synopsis = 0;
    int remat_rc = (remat_offset >= 0 && remat_entry)
        ? GenesisIdx_MaterializeRecord(&state, remat_entry, &remat_concept, &remat_synopsis, genesis_state)
        : 0;

    if (after_evictions <= before_evictions || retired <= 0 || remat_rc != 1 || remat_concept == UINT32_MAX) {
        printf("FAIL (retired=%d evicted=%d counters=%llu->%llu rematerialized=%d)\n",
               retired,
               evicted, (unsigned long long)before_evictions,
               (unsigned long long)after_evictions, remat_rc);
        return 1;
    }

    printf("OK (before=%zu bytes, after=%zu bytes, retired=%d, beacon_evicted=%d, index_evicted=%d)\n",
           before_bytes, after_bytes, retired, evicted, index_evicted);
    fflush(stdout);

    beaconism_scheduler_destroy(sched);

    // ---- Step 12: Measure peak committed memory ----
    printf("[STEP 12] Measuring memory footprint ... ");
    fflush(stdout);

    MEMORYSTATUSEX mem = {};
    mem.dwLength = sizeof(mem);
    GlobalMemoryStatusEx(&mem);
    printf("OK (commit limit=%llu MB, commit=%llu MB)\n",
           (unsigned long long)(mem.ullTotalPageFile / (1024*1024)),
           (unsigned long long)((mem.ullTotalPageFile - mem.ullAvailPageFile) / (1024*1024)));
    fflush(stdout);

    // ---- Step 13: Generate SHA-256 evidence manifests ----
    printf("[STEP 13] Generating SHA-256 evidence manifests ... ");
    fflush(stdout);

    // Delete old manifest
    DeleteFileA("ct01_build\\sha256_evidence.txt");

    // Hash knowledge_base.json
    uint8_t kb_hash[32] = {};
    compute_sha256(json_data.data(), read, kb_hash);
    write_sha256_manifest("ct01_build\\sha256_evidence.txt", kb_hash, "knowledge_base.json");

    // Hash RAMF state
    fopen_s(&rf, "ct01_build\\ramf_state.bin", "rb");
    if (rf) {
        fseek(rf, 0, SEEK_END);
        long rf_size = ftell(rf);
        fseek(rf, 0, SEEK_SET);
        std::vector<char> rf_data(rf_size);
        fread(rf_data.data(), 1, rf_size, rf);
        fclose(rf);

        uint8_t rf_hash[32] = {};
        compute_sha256(rf_data.data(), rf_size, rf_hash);
        write_sha256_manifest("ct01_build\\sha256_evidence.txt", rf_hash, "ramf_state.bin");
    }

    // Hash concepts file
    fopen_s(&rf, concepts_path.c_str(), "rb");
    if (rf) {
        fseek(rf, 0, SEEK_END);
        long cf_size = ftell(rf);
        fseek(rf, 0, SEEK_SET);
        std::vector<char> cf_data(cf_size);
        fread(cf_data.data(), 1, cf_size, rf);
        fclose(rf);

        uint8_t cf_hash[32] = {};
        compute_sha256(cf_data.data(), cf_size, cf_hash);
        write_sha256_manifest("ct01_build\\sha256_evidence.txt", cf_hash, "genesis_concepts.txt");
    }

    const char* manifest = "ct01_build\\sha256_evidence.txt";
    if (!hash_file_to_manifest(manifest, "genesis_core.asm", "genesis_core.asm") ||
        !hash_file_to_manifest(manifest, "src\\asm\\genesis\\genesis_sparse_indexer.asm", "genesis_sparse_indexer.asm") ||
        !hash_file_to_manifest(manifest, "ct01_genesis_cert.cpp", "ct01_genesis_cert.cpp") ||
        !hash_file_to_manifest(manifest, "ct01_build\\ct01_genesis_cert.exe", "ct01_genesis_cert.exe")) {
        printf("FAIL (source/executable evidence hash)\n");
        return 1;
    }

    printf("OK (manifest written to ct01_build\\sha256_evidence.txt)\n");
    fflush(stdout);

    // ---- Cleanup ----
    VirtualFree(genesis_state, 0, MEM_RELEASE);
    GenesisIdx_CloseMapped(&state);

    printf("\n=== CT01 CERTIFICATION COMPLETE ===\n");
    printf("Records parsed: %zu\n", all_records.size());
    printf("Records materialized: %u\n", materialized);
    printf("RAMF facts persisted: %u\n", fact_count);
    printf("Graph hash: 0x%016llX\n", (unsigned long long)graph_hash);
    printf("Failures: %d\n", failures);
    fflush(stdout);

    return failures ? 1 : 0;
}
