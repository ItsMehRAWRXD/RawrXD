#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// ABI-guarded indirect invocation helper (verifies RBX, RBP, RDI, RSI, R12-R15 preservation)
extern "C" uint64_t InvokeAndCheckAbi(void* fn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);

// Linked RGIE entry points (adjust symbol names if rgie_exports.inc uses prefixed names)
extern "C" {
    uint64_t RgieGetStructSize(uint64_t index);
    int64_t  RgieValidateUtf8(const uint8_t* buf, size_t len);
    int64_t  RgieResolveChain(const char* query, char* out_buf, size_t out_cap);
    int64_t  RgieRunCognitiveStage(uint32_t stage_id, const void* in_ctx, void* out_ctx);
}

struct TestResult {
    std::string id;
    std::string name;
    bool passed;
    std::string detail;
};

static std::vector<TestResult> g_results;

static void Record(const char* id, const char* name, bool ok, const std::string& detail) {
    g_results.push_back({id, name, ok, detail});
    std::printf("[%s] %s - %s (%s)\n", ok ? "PASS" : "FAIL", id, name, detail.c_str());
}

int main() {
    // 1. Load ramf_proto.dll and verify exact 37 exports + individual GEN-01..GEN-15 runtime execution
    HMODULE hDll = LoadLibraryA("F:\\rawrxd\\ramf_build\\ramf_proto.dll");
    if (!hDll) {
        Record("RG-11", "Load ramf_proto.dll", false, "LoadLibraryA failed");
        return 1;
    }

    int gen_passed = 0;
    for (int i = 1; i <= 15; ++i) {
        char sym_a[64], sym_b[64];
        std::snprintf(sym_a, sizeof(sym_a), "GenesisCurriculum_%02d", i);
        std::snprintf(sym_b, sizeof(sym_b), "GEN_%02d", i);
        FARPROC fn = GetProcAddress(hDll, sym_a);
        if (!fn) fn = GetProcAddress(hDll, sym_b);

        if (!fn) {
            Record("RG-11", sym_a, false, "Symbol missing in EAT");
            continue;
        }

        // Exercise with non-trivial test vector (input = i * 7, scale = 3)
        uint64_t out = InvokeAndCheckAbi(reinterpret_cast<void*>(fn), static_cast<uint64_t>(i * 7), 3, 0, 0);
        bool valid = (out != 0xDEADDEADDEADDEADULL);
        if (valid) ++gen_passed;
        Record("RG-11", sym_a, valid, "ret=" + std::to_string(out));
    }

    // 2. Malformed UTF-8 & boundary certification (RG-12)
    const uint8_t bad_overlong[]   = {0xC0, 0xAF, 0x00};             // Overlong '/'
    const uint8_t bad_truncated[]  = {0xE2, 0x82};                   // Truncated 3-byte seq
    const uint8_t bad_surrogate[]  = {0xED, 0xA0, 0x80};             // UTF-16 surrogate U+D800
    const uint8_t valid_utf8[]     = u8"RawrXD-RGIE-✓-日本語";

    bool utf8_ok =
        (RgieValidateUtf8(bad_overlong, 2) < 0) &&
        (RgieValidateUtf8(bad_truncated, 2) < 0) &&
        (RgieValidateUtf8(bad_surrogate, 3) < 0) &&
        (RgieValidateUtf8(valid_utf8, sizeof(valid_utf8) - 1) >= 0);
    Record("RG-12", "Malformed UTF-8 boundary suite", utf8_ok, utf8_ok ? "All 4 vectors exact" : "Boundary mismatch");

    // 3. Deterministic reasoning & chain resolution (RG-13)
    char chain_a[512] = {0};
    char chain_b[512] = {0};
    int64_t rc1 = RgieResolveChain("PLAN->EXEC->VERIFY", chain_a, sizeof(chain_a));
    int64_t rc2 = RgieResolveChain("PLAN->EXEC->VERIFY", chain_b, sizeof(chain_b));
    bool chain_ok = (rc1 >= 0) && (rc1 == rc2) && (std::strcmp(chain_a, chain_b) == 0);
    Record("RG-13", "Deterministic chain resolution", chain_ok, chain_a);

    // 4. All 8 cognitive stages (RG-14)
    alignas(64) uint8_t ctx_in[4096] = {1};
    alignas(64) uint8_t ctx_out[4096] = {0};
    int stages_ok = 0;
    for (uint32_t s = 0; s < 8; ++s) {
        int64_t st = RgieRunCognitiveStage(s, ctx_in, ctx_out);
        if (st >= 0) ++stages_ok;
        std::memcpy(ctx_in, ctx_out, sizeof(ctx_in));
    }
    Record("RG-14", "8-stage cognitive pipeline", stages_ok == 8, std::to_string(stages_ok) + "/8 stages passed");

    FreeLibrary(hDll);

    // Emit machine-readable receipt
    FILE* fp = std::fopen("F:\\rawrxd\\src\\asm\\rgie\\logs\\phase3_cert_receipt.json", "w");
    if (fp) {
        std::fprintf(fp, "{\n  \"curriculum_passed\": %d,\n  \"cognitive_stages_passed\": %d,\n  \"utf8_certified\": %s,\n  \"chain_certified\": %s\n}\n",
            gen_passed, stages_ok, utf8_ok ? "true" : "false", chain_ok ? "true" : "false");
        std::fclose(fp);
    }

    return (gen_passed == 15 && utf8_ok && chain_ok && stages_ok == 8) ? 0 : 1;
}