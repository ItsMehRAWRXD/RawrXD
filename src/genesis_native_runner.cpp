#include "genesis_native_runner.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <system_error>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace rawrxd::genesis {

#if defined(_WIN32) && defined(RAWRXD_HAS_GENESIS_NATIVE)

namespace {

struct alignas(8) GenesisContext {
    void* pConcepts;
    void* pRowPtr;
    void* pEdges;
    void* pProvenance;
    void* pLexicon;
    void* pTriples;
    void* pConceptHashTab;
    void* pEdgeBuildHead;
    void* pEdgeBuildNext;
    std::uint32_t capConcepts;
    std::uint32_t capEdges;
    std::uint32_t capProv;
    std::uint32_t capLexicon;
    std::uint32_t capTriples;
    std::uint32_t hashCap;
    std::uint32_t conceptCount;
    std::uint32_t edgeCount;
    std::uint32_t provCount;
    std::uint32_t tripleCount;
    std::uint32_t lexiconUsed;
    std::uint32_t csrDirty;
    std::uint32_t modeFlags;
    std::uint32_t lastError;
    const wchar_t* pLearnPathW;
    const wchar_t* pLearnSourcePathW;
    const wchar_t* pSavePathW;
    const wchar_t* pLoadPathW;
    const wchar_t* pAskQueryW;
    void* hStdOut;
    void* hStdErr;
    std::uint64_t reserved0;
};

static_assert(sizeof(GenesisContext) == 192, "GENESIS_CTX ABI size mismatch");
static_assert(offsetof(GenesisContext, conceptCount) == 0x60, "GENESIS_CTX concept_count ABI mismatch");
static_assert(offsetof(GenesisContext, hStdOut) == 0xA8, "GENESIS_CTX stdout ABI mismatch");

extern "C" {
int  Genesis_Create(GenesisContext*);
void Genesis_Destroy(GenesisContext*);
int  Genesis_LearnSource(GenesisContext*, const wchar_t*);
int  Genesis_CompactCsr(GenesisContext*);
int  Genesis_Save(GenesisContext*, const wchar_t*);
int  Genesis_Load(GenesisContext*, const wchar_t*);
int  Genesis_Query(GenesisContext*, const wchar_t*);
int  Genesis_Verify(GenesisContext*);
int  ComputeSha256(const void*, std::uint64_t, std::uint8_t*);
}

struct ContextGuard {
    GenesisContext* ctx;
    ~ContextGuard() {
        if (ctx) Genesis_Destroy(ctx);
    }
};

bool sha256KnownAnswer() {
    static constexpr std::uint8_t expected[32] = {
        0xBA,0x78,0x16,0xBF,0x8F,0x01,0xCF,0xEA,
        0x41,0x41,0x40,0xDE,0x5D,0xAE,0x22,0x23,
        0xB0,0x03,0x61,0xA3,0x96,0x17,0x7A,0x9C,
        0xB4,0x10,0xFF,0x61,0xF2,0x00,0x15,0xAD
    };
    static constexpr std::uint8_t abc[3] = {'a','b','c'};
    std::uint8_t digest[32]{};
    if (ComputeSha256(abc, 3, digest) != 0) return false;
    for (std::size_t i = 0; i < 32; ++i)
        if (digest[i] != expected[i]) return false;
    return true;
}

bool utf8ToWide(const std::string& input, std::wstring& output) {
    if (input.empty()) {
        output.clear();
        return true;
    }
    const int count = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
        static_cast<int>(input.size()), nullptr, 0);
    if (count <= 0) return false;
    output.resize(static_cast<std::size_t>(count));
    return MultiByteToWideChar(
               CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
               static_cast<int>(input.size()), output.data(), count) == count;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                static constexpr char hex[] = "0123456789abcdef";
                out += "\\u00";
                out.push_back(hex[(c >> 4) & 0xF]);
                out.push_back(hex[c & 0xF]);
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    return out;
}

void event(bool jsonMode, const char* phase, const std::string& detail) {
    if (jsonMode) {
        std::cout << "{\"engine\":\"genesis\",\"phase\":\""
                  << phase << "\",\"detail\":\""
                  << jsonEscape(detail) << "\"}\n";
    } else {
        std::cout << "[genesis] " << phase << ": " << detail << "\n";
    }
}

int fail(bool jsonMode, const char* phase, int status, const std::string& detail) {
    if (jsonMode) {
        std::cout << "{\"engine\":\"genesis\",\"phase\":\""
                  << phase << "\",\"status\":" << status
                  << ",\"ok\":false,\"detail\":\""
                  << jsonEscape(detail) << "\"}\n";
    } else {
        std::cerr << "[genesis] " << phase << " failed (" << status
                  << "): " << detail << "\n";
    }
    return 1;
}

} // namespace

static int runNativeMode(const std::string& objective,
                         const std::string& workspace,
                         bool jsonMode,
                         bool allowLearning) {
    if (objective.empty()) return fail(jsonMode, "arguments", 1, "objective is empty");

    // Fail closed before touching persisted knowledge if the native provenance
    // primitive is not the verified SHA-256 implementation.
    if (!sha256KnownAnswer())
        return fail(jsonMode, "sha256-selftest", 9,
                    "native SHA-256 known-answer test failed");

    std::wstring workspaceW;
    std::wstring objectiveW;
    if (!utf8ToWide(workspace, workspaceW) || !utf8ToWide(objective, objectiveW))
        return fail(jsonMode, "arguments", 1, "arguments are not valid UTF-8");

    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path root(workspaceW);
    root = fs::absolute(root, ec);
    if (ec || !fs::exists(root, ec) || !fs::is_directory(root, ec))
        return fail(jsonMode, "workspace", 2, "workspace does not exist");

    GenesisContext ctx{};
    // In JSON mode keep MASM diagnostics/grounded answer off stdout so the
    // host event stream remains parseable. Human mode writes Genesis output
    // directly to the normal console.
    ctx.hStdOut = GetStdHandle(jsonMode ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    ctx.hStdErr = GetStdHandle(STD_ERROR_HANDLE);

    event(jsonMode, "objective", objective);
    event(jsonMode, "workspace", root.string());

    int status = Genesis_Create(&ctx);
    if (status != 0) return fail(jsonMode, "create", status, "Genesis_Create");
    ContextGuard guard{&ctx};

    const fs::path stateDir = root / L".rawr";
    const fs::path statePath = stateDir / L"genesis_b19.ramf";

    if (fs::exists(statePath, ec) && !ec) {
        event(jsonMode, "state", "loading persistent RAMF");
        const std::wstring stateW = statePath.wstring();
        status = Genesis_Load(&ctx, stateW.c_str());
        if (status != 0) {
            // Fail closed: never overwrite a state that failed integrity/load.
            return fail(jsonMode, "load", status,
                        "persistent RAMF rejected; existing file left untouched");
        }
        status = Genesis_Verify(&ctx);
        if (status != 0)
            return fail(jsonMode, "verify", status, "loaded RAMF failed verification");
    } else {
        if (!allowLearning)
            return fail(jsonMode, "restore-only", 10,
                        "RAMF state is absent; relearning is disabled");
        fs::path sourceRoot = root / L"src";
        if (!fs::exists(sourceRoot, ec) || ec) {
            ec.clear();
            sourceRoot = root;
        }

        event(jsonMode, "learn", sourceRoot.string());
        const std::wstring sourceW = sourceRoot.wstring();
        status = Genesis_LearnSource(&ctx, sourceW.c_str());
        if (status != 0)
            return fail(jsonMode, "learn", status, "Genesis_LearnSource");

        status = Genesis_CompactCsr(&ctx);
        if (status != 0)
            return fail(jsonMode, "compact", status, "Genesis_CompactCsr");

        status = Genesis_Verify(&ctx);
        if (status != 0)
            return fail(jsonMode, "verify", status, "newly learned state failed verification");

        ec.clear();
        fs::create_directories(stateDir, ec);
        if (ec)
            return fail(jsonMode, "persist", static_cast<int>(ec.value()),
                        "could not create .rawr state directory");

        const std::wstring stateW = statePath.wstring();
        status = Genesis_Save(&ctx, stateW.c_str());
        if (status != 0)
            return fail(jsonMode, "persist", status, "Genesis_Save");
        event(jsonMode, "state", "cold-learned workspace and published persistent RAMF");
    }

    event(jsonMode, "query", objective);
    status = Genesis_Query(&ctx, objectiveW.c_str());
    if (status != 0) {
        return fail(jsonMode, "query", status,
                    "no grounded Genesis conclusion for this objective");
    }

    if (jsonMode) {
        std::cout << "{\"engine\":\"genesis\",\"phase\":\"complete\","
                     "\"status\":0,\"ok\":true,"
                     "\"concepts\":" << ctx.conceptCount
                  << ",\"edges\":" << ctx.edgeCount << "}\n";
    } else {
        std::cout << "[genesis] complete: concepts=" << ctx.conceptCount
                  << " edges=" << ctx.edgeCount << "\n";
    }
    return 0;
}

int runNative(const std::string& objective,
              const std::string& workspace,
              bool jsonMode) {
    return runNativeMode(objective, workspace, jsonMode, true);
}

int runNativeRestoreOnly(const std::string& objective,
                         const std::string& workspace,
                         bool jsonMode) {
    return runNativeMode(objective, workspace, jsonMode, false);
}

#else

int runNative(const std::string&, const std::string&, bool) {
    std::cerr << "ERROR: native Genesis requires Windows x64 + MASM build support\n";
    return 2;
}

int runNativeRestoreOnly(const std::string&, const std::string&, bool) {
    std::cerr << "ERROR: native Genesis requires Windows x64 + MASM build support\n";
    return 2;
}

#endif

} // namespace rawrxd::genesis
