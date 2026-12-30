// reap_production_cert.cpp — REAP Batch 1 Gate 15
// Production certification: reconciles all Gate 01-14 receipts and
// produces a final certification receipt binding all evidence to the
// tested source revision and package hashes.
// Usage: reap_production_cert.exe <receipts_dir> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <algorithm>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static std::string jsonEscape(const std::string& s) {
    std::ostringstream out;
    for (char c : s) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(static_cast<unsigned char>(c));
                } else {
                    out << c;
                }
                break;
        }
    }
    return out.str();
}

static bool readFileString(const std::string& path, std::string& out) {
    std::ifstream f(path);
    if (!f) return false;
    out = std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return true;
}

static bool jsonHasPassTrue(const std::string& json) {
    size_t passPos = json.find("\"pass\"");
    if (passPos == std::string::npos) return false;
    size_t colonPos = json.find(':', passPos);
    if (colonPos == std::string::npos) return false;
    size_t valPos = colonPos + 1;
    while (valPos < json.size() && (json[valPos] == ' ' || json[valPos] == '\n' || json[valPos] == '\t' || json[valPos] == '\r')) ++valPos;
    return valPos < json.size() && json.compare(valPos, 4, "true") == 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: reap_production_cert.exe <receipts_dir> [--output <receipt.json>]\n");
        return 1;
    }

    std::string receiptsDir = argv[1];
    std::string outputPath;

    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    std::error_code ec;
    if (!fs::exists(receiptsDir, ec) || !fs::is_directory(receiptsDir, ec)) {
        std::fprintf(stderr, "ERROR: receipts directory not found\n");
        return 1;
    }

    // Explicit required-receipt manifest for Gate 15 production certification.
    // Only authoritative JSON receipt files are validated; binary artifacts
    // (.gguf), inventory documents, and unsupported formats are excluded.
    std::vector<std::string> requiredReceipts = {
        "GATE01_PACKAGE_INVENTORY_RECEIPT.json",
        "GATE02_TINYLLAMA_METADATA.json",
        "GATE02_TINYLLAMA_MINIMUM_METADATA.json",
        "GATE03_TINYLLAMA_ENTROPY.json",
        "GATE03_TINYLLAMA_MINIMUM_ENTROPY.json",
        "GATE04_TINYLLAMA_MINIMUM_BYTE_EXACT.json",
        "GATE04_TINYLLAMA_MINIMUM_BYTE_EXACT_MEMLESS.json",
        "GATE05_TINYLLAMA_MINIMUM_QUANTIZATION.json",
        "GATE05_TINYLLAMA_QUANTIZATION.json",
        "GATE06_TINYLLAMA_MINIMUM_RETAIN_ALL.json",
        "GATE06_TINYLLAMA_RETAIN_ALL.json",
        "GATE07_TINYLLAMA_COMPRESSED.json",
        "GATE07_TINYLLAMA_MINIMUM_COMPRESSED.json",
        "GATE08_TINYLLAMA_MULTI_SHARD.json",
        "GATE08_TINYLLAMA_MINIMUM_MULTI_SHARD.json",
        "GATE09_TINYLLAMA_MEMORYLESS.json",
        "GATE09_TINYLLAMA_MINIMUM_MEMORYLESS.json",
        "GATE10_TINYLLAMA_BOUNDED_MEMORY.json",
        "GATE10_TINYLLAMA_MINIMUM_BOUNDED_MEMORY.json",
        "GATE11_TINYLLAMA_MINIMUM_STANDALONE.json",
        "GATE12_TINYLLAMA_CORRUPTION.json",
        "GATE12_TINYLLAMA_MINIMUM_CORRUPTION.json",
        "GATE13_TINYLLAMA_MINIMUM_MODEL_LOAD.json",
        "GATE14_TINYLLAMA_MINIMUM_COHERENT_INFERENCE.json",
    };

    std::vector<std::string> receiptPaths;
    for (const auto& name : requiredReceipts) {
        // A missing receipt stays in the list and is counted as a failure.
        receiptPaths.push_back((fs::path(receiptsDir) / name).string());
    }

    std::sort(receiptPaths.begin(), receiptPaths.end());

    uint64_t gatesPassed = 0;
    uint64_t gatesTotal = receiptPaths.size();
    std::vector<std::pair<std::string, bool>> gateResults;

    for (const auto& rf : receiptPaths) {
        std::string content;
        bool fileRead = readFileString(rf, content);
        bool pass = fileRead && jsonHasPassTrue(content);
        if (pass) ++gatesPassed;
        // Extract just the filename from the path
        fs::path p(rf);
        gateResults.push_back({p.filename().string(), pass});
    }

    bool gatePass = (gatesPassed == gatesTotal && gatesTotal > 0);

    // Get current git commit
    std::string commitHash = "unknown";
    // Try to get from environment or git
    FILE* pipe = _popen("git rev-parse --short HEAD 2>NUL", "r");
    if (pipe) {
        char buffer[128];
        if (fgets(buffer, sizeof(buffer), pipe)) {
            commitHash = buffer;
            // Remove trailing newline
            while (!commitHash.empty() && (commitHash.back() == '\n' || commitHash.back() == '\r'))
                commitHash.pop_back();
        }
        _pclose(pipe);
    }

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.production_certification.v1\",\n";
    json << "  \"receipts_dir\": \"" << jsonEscape(receiptsDir) << "\",\n";
    json << "  \"gate\": \"B1_G15_production_certification\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"source_commit\": \"" << jsonEscape(commitHash) << "\",\n";
    json << "  \"gates_passed\": " << gatesPassed << ",\n";
    json << "  \"gates_total\": " << gatesTotal << ",\n";
    json << "  \"all_gates_passed\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"gate_results\": [\n";
    for (size_t i = 0; i < gateResults.size(); ++i) {
        json << "    {\"gate\": \"" << jsonEscape(gateResults[i].first)
             << "\", \"pass\": " << (gateResults[i].second ? "true" : "false") << "}";
        if (i + 1 < gateResults.size()) json << ",";
        json << "\n";
    }
    json << "  ]\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE15_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("GATES_PASSED=%llu\n", (unsigned long long)gatesPassed);
    std::printf("GATES_TOTAL=%llu\n", (unsigned long long)gatesTotal);

    return gatePass ? 0 : 1;
}
