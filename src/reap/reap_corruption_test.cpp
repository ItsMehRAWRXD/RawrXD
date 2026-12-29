// reap_corruption_test.cpp — REAP Batch 1 Gate 12
// Corruption rejection: creates corrupted package variants and verifies
// PackageReader::open() rejects them safely without crashes or undefined behavior.
// Usage: reap_corruption_test.exe <valid_package.reapsc> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "deep2/ReapSelfContainedCodec.hpp"

namespace fs = std::filesystem;
using namespace Deep2::ReapSelf;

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

struct CorruptionTest {
    std::string name;
    std::function<void(std::vector<uint8_t>&)> corrupt;
    bool expectedReject;
};

static std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

static bool writeFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(data.data()), data.size());
    return f.good();
}

static bool tryOpen(const std::vector<uint8_t>& data, std::string& error) {
    // Write to temp file
    std::string tmpPath = fs::temp_directory_path().string() + "/reap_corrupt_test.reapsc";
    if (!writeFile(tmpPath, data)) {
        error = "cannot write temp file";
        return false;
    }

    PackageReader reader;
    bool ok = reader.open(tmpPath, error);
    reader.close();

    // Clean up
    std::error_code ec;
    fs::remove(tmpPath, ec);

    return ok;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
            "Usage: reap_corruption_test.exe <valid_package.reapsc> [--output <receipt.json>]\n");
        return 1;
    }

    std::string packagePath = argv[1];
    std::string outputPath;

    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    auto data = readFile(packagePath);
    if (data.empty()) {
        std::fprintf(stderr, "ERROR: package is empty\n");
        return 1;
    }

    uint64_t packageSize = data.size();

    std::vector<CorruptionTest> tests = {
        {"valid_package", [](std::vector<uint8_t>&){}, false},
        {"truncated_half", [&](std::vector<uint8_t>& d) {
            d.resize(d.size() / 2);
        }, true},
        {"truncated_quarter", [&](std::vector<uint8_t>& d) {
            d.resize(d.size() / 4);
        }, true},
        {"bad_magic", [&](std::vector<uint8_t>& d) {
            if (d.size() >= 6) { d[0] = 'X'; d[1] = 'X'; d[2] = 'X'; d[3] = 'X'; d[4] = 'X'; d[5] = 'X'; }
        }, true},
        {"corrupted_footer", [&](std::vector<uint8_t>& d) {
            if (d.size() >= 8) {
                // Overwrite last 4 bytes (record count) with large value
                uint32_t badCount = 0xFFFFFFFF;
                std::memcpy(d.data() + d.size() - 4, &badCount, 4);
            }
        }, true},
        {"zero_length", [](std::vector<uint8_t>& d) {
            d.clear();
        }, true},
        {"single_byte", [](std::vector<uint8_t>& d) {
            d.resize(1);
        }, true},
    };

    std::vector<std::pair<std::string, bool>> results;

    for (const auto& test : tests) {
        auto testData = data;
        test.corrupt(testData);

        std::string error;
        bool opened = tryOpen(testData, error);
        bool rejected = !opened;

        results.push_back({test.name, rejected == test.expectedReject});

        std::printf("  %s: opened=%d rejected=%d expected=%d %s\n",
            test.name.c_str(), opened ? 1 : 0, rejected ? 1 : 0,
            test.expectedReject ? 1 : 0,
            (rejected == test.expectedReject) ? "PASS" : "FAIL");
    }

    uint64_t passed = 0;
    uint64_t total = results.size();
    for (const auto& r : results) {
        if (r.second) ++passed;
    }

    bool gatePass = (passed == total);

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.corruption_rejection.v1\",\n";
    json << "  \"package\": \"" << jsonEscape(packagePath) << "\",\n";
    json << "  \"package_size_bytes\": " << packageSize << ",\n";
    json << "  \"gate\": \"B1_G12_corruption_rejection\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"tests_passed\": " << passed << ",\n";
    json << "  \"tests_total\": " << total << ",\n";
    json << "  \"tests\": [\n";
    for (size_t i = 0; i < results.size(); ++i) {
        json << "    {\"name\": \"" << jsonEscape(results[i].first)
             << "\", \"pass\": " << (results[i].second ? "true" : "false") << "}";
        if (i + 1 < results.size()) json << ",";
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

    std::printf("GATE12_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("TESTS_PASSED=%llu\n", (unsigned long long)passed);
    std::printf("TESTS_TOTAL=%llu\n", (unsigned long long)total);

    return gatePass ? 0 : 1;
}
