#pragma once
// Load-time model integrity check against a SHA-256 manifest.
//
// A manifest uses sha256sum lines: "<64 hex digits>  <file name>". It is read
// from RAWRXD_MODEL_MANIFEST when set, otherwise from "<model>.sha256" when that
// sidecar exists. Every listed file must match, and the model being loaded must
// be listed. Without a manifest the check is skipped.
#include "deep2_sha256.hpp"

#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace deep2 {

inline bool verifyModelIntegrity(const std::string& modelPath, std::string& error) {
    namespace fs = std::filesystem;
    error.clear();
    std::error_code ec;
    fs::path manifest;
    if (const char* configured = std::getenv("RAWRXD_MODEL_MANIFEST"); configured && *configured) {
        manifest = configured;
    } else {
        manifest = fs::path(modelPath + ".sha256");
        if (!fs::exists(manifest, ec)) return true;
    }
    std::ifstream in(manifest);
    if (!in) {
        error = "cannot read model manifest " + manifest.string();
        return false;
    }
    const fs::path model = fs::weakly_canonical(modelPath, ec);
    const fs::path base = model.parent_path();
    bool listed = false;
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (line.size() < 66 || line[64] != ' ') {
            error = "malformed model manifest line: " + line;
            return false;
        }
        std::string expected = line.substr(0, 64);
        for (char& c : expected) {
            if (!std::isxdigit(static_cast<unsigned char>(c))) {
                error = "malformed SHA-256 in model manifest";
                return false;
            }
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        size_t start = 64;
        while (start < line.size() && (line[start] == ' ' || line[start] == '*')) ++start;
        const fs::path file = fs::weakly_canonical(base / line.substr(start), ec);
        if (ec || !fs::is_regular_file(file, ec)) {
            error = "model manifest entry missing: " + file.string();
            return false;
        }
        std::array<uint8_t, 32> digest{};
        if (!sha256_file(file.string(), digest)) {
            error = "cannot hash " + file.string();
            return false;
        }
        if (hex32(digest) != expected) {
            error = "hash mismatch for " + file.string();
            return false;
        }
        if (fs::equivalent(file, model, ec)) listed = true;
    }
    if (!listed) {
        error = "model is not listed in manifest " + manifest.string();
        return false;
    }
    return true;
}

}  // namespace deep2
