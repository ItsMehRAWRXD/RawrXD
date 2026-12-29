// reap_package_inventory.cpp — REAP Batch 1 Gate 01
// Package inventory reconciliation: catalogs all .reapsc/.reap.json packages,
// validates manifest-package pairing, checks for orphans, emits receipt.
// Usage: reap_package_inventory.exe <scan-dir> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// Escape a string for safe inclusion as a JSON string value.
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

struct PackageEntry {
    std::string path;
    std::string basename;
    uint64_t sizeBytes = 0;
    bool hasManifest = false;
    std::string manifestPath;
    uint64_t manifestSizeBytes = 0;
    bool valid = false;
    std::string error;
    bool manifestValid = false;
};

static bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Canonical package stem: strip .reapsc for packages, strip .reap.json for manifests.
static std::string stem(const std::string& p) {
    fs::path fp(p);
    std::string s = fp.stem().string();
    // For ".reap.json" files, fs::stem() strips ".json" leaving ".reap".
    if (endsWith(s, ".reap")) s.resize(s.size() - 5);
    return s;
}

// Minimal JSON validation: checks that the file begins with '{' and contains
// at least one key-value pair. Fail-closed: invalid manifest = orphan.
static bool manifestIsValidJson(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string content((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
    // Trim leading whitespace.
    size_t pos = content.find_first_not_of(" \t\r\n");
    if (pos == std::string::npos || content[pos] != '{') return false;
    // Must contain at least one quoted key.
    return content.find('"', pos + 1) != std::string::npos;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: reap_package_inventory.exe <scan-dir> [--output <receipt.json>]\n");
        return 1;
    }

    std::string scanDir = argv[1];
    std::string outputPath;

    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    std::error_code ec;
    if (!fs::exists(scanDir, ec)) {
        std::fprintf(stderr, "ERROR: scan directory does not exist: %s\n", scanDir.c_str());
        return 1;
    }
    if (!fs::is_directory(scanDir, ec)) {
        std::fprintf(stderr, "ERROR: scan path is not a directory: %s\n", scanDir.c_str());
        return 1;
    }

    // Collect all .reapsc and .reap.json files recursively.
    std::vector<PackageEntry> reapscPackages;
    std::vector<PackageEntry> manifestPackages;
    std::set<std::string> reapscStems;
    std::map<std::string, std::vector<size_t>> manifestStems; // stem -> indices

    for (const auto& entry : fs::recursive_directory_iterator(scanDir, ec)) {
        if (ec) { ec.clear(); continue; }
        if (!entry.is_regular_file()) continue;
        std::string path = entry.path().string();
        if (endsWith(path, ".reapsc")) {
            PackageEntry pe;
            pe.path = path;
            pe.basename = fs::path(path).filename().string();
            pe.sizeBytes = fs::file_size(path, ec);
            if (ec) { ec.clear(); pe.error = "cannot read size"; }
            reapscPackages.push_back(pe);
            reapscStems.insert(stem(path));
        } else if (endsWith(path, ".reap.json")) {
            PackageEntry pe;
            pe.path = path;
            pe.basename = fs::path(path).filename().string();
            pe.sizeBytes = fs::file_size(path, ec);
            if (ec) { ec.clear(); pe.error = "cannot read size"; }
            pe.manifestValid = manifestIsValidJson(path);
            manifestPackages.push_back(pe);
            manifestStems[stem(path)].push_back(manifestPackages.size() - 1);
        }
    }

    // Pair packages with manifests by stem.
    // Reject ambiguous associations: a stem with multiple manifests cannot
    // be unambiguously bound to a single package.
    for (auto& pe : reapscPackages) {
        const auto pstem = stem(pe.path);
        auto mit = manifestStems.find(pstem);
        pe.hasManifest = (mit != manifestStems.end() && !mit->second.empty());
        if (pe.hasManifest) {
            // Reject ambiguous: multiple manifests for same stem.
            if (mit->second.size() > 1) {
                pe.error = "ambiguous manifest association";
                pe.hasManifest = false;
            } else {
                size_t idx = mit->second.front();
                const auto& mp = manifestPackages[idx];
                pe.manifestPath = mp.path;
                pe.manifestSizeBytes = mp.sizeBytes;
                pe.valid = pe.sizeBytes > 0 && mp.manifestValid && mp.sizeBytes > 0;
                pe.manifestValid = mp.manifestValid;
            }
        } else {
            pe.valid = false;
        }
    }

    // Check manifests without packages (orphaned manifests).
    std::vector<PackageEntry> orphanedManifests;
    std::set<std::string> pairedManifestStems;
    for (const auto& pp : reapscPackages) {
        if (pp.hasManifest) pairedManifestStems.insert(stem(pp.path));
    }
    for (const auto& mp : manifestPackages) {
        if (pairedManifestStems.count(stem(mp.path)) == 0) {
            orphanedManifests.push_back(mp);
        }
    }

    // Check packages without manifests (orphaned packages).
    std::vector<PackageEntry> orphanedPackages;
    for (const auto& pp : reapscPackages) {
        if (!pp.hasManifest) {
            orphanedPackages.push_back(pp);
        }
    }

    // Summary.
    uint64_t totalPackageBytes = 0;
    uint64_t totalManifestBytes = 0;
    uint64_t validPairedPackages = 0;
    for (const auto& pp : reapscPackages) {
        totalPackageBytes += pp.sizeBytes;
        if (pp.valid) ++validPairedPackages;
    }
    for (const auto& mp : manifestPackages) totalManifestBytes += mp.sizeBytes;

    // Formal gate: at least one package AND at least one valid paired
    // package+manifest. Discovery alone is insufficient.
    bool gatePass = !reapscPackages.empty() && validPairedPackages > 0;

    // Emit receipt.
    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.package_inventory.v1\",\n";
    json << "  \"scan_dir\": \"" << jsonEscape(scanDir) << "\",\n";
    json << "  \"gate\": \"B1_G01_package_inventory_reconciliation\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"summary\": {\n";
    json << "    \"reapsc_packages\": " << reapscPackages.size() << ",\n";
    json << "    \"manifest_packages\": " << manifestPackages.size() << ",\n";
    json << "    \"paired_packages\": " << validPairedPackages << ",\n";
    json << "    \"orphaned_packages\": " << orphanedPackages.size() << ",\n";
    json << "    \"orphaned_manifests\": " << orphanedManifests.size() << ",\n";
    json << "    \"total_package_bytes\": " << totalPackageBytes << ",\n";
    json << "    \"total_manifest_bytes\": " << totalManifestBytes << "\n";
    json << "  },\n";

    json << "  \"packages\": [\n";
    for (size_t i = 0; i < reapscPackages.size(); ++i) {
        const auto& p = reapscPackages[i];
        json << "    {\n";
        json << "      \"path\": \"" << jsonEscape(p.path) << "\",\n";
        json << "      \"size_bytes\": " << p.sizeBytes << ",\n";
        json << "      \"has_manifest\": " << (p.hasManifest ? "true" : "false") << ",\n";
        if (!p.manifestPath.empty())
            json << "      \"manifest_path\": \"" << jsonEscape(p.manifestPath) << "\",\n";
        if (!p.manifestPath.empty())
            json << "      \"manifest_size_bytes\": " << p.manifestSizeBytes << ",\n";
        json << "      \"valid\": " << (p.valid ? "true" : "false");
        if (!p.error.empty())
            json << ",\n      \"error\": \"" << jsonEscape(p.error) << "\"";
        json << "\n";
        json << "    }";
        if (i + 1 < reapscPackages.size()) json << ",";
        json << "\n";
    }
    json << "  ],\n";

    json << "  \"orphaned_packages\": [\n";
    for (size_t i = 0; i < orphanedPackages.size(); ++i) {
        json << "    \"" << jsonEscape(orphanedPackages[i].path) << "\"";
        if (i + 1 < orphanedPackages.size()) json << ",";
        json << "\n";
    }
    json << "  ],\n";

    json << "  \"orphaned_manifests\": [\n";
    for (size_t i = 0; i < orphanedManifests.size(); ++i) {
        json << "    \"" << jsonEscape(orphanedManifests[i].path) << "\"";
        if (i + 1 < orphanedManifests.size()) json << ",";
        json << "\n";
    }
    json << "  ],\n";

    json << "  \"pmi\": \"0\"\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        if (!out) {
            std::fprintf(stderr, "ERROR: cannot write output: %s\n", outputPath.c_str());
            return 1;
        }
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE01_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("ORPHANED_PACKAGES=%zu\n", orphanedPackages.size());
    std::printf("ORPHANED_MANIFESTS=%zu\n", orphanedManifests.size());
    return gatePass ? 0 : 1;
}
