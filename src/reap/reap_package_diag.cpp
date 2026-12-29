// reap_package_diag.cpp — Diagnose GPT-OSS 20B package directory rejection
// Reads header (magic, version, metadata bytes, tensor count) and footer
// (record count from last 4 bytes) to identify why PackageReader::open()
// rejects the package with "REAPSELF record directory invalid".
// Usage: reap_package_diag.exe <package.reapsc>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#ifdef _WIN32
#include <io.h>
#endif

namespace fs = std::filesystem;

static bool read_bytes(FILE* f, void* buf, size_t n) {
    return std::fread(buf, 1, n, f) == n;
}

static uint32_t read32_le(const uint8_t* b) {
    return uint32_t(b[0]) | (uint32_t(b[1]) << 8) | (uint32_t(b[2]) << 16) | (uint32_t(b[3]) << 24);
}

static uint64_t read64_le(const uint8_t* b) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= uint64_t(b[i]) << (8 * i);
    return v;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: reap_package_diag.exe <package.reapsc>\n");
        return 1;
    }
    std::string path = argv[1];

    std::error_code ec;
    if (!fs::exists(path, ec)) {
        std::fprintf(stderr, "ERROR: file not found: %s\n", path.c_str());
        return 1;
    }
    uint64_t fileSize = fs::file_size(path, ec);
    if (ec) { ec.clear(); std::fprintf(stderr, "ERROR: cannot stat file\n"); return 1; }

    std::printf("=== PACKAGE DIAGNOSTIC ===\n");
    std::printf("File: %s\n", path.c_str());
    std::printf("File size: %llu bytes (%.2f GB)\n",
        (unsigned long long)fileSize, (double)fileSize / (1024.0 * 1024.0 * 1024.0));

    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) { std::fprintf(stderr, "ERROR: cannot open file\n"); return 1; }

    // Header: magic (6) + version (4) + metadataBytes (8)
    char magic[7] = {0};
    if (!read_bytes(f, magic, 6)) { std::fprintf(stderr, "ERROR: cannot read magic\n"); return 1; }
    std::printf("Magic: %.6s\n", magic);

    uint32_t version = 0;
    uint8_t vbuf[4] = {0};
    if (!read_bytes(f, vbuf, 4)) { std::fprintf(stderr, "ERROR: cannot read version\n"); return 1; }
    version = read32_le(vbuf);
    std::printf("Version: %u\n", version);

    uint64_t metadataBytes = 0;
    uint8_t mbuf[8] = {0};
    if (!read_bytes(f, mbuf, 8)) { std::fprintf(stderr, "ERROR: cannot read metadataBytes\n"); return 1; }
    metadataBytes = read64_le(mbuf);
    std::printf("Metadata bytes: %llu\n", (unsigned long long)metadataBytes);

    // Skip metadata to get to tensor directory
    if (metadataBytes > 0) {
#ifdef _WIN32
        if (_fseeki64(f, static_cast<__int64>(metadataBytes), SEEK_CUR) != 0) {
#else
        if (std::fseek(f, static_cast<long>(metadataBytes), SEEK_CUR) != 0) {
#endif
            std::fprintf(stderr, "ERROR: cannot skip metadata\n"); return 1;
        }
    }

    // Read tensor count
    uint32_t tensorCount = 0;
    if (!read_bytes(f, vbuf, 4)) { std::fprintf(stderr, "ERROR: cannot read tensor count\n"); return 1; }
    tensorCount = read32_le(vbuf);
    std::printf("Tensor count: %u\n", tensorCount);

    // Read tensor entries (nameBytes(4) + name + blockStart(8) + blockCount(8))
    uint64_t posAfterTensors = 0;
    for (uint32_t i = 0; i < tensorCount; ++i) {
        uint32_t nameBytes = 0;
        if (!read_bytes(f, vbuf, 4)) { std::fprintf(stderr, "ERROR: cannot read nameBytes at tensor %u\n", i); return 1; }
        nameBytes = read32_le(vbuf);
        if (nameBytes > 0) {
#ifdef _WIN32
            if (_fseeki64(f, static_cast<__int64>(nameBytes), SEEK_CUR) != 0) {
#else
            if (std::fseek(f, nameBytes, SEEK_CUR) != 0) {
#endif
                std::fprintf(stderr, "ERROR: cannot skip name\n"); return 1;
            }
        }
#ifdef _WIN32
        if (_fseeki64(f, 16, SEEK_CUR) != 0) {
#else
        if (std::fseek(f, 16, SEEK_CUR) != 0) {
#endif
            std::fprintf(stderr, "ERROR: cannot skip block map\n"); return 1;
        }
    }
    posAfterTensors = static_cast<uint64_t>(_ftelli64(f));
    std::printf("Position after tensor directory: %llu\n", (unsigned long long)posAfterTensors);

    // Footer: last 4 bytes = record count (uint32_t LE)
    uint64_t footerPos = fileSize - 4;
#ifdef _WIN32
    if (_fseeki64(f, static_cast<__int64>(footerPos), SEEK_SET) != 0) {
#else
    if (std::fseek(f, static_cast<long>(footerPos), SEEK_SET) != 0) {
#endif
        std::fprintf(stderr, "ERROR: cannot seek to footer\n"); return 1;
    }
    uint8_t fbuf[4] = {0};
    if (!read_bytes(f, fbuf, 4)) { std::fprintf(stderr, "ERROR: cannot read footer\n"); return 1; }
    uint32_t recordCount32 = read32_le(fbuf);
    std::printf("Record count (from footer): %u\n", recordCount32);

    // Check directory size: recordCount32 * 29 + 4
    uint64_t expectedDirSize = 4ULL + uint64_t(recordCount32) * 29ULL;
    std::printf("Expected directory size (4 + count*29): %llu bytes\n", (unsigned long long)expectedDirSize);
    std::printf("File size >= expected dir size? %s\n",
        fileSize >= expectedDirSize ? "YES" : "NO");

    // Check if recordStart_ would be >= payloadStart_
    uint64_t recordStart = fileSize - 4 - uint64_t(recordCount32) * 29ULL;
    std::printf("Calculated recordStart_: %llu\n", (unsigned long long)recordStart);
    std::printf("Position after tensors (payloadStart_): %llu\n", (unsigned long long)posAfterTensors);
    std::printf("recordStart_ >= payloadStart_? %s\n",
        recordStart >= posAfterTensors ? "YES" : "NO");

    std::fclose(f);
    return 0;
}
