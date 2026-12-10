#include "code_directory.h"
#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <vector>
#include <string>
#include <cstring>
#include <algorithm>
#include <stdexcept>

#pragma comment(lib, "bcrypt.lib")

// ============================================================================
// SHA-256 via Windows CNG (BCrypt) - part of Windows SDK, no third-party libs
// ============================================================================

namespace {

std::vector<uint8_t> sha256DigestCNG(const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != 0) throw std::runtime_error("BCryptOpenAlgorithmProvider failed");

    DWORD hashLength = 0;
    status = BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)&hashLength, sizeof(hashLength), &hashLength, 0);
    if (status != 0) throw std::runtime_error("BCryptGetProperty failed");

    status = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    if (status != 0) throw std::runtime_error("BCryptCreateHash failed");

    status = BCryptHashData(hHash, (PUCHAR)data.data(), (ULONG)data.size(), 0);
    if (status != 0) throw std::runtime_error("BCryptHashData failed");

    std::vector<uint8_t> result(hashLength);
    status = BCryptFinishHash(hHash, result.data(), hashLength, 0);
    if (status != 0) throw std::runtime_error("BCryptFinishHash failed");

    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    return result;
}

} // namespace

std::vector<uint8_t> CodeDirectoryBuilder::sha256(const std::vector<uint8_t>& data) {
    return sha256DigestCNG(data);
}

std::vector<uint8_t> CodeDirectoryBuilder::sha256Page(const std::vector<uint8_t>& data,
                                                       uint32_t offset, uint32_t size) {
    std::vector<uint8_t> page(data.begin() + offset, data.begin() + offset + size);
    return sha256DigestCNG(page);
}

CodeDirectory CodeDirectoryBuilder::build(const std::vector<uint8_t>& machoData,
                                           const std::string& identifier,
                                           uint32_t codeLimit) {
    CodeDirectory cd;

    if (codeLimit == 0) {
        codeLimit = static_cast<uint32_t>(machoData.size());
    }
    cd.codeLimit = codeLimit;

    cd.nCodeSlots = numCodePages(codeLimit);
    cd.nSpecialSlots = 4;
    cd.hashOffset = 52;
    cd.identOffset = cd.hashOffset;
    cd.identifier = identifier;

    // Compute code page hashes
    for (uint32_t i = 0; i < cd.nCodeSlots; i++) {
        uint32_t off = i * pageSize();
        uint32_t remaining = codeLimit - off;
        if (remaining == 0) break;
        uint32_t pageSz = (remaining >= pageSize()) ? pageSize() : remaining;

        std::vector<uint8_t> pageData(machoData.begin() + off,
                                      machoData.begin() + off + pageSz);
        auto hash = sha256DigestCNG(pageData);
        cd.codeSlotHashes.insert(cd.codeSlotHashes.end(), hash.begin(), hash.end());
    }

    return cd;
}

std::vector<uint8_t> CodeDirectoryBuilder::serialize(const CodeDirectory& cd) const {
    std::vector<uint8_t> blob;

    auto w32le = [&blob](uint32_t v) {
        for (int i = 0; i < 4; i++) blob.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
    };
    auto w8 = [&blob](uint8_t v) { blob.push_back(v); };

    // Header
    w32le(cd.magic);
    size_t lengthPos = blob.size();
    w32le(0); // placeholder
    w32le(cd.version);
    w32le(cd.flags);
    w32le(cd.hashOffset);
    w32le(cd.identOffset);
    w32le(cd.nSpecialSlots);
    w32le(cd.nCodeSlots);
    w32le(cd.codeLimit);
    w8(cd.hashSize);
    w8(cd.hashType);
    w8(cd.spare1);
    w8(cd.pageSize);
    w32le(cd.spare2);
    w32le(cd.scatterOffset);
    w32le(cd.teamOffset);

    // Identifier string (null-terminated)
    for (char c : cd.identifier) blob.push_back(static_cast<uint8_t>(c));
    blob.push_back(0);

    // Special slot hashes (placeholder zeros)
    for (uint32_t i = 0; i < cd.nSpecialSlots; i++) {
        for (uint32_t j = 0; j < cd.hashSize; j++) blob.push_back(0);
    }

    // Code slot hashes
    blob.insert(blob.end(), cd.codeSlotHashes.begin(), cd.codeSlotHashes.end());

    // Set length
    uint32_t totalLength = static_cast<uint32_t>(blob.size());
    for (int i = 0; i < 4; i++) {
        blob[lengthPos + i] = static_cast<uint8_t>((totalLength >> (8 * i)) & 0xff);
    }

    return blob;
}
