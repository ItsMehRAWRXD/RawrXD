#include "code_signature.h"
#include <algorithm>

void CSSuperBlobBuilder::addBlob(uint32_t type, const std::vector<uint8_t>& data) {
    m_blobs.emplace_back(type, data);
}

void CSSuperBlobBuilder::setCodeDirectory(const std::vector<uint8_t>& cdData) {
    m_blobs.emplace_back(CS_SLOT_CODEDIRECTORY, cdData);
}

void CSSuperBlobBuilder::setEntitlements(const std::vector<uint8_t>& entData) {
    m_blobs.emplace_back(CS_SLOT_ENTITLEMENTS, entData);
}

void CSSuperBlobBuilder::setRequirements(const std::vector<uint8_t>& reqData) {
    m_blobs.emplace_back(CS_SLOT_REQUIREMENTS, reqData);
}

std::vector<uint8_t> CSSuperBlobBuilder::serialize() const {
    std::vector<uint8_t> blob;

    auto w32le = [&blob](uint32_t v) {
        for (int i = 0; i < 4; i++) blob.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
    };

    // Header: magic(4) + length(4, placeholder) + count(4)
    w32le(CSSuperBlob::MAGIC);
    size_t lengthPos = blob.size();
    w32le(0); // placeholder
    w32le(static_cast<uint32_t>(m_blobs.size()));

    // Index entries: type(4) + offset(4) each
    size_t indexSize = m_blobs.size() * 8;
    uint32_t dataStart = static_cast<uint32_t>(8 + indexSize); // header(8) + index

    // Write index entries (offsets relative to start of SuperBlob)
    for (const auto& [type, data] : m_blobs) {
        w32le(type);
        w32le(dataStart);
        dataStart += static_cast<uint32_t>(data.size());
    }

    // Write blob data
    for (const auto& [type, data] : m_blobs) {
        blob.insert(blob.end(), data.begin(), data.end());
    }

    // Set total length
    uint32_t totalLength = static_cast<uint32_t>(blob.size());
    for (int i = 0; i < 4; i++) {
        blob[lengthPos + i] = static_cast<uint8_t>((totalLength >> (8 * i)) & 0xff);
    }

    return blob;
}

// ============================================================================
// Minimal requirements blob
// Apple requirements format:
//   CSMAGIC_REQUIREMENTS = 0xfade0c02
//   Version 1
//   Size of entire requirements blob
//   Followed by requirement expressions in a bytecode-like format
// ============================================================================

std::vector<uint8_t> makeMinimalRequirements() {
    std::vector<uint8_t> req;

    // Magic: 0xfade0c02 (CSMAGIC_REQUIREMENTS)
    uint32_t magic = 0xfade0c02;
    for (int i = 0; i < 4; i++) req.push_back(static_cast<uint8_t>((magic >> (8 * i)) & 0xff));

    // Version: 1
    uint32_t version = 1;
    for (int i = 0; i < 4; i++) req.push_back(static_cast<uint8_t>((version >> (8 * i)) & 0xff));

    // Size placeholder (4 bytes)
    size_t sizePos = req.size();
    uint32_t sizePlaceholder = 0;
    for (int i = 0; i < 4; i++) req.push_back(static_cast<uint8_t>((sizePlaceholder >> (8 * i)) & 0xff));

    // Requirement expression:
    // For a minimal requirement that accepts any code signed by a trusted anchor:
    //   identifier "com.apple.anonymous" && anchor trusted
    // But for simplicity, we use: anchor trusted (accept any trusted signature)
    
    // Requirement opcodes (simplified):
    // kCSReqAnd = 0x01, kCSReqOr = 0x02, kCSReqNot = 0x03
    // kCSReqIdentifier = 0x04, kCSReqCertGeneric = 0x0E, kCSReqCertGenericValue = 0x0F
    // kCSReqAnchorTrusted = 0x0E (simplified)
    
    // Minimal: anchor trusted (just accept any valid anchor-trusted signature)
    // This is represented as: kCSReqAnchorTrusted (0x0E)
    req.push_back(0x0E); // anchor trusted

    // Set size
    uint32_t totalSize = static_cast<uint32_t>(req.size());
    for (int i = 0; i < 4; i++) {
        req[sizePos + i] = static_cast<uint8_t>((totalSize >> (8 * i)) & 0xff);
    }

    return req;
}

// ============================================================================
// Minimal entitlements plist
// ============================================================================

std::vector<uint8_t> makeMinimalEntitlements(const std::string& appIdentifier) {
    std::string plist =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n"
        "<dict>\n"
        "    <key>application-identifier</key>\n"
        "    <string>" + appIdentifier + "</string>\n"
        "    <key>com.apple.developer.team-identifier</key>\n"
        "    <string>TEAMID</string>\n"
        "    <key>get-task-allow</key>\n"
        "    <false/>\n"
        "</dict>\n"
        "</plist>\n";

    return std::vector<uint8_t>(plist.begin(), plist.end());
}
