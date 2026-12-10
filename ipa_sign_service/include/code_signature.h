#pragma once

#include <cstdint>
#include <string>
#include <vector>

/**
 * @struct CSSuperBlob
 * @brief Apple Code Signing SuperBlob - top-level container for embedded signatures.
 *
 * The SuperBlob contains an index of sub-blobs (CodeDirectory, Requirements,
 * Entitlements, etc.) followed by the blob data itself.
 */
struct CSSuperBlob {
    static constexpr uint32_t MAGIC = 0xfade0cc0;

    uint32_t magic = MAGIC;
    uint32_t length = 0;
    uint32_t count = 0;

    // Index entries (count entries, each 8 bytes)
    struct IndexEntry {
        uint32_t type;   // blob type
        uint32_t offset; // offset from start of SuperBlob to blob data
    };
    std::vector<IndexEntry> index;

    // Blob data (concatenated after index)
    std::vector<uint8_t> blobData;
};

/**
 * @enum CS blob types
 */
enum CS_BlobType : uint32_t {
    CS_SLOT_CODEDIRECTORY = 0,
    CS_SLOT_INFOSLOT = 1,
    CS_SLOT_REQUIREMENTS = 2,
    CS_SLOT_RESOURCEDIR = 3,
    CS_SLOT_APPLICATION = 4,
    CS_SLOT_ENTITLEMENTS = 5,
    CS_SLOT_REQUIREMENTS2 = 10,
    CS_SLOT_DYLD_ENVIRONMENT = 11,
    CS_SLOT_DYLD_INFO = 12,
};

/**
 * @struct CSSuperBlobBuilder
 * @brief Builds a CS SuperBlob from components.
 */
class CSSuperBlobBuilder {
public:
    CSSuperBlobBuilder() = default;

    // Add a blob to the SuperBlob
    void addBlob(uint32_t type, const std::vector<uint8_t>& data);

    // Set the CodeDirectory blob (from Move 06)
    void setCodeDirectory(const std::vector<uint8_t>& cdData);

    // Set the entitlements blob
    void setEntitlements(const std::vector<uint8_t>& entData);

    // Set the requirements blob
    void setRequirements(const std::vector<uint8_t>& reqData);

    // Serialize the complete SuperBlob
    std::vector<uint8_t> serialize() const;

private:
    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> m_blobs;
};

/**
 * @brief Create a minimal requirements blob.
 * Requirements specify what code is allowed to run.
 * A minimal requirement: "anchor trusted" (accept any code signed by a trusted anchor).
 */
std::vector<uint8_t> makeMinimalRequirements();

/**
 * @brief Create a minimal entitlements plist.
 * Entitlements specify app capabilities (keychain, push notifications, etc.).
 */
std::vector<uint8_t> makeMinimalEntitlements(const std::string& appIdentifier);
