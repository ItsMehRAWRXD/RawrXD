#pragma once

#include <cstdint>
#include <string>
#include <vector>

/**
 * @struct CodeDirectory
 * @brief Apple CodeDirectory structure for Mach-O code signing.
 *
 * Contains SHA-256 hashes of code pages, special slot hashes
 * (requirements, entitlements), and metadata about the signed code.
 */
struct CodeDirectory {
    static constexpr uint32_t MAGIC = 0xfade0c00;
    static constexpr uint32_t VERSION = 0x20200;
    static constexpr uint8_t HASH_TYPE = 1;      // SHA-256
    static constexpr uint8_t HASH_SIZE = 32;     // SHA-256 = 32 bytes
    static constexpr uint8_t PAGE_SIZE_LOG2 = 12; // 4096 bytes

    uint32_t magic = MAGIC;
    uint32_t length = 0;
    uint32_t version = VERSION;
    uint32_t flags = 0x00000100; // CS_KILL + CS_HARD (runtime enforcement)
    uint32_t hashOffset = 0;
    uint32_t identOffset = 0;
    uint32_t nSpecialSlots = 4;   // index, requirements, entitlements, death
    uint32_t nCodeSlots = 0;
    uint32_t codeLimit = 0;
    uint8_t hashSize = HASH_SIZE;
    uint8_t hashType = HASH_TYPE;
    uint8_t spare1 = 0;
    uint8_t pageSize = PAGE_SIZE_LOG2;
    uint32_t spare2 = 0;
    uint32_t scatterOffset = 0;
    uint32_t teamOffset = 0;

    std::string identifier;                       // null-terminated string
    std::vector<uint8_t> specialSlotHashes;       // nSpecialSlots * hashSize
    std::vector<uint8_t> codeSlotHashes;          // nCodeSlots * hashSize

    // Slot indices
    static constexpr uint32_t SLOT_INDEX = 0;
    static constexpr uint32_t SLOT_REQUIREMENTS = 1;
    static constexpr uint32_t SLOT_ENTITLEMENTS = 2;
    static constexpr uint32_t SLOT_DEATH_ENTITLEMENTS = 3;
};

/**
 * @class CodeDirectoryBuilder
 * @brief Builds a SHA-256 CodeDirectory from Mach-O executable data.
 */
class CodeDirectoryBuilder {
public:
    CodeDirectoryBuilder() = default;

    // Build CodeDirectory from raw Mach-O executable bytes
    CodeDirectory build(const std::vector<uint8_t>& machoData,
                        const std::string& identifier,
                        uint32_t codeLimit = 0);

    // Serialize CodeDirectory to binary blob
    std::vector<uint8_t> serialize(const CodeDirectory& cd) const;

    // Get the size of a code page
    static constexpr uint32_t pageSize() { return 4096; }

    // Number of code pages for a given code limit
    static uint32_t numCodePages(uint32_t codeLimit) {
        return (codeLimit + pageSize() - 1) / pageSize();
    }

    // SHA-256 hash (public for testing and use by other components)
    static std::vector<uint8_t> sha256(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> sha256Page(const std::vector<uint8_t>& data,
                                            uint32_t offset, uint32_t size);

private:
};
