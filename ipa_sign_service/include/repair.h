#pragma once

#include <string>
#include <vector>
#include <filesystem>
#include <map>

namespace fs = std::filesystem;

/**
 * @struct RepairResult
 * @brief Result of applying the repair engine to an unsigned app bundle.
 */
struct RepairResult {
    bool repaired = false;
    bool structurallyComplete = false;

    // What was found/repaired
    bool payloadDirCreated = false;
    bool appBundleDirCreated = false;
    bool infoPlistCreated = false;
    bool executableFound = false;
    bool executablePlaced = false;
    bool codeSignatureDirCreated = false;
    bool mobileprovisionPlaceholderCreated = false;

    // Defects that remain (require cryptographic signing / provisioning)
    bool missingCodeSignature = true;
    bool missingMobileprovision = true;
    bool missingCodeResources = true;
    bool missingEntitlements = true;

    // Messages
    std::vector<std::string> repairs;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;

    // Identified app info
    std::string bundlePath;      // e.g. "Payload/Demo.app/"
    std::string bundleIdentifier;
    std::string bundleExecutable;
};

/**
 * @class UnsignedAppRepairEngine
 * @brief Repairs structural defects in an unsigned iOS app bundle.
 *
 * Does NOT perform cryptographic signing (Moves 06-08). Instead it ensures
 * the directory structure, Info.plist, executable placement, and placeholder
 * files are correct so that subsequent signing steps can proceed.
 */
class UnsignedAppRepairEngine {
public:
    explicit UnsignedAppRepairEngine(const fs::path& root);

    // Analyze the app bundle without modifying anything
    RepairResult inspect() const;

    // Apply repairs to the directory tree
    RepairResult repair();

    // Pack the repaired directory into a stored-method IPA ZIP
    bool packIPA(const fs::path& outputIPA) const;

private:
    fs::path m_root;
};
