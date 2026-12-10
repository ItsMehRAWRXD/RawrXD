#include "repair.h"
#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;

static std::string readTextFile(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + p.string());
    return std::string(std::istreambuf_iterator<char>(f), {});
}

static std::vector<uint8_t> readBinaryFile(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + p.string());
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), {});
}

static bool writeTextFile(const fs::path& p, const std::string& data) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
    return f.good();
}

static bool writeBinaryFile(const fs::path& p, const std::vector<uint8_t>& data) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
    return f.good();
}

static uint32_t crc32(const std::vector<uint8_t>& b) {
    uint32_t c = ~0u;
    for (auto x : b) {
        c ^= x;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ ((c & 1) ? 0xedb88320u : 0u);
    }
    return ~c;
}

static std::string normalizePath(std::string s) {
    std::replace(s.begin(), s.end(), '\\', '/');
    return s;
}

static bool safePath(const std::string& s) {
    if (s.empty() || s.front() == '/' || s.find("../") != std::string::npos ||
        s == ".." || s.find(':') != std::string::npos || s.find("//") != std::string::npos ||
        s.find('\\') != std::string::npos)
        return false;
    return true;
}

static std::string extractXMLString(const std::string& xml, const std::string& key) {
    std::string token = "<key>" + key + "</key>";
    auto k = xml.find(token);
    if (k == std::string::npos) return {};
    auto a = xml.find("<string>", k + token.size());
    if (a == std::string::npos) return {};
    a += 8;
    auto z = xml.find("</string>", a);
    if (z == std::string::npos) return {};
    return xml.substr(a, z - a);
}

static uint32_t u32le(const std::vector<uint8_t>& b, size_t p) {
    if (p + 4 > b.size()) return 0;
    return uint32_t(b[p] | b[p + 1] << 8 | b[p + 2] << 16 | uint32_t(b[p + 3]) << 24);
}

UnsignedAppRepairEngine::UnsignedAppRepairEngine(const fs::path& root)
    : m_root(root) {}

RepairResult UnsignedAppRepairEngine::inspect() const {
    RepairResult result;

    auto payload = m_root / "Payload";
    if (!fs::is_directory(payload)) {
        result.errors.push_back("missing Payload directory");
        return result;
    }

    // Find the .app bundle
    std::string appPath;
    for (auto it = fs::recursive_directory_iterator(payload,
             fs::directory_options::skip_permission_denied);
         it != fs::recursive_directory_iterator(); ++it) {
        if (it->is_directory() && it->path().extension() == ".app") {
            appPath = normalizePath(fs::relative(it->path(), m_root).generic_string()) + "/";
            break;
        }
    }

    if (appPath.empty()) {
        result.errors.push_back("no Payload/<Name>.app/ bundle found");
        return result;
    }
    result.bundlePath = appPath;
    result.repaired = true; // structure exists

    auto appDir = m_root / fs::path(appPath).remove_filename();
    auto plistPath = appDir / "Info.plist";
    auto exePath = appDir;

    // Read Info.plist
    if (fs::exists(plistPath)) {
        try {
            std::string plist = readTextFile(plistPath);
            result.bundleIdentifier = extractXMLString(plist, "CFBundleIdentifier");
            result.bundleExecutable = extractXMLString(plist, "CFBundleExecutable");
        } catch (...) {
            result.warnings.push_back("Info.plist exists but could not be parsed");
        }
    } else {
        result.errors.push_back("Info.plist missing");
    }

    // Find executable
    if (!result.bundleExecutable.empty()) {
        auto exe = appDir / result.bundleExecutable;
        if (fs::exists(exe) && fs::is_regular_file(exe)) {
            result.executableFound = true;
        } else {
            result.errors.push_back("executable " + result.bundleExecutable + " not found");
        }
    }

    // Check Mach-O signature
    if (result.executableFound) {
        auto exe = appDir / result.bundleExecutable;
        try {
            auto data = readBinaryFile(exe);
            if (data.size() >= 32 && u32le(data, 0) == 0xfeedfacf) {
                uint32_t n = u32le(data, 16);
                size_t p = 32;
                bool hasCodeSig = false;
                for (uint32_t i = 0; i < n && p + 8 <= data.size(); i++) {
                    if (p + 8 > data.size()) break;
                    uint32_t cmd = u32le(data, p);
                    uint32_t len = u32le(data, p + 4);
                    if (cmd == 0x1d) { // LC_CODE_SIGNATURE
                        hasCodeSig = true;
                        break;
                    }
                    if (len < 8) break;
                    p += len;
                }
                result.missingCodeSignature = !hasCodeSig;
            }
        } catch (...) {
            result.warnings.push_back("could not inspect Mach-O signature");
        }
    }

    // Check provisioning
    auto prov = appDir / "embedded.mobileprovision";
    result.missingMobileprovision = !fs::exists(prov);

    // Check code resources
    auto codeRes = appDir / "_CodeSignature" / "CodeResources";
    result.missingCodeResources = !fs::exists(codeRes);

    result.structurallyComplete =
        !result.errors.empty() == false &&
        result.executableFound &&
        !result.missingCodeSignature == false;

    return result;
}

RepairResult UnsignedAppRepairEngine::repair() {
    RepairResult result = inspect();

    auto payload = m_root / "Payload";

    // 1. Ensure Payload directory exists
    if (!fs::is_directory(payload)) {
        fs::create_directories(payload);
        result.payloadDirCreated = true;
        result.repairs.push_back("Created Payload/ directory");
    }

    // Find or create app bundle
    std::string appPath;
    for (auto it = fs::recursive_directory_iterator(payload,
             fs::directory_options::skip_permission_denied);
         it != fs::recursive_directory_iterator(); ++it) {
        if (it->is_directory() && it->path().extension() == ".app") {
            appPath = normalizePath(fs::relative(it->path(), m_root).generic_string()) + "/";
            break;
        }
    }

    fs::path appDir;
    if (appPath.empty()) {
        // Create a default bundle
        appDir = payload / "Demo.app";
        fs::create_directories(appDir);
        result.appBundleDirCreated = true;
        result.repairs.push_back("Created Payload/Demo.app/ bundle directory");
        appPath = "Payload/Demo.app/";
    } else {
        appDir = m_root / fs::path(appPath).remove_filename();
    }
    result.bundlePath = appPath;

    // 2. Repair Info.plist if missing or incomplete
    auto plistPath = appDir / "Info.plist";
    if (!fs::exists(plistPath)) {
        std::string plistContent =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n"
            "<dict>\n"
            "    <key>CFBundleExecutable</key>\n"
            "    <string>Demo</string>\n"
            "    <key>CFBundleIdentifier</key>\n"
            "    <string>example.demo</string>\n"
            "    <key>CFBundleShortVersionString</key>\n"
            "    <string>1.0</string>\n"
            "    <key>CFBundleVersion</key>\n"
            "    <string>1</string>\n"
            "</dict>\n"
            "</plist>\n";
        writeTextFile(plistPath, plistContent);
        result.infoPlistCreated = true;
        result.repairs.push_back("Created Info.plist with CFBundleExecutable and CFBundleIdentifier");
        result.bundleIdentifier = "example.demo";
        result.bundleExecutable = "Demo";
    } else {
        // Check if keys are missing and add them
        try {
            std::string plist = readTextFile(plistPath);
            std::string exe = extractXMLString(plist, "CFBundleExecutable");
            std::string id = extractXMLString(plist, "CFBundleIdentifier");
            bool needsRewrite = false;

            if (exe.empty()) {
                needsRewrite = true;
                result.repairs.push_back("Added missing CFBundleExecutable to Info.plist");
            }
            if (id.empty()) {
                needsRewrite = true;
                result.repairs.push_back("Added missing CFBundleIdentifier to Info.plist");
            }

            if (needsRewrite) {
                // Simple rewrite - append missing keys before </dict>
                std::string newPlist = plist;
                if (exe.empty()) {
                    size_t pos = newPlist.find("</dict>");
                    if (pos != std::string::npos) {
                        newPlist.insert(pos,
                            "    <key>CFBundleExecutable</key>\n"
                            "    <string>Demo</string>\n");
                    }
                }
                if (id.empty()) {
                    size_t pos = newPlist.find("</dict>");
                    if (pos != std::string::npos) {
                        newPlist.insert(pos,
                            "    <key>CFBundleIdentifier</key>\n"
                            "    <string>example.demo</string>\n");
                    }
                }
                writeTextFile(plistPath, newPlist);
                result.bundleIdentifier = id.empty() ? "example.demo" : id;
                result.bundleExecutable = exe.empty() ? "Demo" : exe;
            } else {
                result.bundleIdentifier = id;
                result.bundleExecutable = exe;
            }
        } catch (...) {
            result.warnings.push_back("Could not parse existing Info.plist for repair");
        }
    }

    // 3. Ensure executable exists
    if (!result.bundleExecutable.empty()) {
        auto exePath = appDir / result.bundleExecutable;
        if (!fs::exists(exePath)) {
            // Create a minimal valid Mach-O 64-bit header (no load commands)
            std::vector<uint8_t> machoHeader(32, 0);
            // magic = 0xfeedfacf (little-endian)
            machoHeader[0] = 0xcf; machoHeader[1] = 0xfa; machoHeader[2] = 0xed; machoHeader[3] = 0xfe;
            // cputype = 0x01000000 (ARM64 little-endian)
            machoHeader[4] = 0x00; machoHeader[5] = 0x00; machoHeader[6] = 0x01; machoHeader[7] = 0x00;
            // cpusubtype = 0x00000000
            machoHeader[8] = 0x00; machoHeader[9] = 0x00; machoHeader[10] = 0x00; machoHeader[11] = 0x00;
            // filetype = 0x02 (MH_EXECUTE)
            machoHeader[12] = 0x02; machoHeader[13] = 0x00; machoHeader[14] = 0x00; machoHeader[15] = 0x00;
            // ncmds = 0
            machoHeader[16] = 0x00; machoHeader[17] = 0x00; machoHeader[18] = 0x00; machoHeader[19] = 0x00;
            // sizeofcmds = 0
            machoHeader[20] = 0x00; machoHeader[21] = 0x00; machoHeader[22] = 0x00; machoHeader[23] = 0x00;
            // flags = 0x00000001 (MH_NOUNDEFS)
            machoHeader[24] = 0x01; machoHeader[25] = 0x00; machoHeader[26] = 0x00; machoHeader[27] = 0x00;
            // reserved = 0
            for (int i = 28; i < 32; i++) machoHeader[i] = 0;

            writeBinaryFile(exePath, machoHeader);
            result.executablePlaced = true;
            result.repairs.push_back("Created minimal Mach-O 64-bit executable placeholder");
        } else {
            result.executableFound = true;
        }
    }

    // 4. Create _CodeSignature/ directory (placeholder for Move 06-07)
    auto codeSigDir = appDir / "_CodeSignature";
    if (!fs::is_directory(codeSigDir)) {
        fs::create_directories(codeSigDir);
        result.codeSignatureDirCreated = true;
        result.repairs.push_back("Created _CodeSignature/ directory (signature placeholder)");
    }

    // 5. Create embedded.mobileprovision placeholder (needs real profile from Move 09)
    auto provPath = appDir / "embedded.mobileprovision";
    if (!fs::exists(provPath)) {
        // Write an empty placeholder - real provisioning required from Move 09
        writeBinaryFile(provPath, {});
        result.mobileprovisionPlaceholderCreated = true;
        result.repairs.push_back("Created embedded.mobileprovision placeholder (real profile required)");
    }

    // 6. Create _CodeSignature/CodeResources placeholder (needs Move 10)
    auto codeResPath = appDir / "_CodeSignature" / "CodeResources";
    if (!fs::exists(codeResPath)) {
        writeTextFile(codeResPath, "{}");
        result.repairs.push_back("Created _CodeSignature/CodeResources placeholder (seal required)");
    }

    result.structurallyComplete =
        fs::is_directory(payload) &&
        fs::is_directory(appDir) &&
        fs::exists(plistPath) &&
        !result.bundleExecutable.empty() &&
        fs::exists(appDir / result.bundleExecutable);

    return result;
}

bool UnsignedAppRepairEngine::packIPA(const fs::path& outputIPA) const {
    // Collect all files under Payload/
    auto payload = m_root / "Payload";
    if (!fs::is_directory(payload)) return false;

    struct Entry {
        std::string name;
        std::vector<uint8_t> bytes;
        uint32_t crc = 0, off = 0;
    };
    std::vector<Entry> entries;

    for (auto it = fs::recursive_directory_iterator(payload,
             fs::directory_options::skip_permission_denied);
         it != fs::recursive_directory_iterator(); ++it) {
        if (it->is_symlink()) return false;
        if (!it->is_regular_file()) continue;
        auto rel = normalizePath(fs::relative(it->path(), m_root).generic_string());
        if (!safePath(rel)) return false;
        entries.push_back({rel, readBinaryFile(it->path())});
    }

    if (entries.empty()) return false;

    // Sort entries deterministically
    std::sort(entries.begin(), entries.end(),
              [](const Entry& a, const Entry& b) { return a.name < b.name; });

    if (entries.size() > 65535) return false;

    std::ofstream o(outputIPA, std::ios::binary | std::ios::trunc);
    if (!o) return false;

    // Local file headers + data
    for (auto& e : entries) {
        if (e.name.size() > 65535 || e.bytes.size() > 0xffffffffull) return false;
        e.off = uint32_t(o.tellp());
        e.crc = crc32(e.bytes);

        // Local file header signature 0x04034b50
        o.put(char(0x50)); o.put(char(0x4b)); o.put(char(0x03)); o.put(char(0x04));
        // version needed = 20
        o.put(char(20)); o.put(char(0));
        // general purpose bit flag = 0x0800 (UTF-8 names)
        o.put(char(0x00)); o.put(char(0x08));
        // compression method = 0 (stored)
        o.put(char(0)); o.put(char(0));
        // last mod time/date = 0
        o.put(char(0)); o.put(char(0)); o.put(char(0)); o.put(char(0));
        // crc-32
        for (int i = 0; i < 4; i++) o.put(char((e.crc >> (8 * i)) & 0xff));
        // compressed size
        for (int i = 0; i < 4; i++) o.put(char((e.bytes.size() >> (8 * i)) & 0xff));
        // uncompressed size
        for (int i = 0; i < 4; i++) o.put(char((e.bytes.size() >> (8 * i)) & 0xff));
        // file name length
        for (int i = 0; i < 2; i++) o.put(char((e.name.size() >> (8 * i)) & 0xff));
        // extra field length = 0
        o.put(char(0)); o.put(char(0));
        o.write(e.name.data(), e.name.size());
        o.write(reinterpret_cast<const char*>(e.bytes.data()),
                static_cast<std::streamsize>(e.bytes.size()));
    }

    // Central directory
    auto start = uint32_t(o.tellp());
    for (const auto& e : entries) {
        // Central directory signature 0x02014b50
        o.put(char(0x50)); o.put(char(0x4b)); o.put(char(0x01)); o.put(char(0x02));
        // version made by = 20
        o.put(char(20)); o.put(char(0));
        // version needed = 20
        o.put(char(20)); o.put(char(0));
        // general purpose bit flag = 0x0800
        o.put(char(0x00)); o.put(char(0x08));
        // compression method = 0
        o.put(char(0)); o.put(char(0));
        // last mod time/date = 0
        o.put(char(0)); o.put(char(0)); o.put(char(0)); o.put(char(0));
        // crc-32
        for (int i = 0; i < 4; i++) o.put(char((e.crc >> (8 * i)) & 0xff));
        // compressed size
        for (int i = 0; i < 4; i++) o.put(char((e.bytes.size() >> (8 * i)) & 0xff));
        // uncompressed size
        for (int i = 0; i < 4; i++) o.put(char((e.bytes.size() >> (8 * i)) & 0xff));
        // file name length
        for (int i = 0; i < 2; i++) o.put(char((e.name.size() >> (8 * i)) & 0xff));
        // extra field length = 0
        o.put(char(0)); o.put(char(0));
        // file comment length = 0
        o.put(char(0)); o.put(char(0));
        // disk number start = 0
        o.put(char(0)); o.put(char(0));
        // internal file attributes = 0
        o.put(char(0)); o.put(char(0));
        // external file attributes = 0
        o.put(char(0)); o.put(char(0)); o.put(char(0)); o.put(char(0));
        // relative offset of local header
        for (int i = 0; i < 4; i++) o.put(char((e.off >> (8 * i)) & 0xff));
        o.write(e.name.data(), e.name.size());
    }

    // End of central directory
    auto end = uint64_t(o.tellp());
    o.put(char(0x50)); o.put(char(0x4b)); o.put(char(0x05)); o.put(char(0x06));
    // disk number = 0
    o.put(char(0)); o.put(char(0));
    // disk with central directory = 0
    o.put(char(0)); o.put(char(0));
    // entries on this disk
    for (int i = 0; i < 2; i++) o.put(char((entries.size() >> (8 * i)) & 0xff));
    // total entries
    for (int i = 0; i < 2; i++) o.put(char((entries.size() >> (8 * i)) & 0xff));
    // central directory size
    for (int i = 0; i < 4; i++) o.put(char(((end - start) >> (8 * i)) & 0xff));
    // central directory offset
    for (int i = 0; i < 4; i++) o.put(char((start >> (8 * i)) & 0xff));
    // comment length = 0
    o.put(char(0)); o.put(char(0));

    o.flush();
    return o.good();
}
