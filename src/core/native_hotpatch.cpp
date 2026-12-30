#include "native_hotpatch.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstring>
#include <sstream>

namespace {

constexpr uint64_t GGUF_HEADER_BYTES = 24;
constexpr DWORD SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

bool writeProtected(void* address, const void* bytes, size_t size, std::string& error)
{
    if (!address || !bytes || size == 0) {
        error = "memory patch requires a live address and bytes";
        return false;
    }
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const uintptr_t pageSize = info.dwPageSize ? info.dwPageSize : 4096;
    const uintptr_t start = reinterpret_cast<uintptr_t>(address);
    const uintptr_t end = start + size;
    const uintptr_t pageStart = start & ~(pageSize - 1);
    const size_t pageBytes = static_cast<size_t>(((end + pageSize - 1) & ~(pageSize - 1)) - pageStart);

    DWORD oldProtect = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(pageStart), pageBytes, PAGE_READWRITE, &oldProtect)) {
        if (!VirtualProtect(reinterpret_cast<void*>(pageStart), pageBytes, PAGE_WRITECOPY, &oldProtect)) {
            error = "VirtualProtect failed with " + std::to_string(GetLastError());
            return false;
        }
    }
    std::memcpy(address, bytes, size);
    FlushInstructionCache(GetCurrentProcess(), address, size);
    DWORD ignored = 0;
    VirtualProtect(reinterpret_cast<void*>(pageStart), pageBytes, oldProtect, &ignored);
    return true;
}

PatchResult winError(const std::string& what)
{
    const DWORD code = GetLastError();
    return PatchResult::error(what + " (Windows error " + std::to_string(code) + ")", static_cast<int>(code));
}

bool endsWith(const std::string& text, const std::string& suffix)
{
    return text.size() >= suffix.size() &&
           _stricmp(text.c_str() + (text.size() - suffix.size()), suffix.c_str()) == 0;
}

bool seekTo(HANDLE file, uint64_t offset)
{
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    return SetFilePointerEx(file, position, nullptr, FILE_BEGIN) != FALSE;
}

}  // namespace

NativeHotpatch& NativeHotpatch::instance()
{
    static NativeHotpatch hotpatch;
    return hotpatch;
}

NativeHotpatch::~NativeHotpatch()
{
    discardWorkingCopy();
}

PatchResult NativeHotpatch::readFileBytes(const std::string& path, uint64_t offset, void* out, size_t size)
{
    if (!out || size == 0 || size > MAXDWORD) return PatchResult::error("invalid file read");
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, SHARE_ALL, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return winError("cannot open " + path);
    DWORD read = 0;
    const bool ok = seekTo(file, offset) && ReadFile(file, out, static_cast<DWORD>(size), &read, nullptr) &&
                    read == size;
    CloseHandle(file);
    return ok ? PatchResult::ok("read") : PatchResult::error("cannot read " + path + " at offset " + std::to_string(offset));
}

PatchResult NativeHotpatch::inspectModelFile(const std::string& modelPath, uint64_t& size)
{
    size = 0;
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (modelPath.empty() || !GetFileAttributesExA(modelPath.c_str(), GetFileExInfoStandard, &attributes) ||
        (attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return PatchResult::error("model file not found: " + modelPath);
    }
    char magic[4]{};
    PatchResult read = readFileBytes(modelPath, 0, magic, sizeof(magic));
    if (!read.success) return read;
    if (std::memcmp(magic, "GGUF", 4) != 0) return PatchResult::error("not a GGUF file: " + modelPath);
    size = (static_cast<uint64_t>(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow;
    return PatchResult::ok("GGUF header valid");
}

std::string NativeHotpatch::nextPatchedPath(const std::string& sourcePath)
{
    std::string stem = endsWith(sourcePath, ".gguf") ? sourcePath.substr(0, sourcePath.size() - 5) : sourcePath;
    const size_t marker = stem.rfind(".hotpatch");
    if (marker != std::string::npos) {
        const std::string tail = stem.substr(marker + 9);
        if (tail.empty() || (tail[0] == '-' && tail.size() > 1 &&
                             tail.find_first_not_of("0123456789", 1) == std::string::npos)) {
            stem.erase(marker);
        }
    }
    std::string candidate = stem + ".hotpatch.gguf";
    for (int index = 2; GetFileAttributesA(candidate.c_str()) != INVALID_FILE_ATTRIBUTES; ++index) {
        candidate = stem + ".hotpatch-" + std::to_string(index) + ".gguf";
    }
    return candidate;
}

PatchResult NativeHotpatch::writePatchedCopy(const std::string& sourcePath, const std::string& outputPath,
                                             const std::vector<HotpatchFileEdit>& edits, bool record)
{
    uint64_t size = 0;
    PatchResult inspected = inspectModelFile(sourcePath, size);
    if (!inspected.success) return inspected;
    if (outputPath.empty()) return PatchResult::error("patched GGUF output path is empty");
    if (edits.empty()) return PatchResult::error("byte patch is empty");
    for (const auto& edit : edits) {
        if (edit.bytes.empty()) return PatchResult::error("byte patch is empty");
        if (edit.offset < GGUF_HEADER_BYTES) return PatchResult::error("the 24-byte GGUF header cannot be patched");
        if (edit.offset > size || edit.bytes.size() > size - edit.offset || edit.bytes.size() > MAXDWORD) {
            return PatchResult::error("byte patch is outside the GGUF (" + std::to_string(size) + " bytes)");
        }
    }
    if (!CopyFileA(sourcePath.c_str(), outputPath.c_str(), TRUE)) {
        return winError("cannot create patched copy " + outputPath);
    }
    SetFileAttributesA(outputPath.c_str(), FILE_ATTRIBUTE_NORMAL);
    HANDLE file = CreateFileA(outputPath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        PatchResult failed = winError("cannot open patched copy " + outputPath);
        DeleteFileA(outputPath.c_str());
        return failed;
    }
    PatchResult result = PatchResult::ok("patched GGUF saved to " + outputPath);
    for (const auto& edit : edits) {
        const DWORD count = static_cast<DWORD>(edit.bytes.size());
        DWORD moved = 0;
        std::vector<uint8_t> check(count);
        if (!seekTo(file, edit.offset) || !WriteFile(file, edit.bytes.data(), count, &moved, nullptr) ||
            moved != count || !seekTo(file, edit.offset) ||
            !ReadFile(file, check.data(), count, &moved, nullptr) || moved != count || check != edit.bytes) {
            result = PatchResult::error("writing the patch at offset " + std::to_string(edit.offset) + " failed");
            break;
        }
    }
    if (result.success && !FlushFileBuffers(file)) result = winError("cannot flush " + outputPath);
    CloseHandle(file);
    if (!result.success) {
        DeleteFileA(outputPath.c_str());
        return result;
    }
    if (record) {
        m_patchedPath = outputPath;
        m_bytePatches += static_cast<uint32_t>(edits.size());
    }
    return result;
}

void NativeHotpatch::closeMapping()
{
    if (m_view) {
        UnmapViewOfFile(m_view);
        m_view = nullptr;
    }
    if (m_mapping) {
        CloseHandle(static_cast<HANDLE>(m_mapping));
        m_mapping = nullptr;
    }
    if (m_file) {
        CloseHandle(static_cast<HANDLE>(m_file));
        m_file = nullptr;
    }
    m_mappedSize = 0;
}

void NativeHotpatch::discardWorkingCopy()
{
    closeMapping();
    if (!m_modelPath.empty()) {
        DeleteFileA(m_modelPath.c_str());
        m_modelPath.clear();
    }
}

PatchResult NativeHotpatch::ensureWritableCopy()
{
    if (m_view && m_mappedSize) return PatchResult::ok("writable GGUF mapping ready");
    if (m_modelPath.empty()) return PatchResult::error("no GGUF attached for byte hotpatch");

    HANDLE file = CreateFileA(m_modelPath.c_str(), GENERIC_READ | GENERIC_WRITE, SHARE_ALL,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return winError("CreateFile failed for " + m_modelPath);
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0) {
        CloseHandle(file);
        return PatchResult::error("GGUF size is missing for " + m_modelPath);
    }
    HANDLE mapping = CreateFileMappingA(file, nullptr, PAGE_READWRITE, 0, 0, nullptr);
    if (!mapping) {
        PatchResult failed = winError("CreateFileMapping failed for " + m_modelPath);
        CloseHandle(file);
        return failed;
    }
    void* view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
    if (!view) {
        PatchResult failed = winError("MapViewOfFile failed for " + m_modelPath);
        CloseHandle(mapping);
        CloseHandle(file);
        return failed;
    }
    m_file = file;
    m_mapping = mapping;
    m_view = view;
    m_mappedSize = static_cast<uint64_t>(size.QuadPart);
    return PatchResult::ok("mapped writable GGUF " + m_modelPath);
}

PatchResult NativeHotpatch::attachModelFile(const std::string& modelPath)
{
    discardWorkingCopy();
    if (modelPath.empty()) return PatchResult::error("GGUF path is empty");
    const std::string workPath = modelPath + ".hotpatch.work.gguf";
    if (!CopyFileA(modelPath.c_str(), workPath.c_str(), FALSE)) {
        return winError("CopyFile failed for writable GGUF working copy");
    }
    m_modelPath = workPath;
    m_patchedPath.clear();
    m_bytePatches = 0;
    return ensureWritableCopy();
}

PatchResult NativeHotpatch::applyBytePatch(uint64_t offset, const std::vector<uint8_t>& bytes)
{
    PatchResult ready = ensureWritableCopy();
    if (!ready.success) return ready;
    if (bytes.empty()) return PatchResult::error("byte patch is empty");
    if (offset > m_mappedSize || bytes.size() > m_mappedSize - offset) {
        return PatchResult::error("byte patch is outside the mapped GGUF");
    }
    std::memcpy(static_cast<uint8_t*>(m_view) + static_cast<size_t>(offset), bytes.data(), bytes.size());
    FlushViewOfFile(m_view, 0);
    ++m_bytePatches;
    return PatchResult::ok("byte patch applied at offset " + std::to_string(offset));
}

PatchResult NativeHotpatch::savePatchedModel(const std::string& outputPath)
{
    PatchResult ready = ensureWritableCopy();
    if (!ready.success) return ready;
    if (outputPath.empty()) return PatchResult::error("patched GGUF output path is empty");
    FlushViewOfFile(m_view, 0);
    if (outputPath != m_modelPath) {
        if (!CopyFileA(m_modelPath.c_str(), outputPath.c_str(), FALSE)) {
            return winError("CopyFile failed for " + outputPath);
        }
    }
    m_patchedPath = outputPath;
    return PatchResult::ok("patched GGUF saved to " + outputPath);
}

PatchResult NativeHotpatch::applyMemoryPatch(void* address, const void* bytes, size_t size)
{
    std::string error;
    if (!writeProtected(address, bytes, size, error)) {
        return PatchResult::error(error);
    }
    recordMemoryPatch();
    return PatchResult::ok("memory patch wrote " + std::to_string(size) + " bytes");
}

void NativeHotpatch::recordMemoryPatch()
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    ++m_memoryPatches;
}

PatchResult NativeHotpatch::readMemory(const void* address, void* out, size_t size) const
{
    if (!address || !out || size == 0) return PatchResult::error("memory read requires a live address");
    std::memcpy(out, address, size);
    return PatchResult::ok("memory read");
}

void NativeHotpatch::setSystemPrompt(const std::string& prompt)
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    m_systemPrompt = prompt;
}

void NativeHotpatch::setTemperatureOverride(bool enabled, float temperature)
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    m_temperatureOverrideEnabled = enabled;
    m_temperatureOverride = temperature;
}

void NativeHotpatch::setResponsePrefix(const std::string& prefix)
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    m_responsePrefix = prefix;
}

void NativeHotpatch::clearServerOverrides()
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    m_systemPrompt.clear();
    m_responsePrefix.clear();
    m_temperatureOverrideEnabled = false;
}

std::string NativeHotpatch::systemPrompt() const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    return m_systemPrompt;
}

std::string NativeHotpatch::responsePrefix() const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    return m_responsePrefix;
}

bool NativeHotpatch::hasTemperatureOverride() const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    return m_temperatureOverrideEnabled;
}

float NativeHotpatch::temperatureOverride() const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    return m_temperatureOverride;
}

float NativeHotpatch::effectiveTemperature(float requested) const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    return m_temperatureOverrideEnabled ? m_temperatureOverride : requested;
}

void NativeHotpatch::pinChatModel(const std::string& path)
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    m_pinnedChatModel = path;
}

std::string NativeHotpatch::pinnedChatModel() const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    return m_pinnedChatModel;
}

std::string NativeHotpatch::rewritePrompt(const std::string& prompt) const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    if (m_systemPrompt.empty()) return prompt;
    if (prompt.rfind(m_systemPrompt, 0) == 0) return prompt;
    return m_systemPrompt + "\n" + prompt;
}

std::vector<std::pair<std::string, std::string>> NativeHotpatch::chatTurns(const std::string& prompt)
{
    std::vector<std::pair<std::string, std::string>> turns;
    const std::string header = HOTPATCH_TRANSCRIPT_HEADER;
    const std::string tail = "\nAssistant:";
    if (prompt.size() <= header.size() + tail.size() || prompt.compare(0, header.size(), header) != 0 ||
        prompt.compare(prompt.size() - tail.size(), tail.size(), tail) != 0) {
        turns.emplace_back("user", prompt);
        return turns;
    }
    const std::string body = "\n" + prompt.substr(header.size(), prompt.size() - header.size() - tail.size());
    auto trim = [](const std::string& text) {
        const size_t first = text.find_first_not_of(" \t\r\n");
        return first == std::string::npos ? std::string()
                                          : text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
    };
    size_t at = 0;
    while (at < body.size()) {
        std::string role;
        size_t start = at;
        if (body.compare(at, 7, "\nUser: ") == 0) { role = "user"; start = at + 7; }
        else if (body.compare(at, 12, "\nAssistant: ") == 0) { role = "assistant"; start = at + 12; }
        else break;
        const size_t nextUser = body.find("\nUser: ", start);
        const size_t nextAssistant = body.find("\nAssistant: ", start);
        size_t end = nextUser < nextAssistant ? nextUser : nextAssistant;
        if (end == std::string::npos) end = body.size();
        turns.emplace_back(role, trim(body.substr(start, end - start)));
        at = end;
    }
    if (turns.empty() || turns.back().first != "user") {
        turns.clear();
        turns.emplace_back("user", prompt);
    }
    return turns;
}

std::string NativeHotpatch::rewriteResponse(const std::string& response) const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    if (m_responsePrefix.empty()) return response;
    return m_responsePrefix + response;
}

std::string NativeHotpatch::statusText() const
{
    std::lock_guard<std::mutex> lock(m_serverMutex);
    std::ostringstream out;
    out << "Hotpatch status\n"
        << "  patched_path: " << (m_patchedPath.empty() ? "(none)" : m_patchedPath) << "\n"
        << "  byte_patches: " << m_bytePatches << "\n"
        << "  memory_patches: " << m_memoryPatches << "\n"
        << "  chat_model_override: " << (m_pinnedChatModel.empty() ? "(off)" : m_pinnedChatModel) << "\n"
        << "  server_system_prompt: " << (m_systemPrompt.empty() ? "(off)" : m_systemPrompt) << "\n"
        << "  server_response_prefix: " << (m_responsePrefix.empty() ? "(off)" : m_responsePrefix) << "\n"
        << "  server_temperature_override: "
        << (m_temperatureOverrideEnabled ? std::to_string(m_temperatureOverride) : "(off)") << "\n";
    return out.str();
}

bool NativeHotpatch::runLayerSelfTest(const std::string& modelPath, std::string& report)
{
    std::ostringstream out;
    bool pass = true;

    uint8_t live[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t patch[4] = {9, 8, 7, 6};
    PatchResult memory = applyMemoryPatch(live + 2, patch, sizeof(patch));
    const bool memoryOk = memory.success && live[2] == 9 && live[3] == 8 && live[4] == 7 && live[5] == 6 &&
                          live[0] == 1 && live[7] == 8;
    out << "MEMORY_HEAP=" << (memoryOk ? "PASS" : "FAIL") << " " << memory.detail << "\n";
    pass = pass && memoryOk;

    HANDLE mappingFile = INVALID_HANDLE_VALUE;
    HANDLE mapping = nullptr;
    void* view = nullptr;
    bool mappedOk = false;
    if (!modelPath.empty()) {
        mappingFile = CreateFileA(modelPath.c_str(), GENERIC_READ, SHARE_ALL,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (mappingFile != INVALID_HANDLE_VALUE) {
            mapping = CreateFileMappingA(mappingFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
            if (mapping) view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        }
        if (view) {
            uint8_t original = 0;
            uint8_t observed = 0;
            uint8_t after = 0;
            uint8_t onDisk = 0;
            readMemory(view, &original, 1);
            const uint8_t flipped = static_cast<uint8_t>(original ^ 0x5A);
            PatchResult mapped = applyMemoryPatch(view, &flipped, 1);
            readMemory(view, &observed, 1);
            const bool diskRead = readFileBytes(modelPath, 0, &onDisk, 1).success;
            PatchResult restored = applyMemoryPatch(view, &original, 1);
            readMemory(view, &after, 1);
            mappedOk = mapped.success && restored.success && observed == flipped && after == original &&
                       diskRead && onDisk == original;
            out << "MEMORY_MAPPED=" << (mappedOk ? "PASS" : "FAIL")
                << " original=" << static_cast<int>(original)
                << " observed=" << static_cast<int>(observed)
                << " restored=" << static_cast<int>(after)
                << " " << mapped.detail << "\n";
        } else {
            out << "MEMORY_MAPPED=FAIL could not map " << modelPath << "\n";
        }
    } else {
        out << "MEMORY_MAPPED=FAIL no model path\n";
    }
    pass = pass && mappedOk;
    if (view) UnmapViewOfFile(view);
    if (mapping) CloseHandle(mapping);
    if (mappingFile != INVALID_HANDLE_VALUE) CloseHandle(mappingFile);

    bool byteOk = false;
    uint64_t modelSize = 0;
    PatchResult inspected = inspectModelFile(modelPath, modelSize);
    if (!inspected.success || modelSize <= GGUF_HEADER_BYTES) {
        out << "BYTE_PATCH=FAIL " << inspected.detail << "\n";
    } else {
        const uint64_t offset = modelSize - 1;
        uint8_t original = 0;
        uint8_t observed = 0;
        uint8_t source = 0;
        readFileBytes(modelPath, offset, &original, 1);
        const uint8_t flipped = static_cast<uint8_t>(original ^ 0x11);
        const std::string saved = nextPatchedPath(modelPath);
        const std::vector<HotpatchFileEdit> edits{{offset, {flipped}}};
        PatchResult wrote = writePatchedCopy(modelPath, saved, edits);
        if (wrote.success) {
            const bool readBack = readFileBytes(saved, offset, &observed, 1).success &&
                                  readFileBytes(modelPath, offset, &source, 1).success;
            const bool noOverwrite = !writePatchedCopy(modelPath, saved, edits).success;
            const bool chained = nextPatchedPath(saved) != saved &&
                                 nextPatchedPath(saved).find(".hotpatch.hotpatch") == std::string::npos;
            const bool headerKept = !writePatchedCopy(modelPath, saved + ".x", {{0, {0}}}).success;
            const bool boundsKept = !writePatchedCopy(modelPath, saved + ".x", {{modelSize, {0}}}).success;
            byteOk = readBack && observed == flipped && source == original && noOverwrite && chained &&
                     headerKept && boundsKept;
            DeleteFileA(saved.c_str());
        }
        out << "BYTE_PATCH=" << (byteOk ? "PASS" : "FAIL") << " " << wrote.detail << "\n";
    }
    pass = pass && byteOk;

    setSystemPrompt("HOTPATCH_SYS");
    setResponsePrefix("PRE:");
    setTemperatureOverride(true, 0.25f);
    const std::string rewritten = rewritePrompt("hello");
    bool serverOk = rewritten == "HOTPATCH_SYS\nhello" && rewriteResponse("r") == "PRE:r" &&
                    effectiveTemperature(0.7f) == 0.25f;
    const auto turns = chatTurns(std::string(HOTPATCH_TRANSCRIPT_HEADER) +
                                 "User: one\ntwo\nAssistant:  three\nUser: four\nAssistant:");
    serverOk = serverOk && turns.size() == 3 && turns[0].second == "one\ntwo" &&
               turns[1].first == "assistant" && turns[1].second == "three" && turns[2].second == "four" &&
               chatTurns("hello").size() == 1;
    clearServerOverrides();
    serverOk = serverOk && rewritePrompt("hello") == "hello" && rewriteResponse("r") == "r" &&
               effectiveTemperature(0.7f) == 0.7f;
    out << "SERVER_PROMPT=" << (serverOk ? "PASS" : "FAIL") << " rewritten=" << rewritten << "\n";
    pass = pass && serverOk;

    out << "HOTPATCH_LAYERS=" << (pass ? "PASS" : "FAIL") << "\n";
    report = out.str();
    return pass;
}
