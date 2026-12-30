#pragma once

#include "patch_result.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

// Header of the transcript the IDE chat panel builds for multi-turn requests.
inline constexpr const char* HOTPATCH_TRANSCRIPT_HEADER =
    "You are a helpful assistant in a multi-turn IDE chat. Use earlier turns when answering.\n\n";

// One byte replacement at an absolute offset in a GGUF file.
struct HotpatchFileEdit {
    uint64_t offset = 0;
    std::vector<uint8_t> bytes;
};

// Native three-layer hotpatch used by the Win32 IDE.
// Memory: VirtualProtect live bytes, write, restore.
// Byte: write a patched private copy of a GGUF; the source is never modified.
// Server: rewrite prompts/responses without restarting the process.
class NativeHotpatch {
public:
    static NativeHotpatch& instance();
    ~NativeHotpatch();

    // Validates the GGUF header and reports its size without copying it.
    static PatchResult inspectModelFile(const std::string& modelPath, uint64_t& size);
    static PatchResult readFileBytes(const std::string& path, uint64_t offset, void* out, size_t size);
    // Returns an unused "<stem>.hotpatch[-N].gguf" path beside the source.
    static std::string nextPatchedPath(const std::string& sourcePath);
    // Copies sourcePath to a new outputPath and applies every edit to the copy.
    PatchResult writePatchedCopy(const std::string& sourcePath, const std::string& outputPath,
                                 const std::vector<HotpatchFileEdit>& edits, bool record = true);

    PatchResult attachModelFile(const std::string& modelPath);
    PatchResult applyBytePatch(uint64_t offset, const std::vector<uint8_t>& bytes);
    PatchResult savePatchedModel(const std::string& outputPath);
    PatchResult applyMemoryPatch(void* address, const void* bytes, size_t size);
    PatchResult readMemory(const void* address, void* out, size_t size) const;
    void recordMemoryPatch();

    void setSystemPrompt(const std::string& prompt);
    void setTemperatureOverride(bool enabled, float temperature);
    void setResponsePrefix(const std::string& prefix);
    void clearServerOverrides();
    std::string systemPrompt() const;
    std::string responsePrefix() const;
    std::string rewritePrompt(const std::string& prompt) const;
    // Splits an IDE chat transcript into (role, content) turns. Any other
    // prompt becomes a single user turn.
    static std::vector<std::pair<std::string, std::string>> chatTurns(const std::string& prompt);
    std::string rewriteResponse(const std::string& response) const;
    bool hasTemperatureOverride() const;
    float temperatureOverride() const;
    float effectiveTemperature(float requested) const;

    // Model chosen through the Hotpatch menu. Chat routing prefers it until
    // the user picks another model in the chat selector.
    void pinChatModel(const std::string& path);
    std::string pinnedChatModel() const;

    std::string statusText() const;
    std::string attachedModelPath() const { return m_modelPath; }
    std::string patchedModelPath() const { return m_patchedPath; }
    uint64_t mappedSize() const { return m_mappedSize; }

    // Fail-closed self-test of memory, byte, and server layers.
    // Returns true only when every layer mutates and restores real bytes.
    bool runLayerSelfTest(const std::string& modelPath, std::string& report);

private:
    NativeHotpatch() = default;

    void closeMapping();
    void discardWorkingCopy();
    PatchResult ensureWritableCopy();

    std::string m_modelPath;
    std::string m_patchedPath;
    std::string m_systemPrompt;
    std::string m_responsePrefix;
    std::string m_pinnedChatModel;
    void* m_file = nullptr;
    void* m_mapping = nullptr;
    void* m_view = nullptr;
    uint64_t m_mappedSize = 0;
    uint32_t m_bytePatches = 0;
    uint32_t m_memoryPatches = 0;
    bool m_temperatureOverrideEnabled = false;
    float m_temperatureOverride = 0.7f;
    mutable std::mutex m_serverMutex;
};
