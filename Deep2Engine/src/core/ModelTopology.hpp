#pragma once

// ============================================================================
// ModelTopology - Type-safe model discovery & tensor-layout binding layer.
//
// Zero-YAML, zero-Java: all metadata is extracted by direct GGUF header /
// metadata reflection parsing (LoadUniversalBlob), then validated against a
// strict fail-closed admission gate. Required dimensions that are absent from
// the file cause explicit rejection - there are no silent magic-number
// substitutions (no hardcoded hiddenDim=3072 / numHeads=32 fallbacks).
// ============================================================================

#pragma once

#include "../GGUFLoader.hpp"
#include "QuantBlockTraits.hpp"
#include <string>
#include <vector>
#include <cstdint>
#include <system_error>

namespace Deep2 {

// Architecture family resolved from the GGUF "general.architecture" key.
// Unknown => fail-closed; no guessing, no default fallback.
enum class ModelArch : uint8_t {
    Unknown = 0,
    Phi3,
    Llama,
    Qwen,
    Gemma,
    DeepSeek,
    Nemotron,
    Granite,
    Starcoder2,
    Glm,
};

// A single tensor's validated binding into the weights pool.
struct TensorBinding {
    std::string name;          // tensor name from GGUF directory
    ggml_type type = GGML_TYPE_F32;   // quant / layout type (file-format stable)
    std::vector<uint64_t> dims;       // tensor shape
    uint64_t offset = 0;              // byte offset into tensorWeightsPool
    uint64_t byteSize = 0;            // validated total byte size (row stride * rows)
    bool bound = false;               // true once layout + bounds checks pass
};

// Fully resolved, validated model topology.
// Every numeric field is sourced strictly from GGUF metadata. A ModelTopology
// that reports IsValid() == true contains zero inferred defaults.
struct ModelTopology {
    ModelArch arch = ModelArch::Unknown;
    std::string archName;    // e.g. "phi3", "llama", "qwen2"

    // Required architecture dimensions (from GGUF metadata only).
    uint32_t hiddenDim = 0;
    uint32_t numLayers = 0;
    uint32_t numHeads = 0;
    uint32_t numKVHeads = 0;
    uint32_t vocabSize = 0;
    uint32_t intermediateDim = 0;
    uint32_t maxSeqLen = 4096;

    // Per-tensor layout bindings (validated offsets, shapes, types, strides).
    std::vector<TensorBinding> tensors;

    // Admission result.
    bool valid = false;
    std::string failureReason;

    bool IsValid() const { return valid; }
    const std::string& FailureReason() const { return failureReason; }
};

// Result of the GPU admission gate.
struct GpuAdmissionResult {
    bool admitted = false;
    std::string reason;
    size_t estimatedWeightBytes = 0;
    bool layoutSupported = true;
};

// Discovery / admission gate. All metadata comes from direct GGUF header /
// metadata reflection parsing - never from YAML, Java config, or hardcoded
// model-specific substitutions.
class ModelDiscovery {
public:
    // Discover and strictly validate a single GGUF model file.
    // Fails closed: missing required dimensions or unsupported layout =>
    // ModelTopology::valid == false. No forward execution is permitted.
    static ModelTopology Discover(const std::string& path);

    // Scan a directory for *.gguf files and discover each one independently.
    static std::vector<ModelTopology> ScanDirectory(const std::string& dir);

    // GPU admission: validate quant types, dimensions, strides, offsets and
    // estimated weight residency against a VRAM budget. Fails closed.
    static GpuAdmissionResult AdmitGpu(const ModelTopology& topo,
                                       size_t vramBudgetBytes);

    // Machine-readable admission receipt for telemetry / IDE toggles.
    static std::string Receipt(const ModelTopology& topo);

private:
    static ModelArch ResolveArch(const std::string& archStr);
    static std::string ReadArchKey(const std::string& path);
    static void BindTensorLayouts(EngineContext& ctx, ModelTopology& topo);
    static bool HasBoundTensor(const ModelTopology& topo,
                               const std::string& name);
    static bool IsQuantSupported(ggml_type t);
    static bool IsLayoutType(ggml_type t);
};

} // namespace Deep2
