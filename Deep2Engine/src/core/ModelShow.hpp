#pragma once

// ModelShow - the native equivalent of `ollama show`.
//
// It answers a question about a model without running it: what is in this
// file, what does it declare about itself, and would it fit.
//
// Three rules govern the whole file.
//
// 1. It reads metadata and nothing else. The weight payload of a model is
//    gigabytes and the question being answered is about the model's
//    description, so the payload is not read. The header, the key-value
//    directory and the tensor directory are enough for every field here.
//
// 2. A field that the files do not carry is reported as unavailable, not
//    filled in. A chat template that the manifest does not have is not a
//    template this code made up, and a system prompt is not a default that
//    happens to be plausible. The difference between "the model has no
//    system prompt" and "this is what a system prompt would be" is the
//    difference between a report and a fiction.
//
// 3. Nothing is loaded, nothing is placed on a device, and no inference
//    runs. The only number that is computed about the device is an estimate
//    of whether the model would fit, and it is computed from the file.
//
// The parser is the one the engine already uses. The GGUF metadata is read
// through TensorROM, which indexes the header and the tensor directory and
// never touches the payload, so this is a second way of asking the same
// question rather than a second parser with a second set of opinions.
#include "TinyJson.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace deep2 {

// What is known about a model.
struct ModelShowResult {
    std::string name;
    std::string architecture;
    std::string quantization;
    std::string parameterSize;
    std::string chatTemplate;
    std::string systemPrompt;
    std::string modelfile;

    uint64_t modelBytes = 0;
    uint64_t tensorCount = 0;
    uint64_t layerCount = 0;
    uint64_t contextLength = 0;
    uint64_t embeddingLength = 0;
    uint64_t attentionHeads = 0;
    uint64_t kvHeads = 0;

    // How many query heads share one key/value head.
    //
    // This is the shape of the attention and not a free parameter: a model
    // with a ratio of four has four query heads reading the same key and
    // value head. It is the number that tells the two apart, because the
    // head count and the key/value head count on their own do not say how
    // the heads are grouped. It is zero when every query head has its own,
    // which is the case a ratio of one would report.
    uint32_t gqaRatio = 0;

    bool metadataValid = false;
    bool gpuAdmitted = false;

    // The rest of what the Ollama schema carries, and what the Deep2
    // extras need.
    std::string format;                 // "gguf"
    std::string family;                 // "llama"
    std::vector<std::string> families;  // {"llama"}
    std::string license;
    std::string parameters;             // the runtime parameters, as text
    std::vector<std::string> stopSequences;
    std::string modelPath;              // the file the description came from
    std::string source;                 // "file", "registry" or "ollama-manifest"
    uint64_t shardCount = 0;
    uint64_t parameterCount = 0;        // exact count of parameters
    uint64_t quantizedBytes = 0;        // bytes the weights occupy on disk
    uint64_t fileBytes = 0;             // bytes the file occupies on disk

    // The admission estimate.
    //
    // The weights and the cache are exact: they are the bytes the file
    // holds and the bytes the stated context costs at the model's own head
    // geometry. The working memory is an estimate, and it is broken into
    // the parts it is made of rather than given as one number, because the
    // parts are what decide whether a model fits.
    uint64_t estimatedVramBytes = 0;    // the whole of the above
    uint64_t weightVramBytes = 0;       // the weights alone
    uint64_t kvCacheBytes = 0;          // the key/value cache at the stated context
    uint64_t persistentScratchBytes = 0;// state that lives for the whole pass
    uint64_t activationBytes = 0;       // the largest live set of one layer
    uint64_t stagingBytes = 0;          // the resident staging buffers
    uint64_t allocationOverheadBytes = 0; // what the device allocator adds
    bool fitInVram = false;             // against the budget that was given
    uint64_t vramBudgetBytes = 0;       // the budget that was used
};

class ModelShow {
public:
    // A model that has been found, and where it was found.
    struct Resolved {
        std::string requested;   // what the caller asked for
        std::string name;        // the name to show
        std::string path;        // the file the description comes from
        std::string manifestPath;// the Ollama manifest, when there was one
        std::string source;      // "file", "registry" or "ollama-manifest"
        bool found = false;
        std::string reason;      // why it was not found
    };

    // Where the resolver looks. The defaults are the standard locations;
    // a caller can point them somewhere else.
    struct SearchPaths {
        std::vector<std::string> modelDirs;
        std::string ollamaHome;  // the Ollama installation directory
    };
    static SearchPaths DefaultSearchPaths();
    static void SetSearchPaths(const SearchPaths& paths);
    static const SearchPaths& GetSearchPaths();

    // Find a model by path, by registry name, or by Ollama name and tag.
    static Resolved Resolve(const std::string& nameOrPath);

    // Describe a resolved model. Reads metadata only.
    static ModelShowResult Describe(const Resolved& resolved);

    // Describe by name, resolving first. The result is invalid and carries
    // the reason when the model was not found.
    static ModelShowResult DescribeByName(const std::string& nameOrPath);

    // The Ollama-compatible body of /api/show.
    static tinyjson::Value ToOllamaJson(const ModelShowResult& r);
    static std::string ToOllamaJsonText(const ModelShowResult& r);

    // The human-readable layout the command prints.
    struct CliOptions {
        bool modelfile = false;
        bool parameters = false;
        bool templateOnly = false;
        bool system = false;
        bool fit = false;
        bool maxContext = false;
        bool gpuResidency = false;
        bool shards = false;
        bool json = false;
        // The budget the fit is judged against, in bytes. Zero means no
        // budget was given, and the fit is not judged.
        uint64_t vramBudgetBytes = 0;
    };
    static std::string ToCliText(const ModelShowResult& r, const CliOptions& options);

    // The parameter count as Ollama writes it: "8.0B", "85B", "1.5B".
    static std::string FormatParameterSize(uint64_t parameters);

    // The quantization name for a GGUF file type, and for the dominant
    // tensor type of a model whose file type is absent.
    static std::string QuantizationName(uint32_t ggmlFileType);
    static std::string QuantizationNameForType(uint32_t ggmlType);
};

} // namespace deep2
