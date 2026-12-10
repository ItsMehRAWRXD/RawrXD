// A structural check on a GGUF parse.
//
// The check is not about a particular model. It is about the invariants a
// parse has to hold for any model, and each one of them has been broken at
// some point by a parser that read the file correctly enough to look like it
// was working.
//
// 1. Every tensor the file declares is recovered.
//
//    A parser that loses its place in the metadata section reads the rest of
//    the file as if it were tensor descriptors, and the tensors it does
//    recover are usually one or none, because the garbage names they are
//    given collapse into a single entry.
//
// 2. No tensor has an empty name.
//
//    An empty name is the signature of a name that was read from the wrong
//    offset.
//
// 3. Every tensor's byte range lies inside the weights pool.
//
//    A tensor's offset is relative to the start of the tensor data section,
//    and the section begins after the tensor directory, padded to the
//    alignment the file states. A parser that guesses the alignment instead
//    of reading it puts every tensor at the wrong address, and the last
//    tensor in the file is the one that falls outside the pool.
//
// 4. The required architecture metadata is present.
//
//    A dimension that the file does not state is a dimension the engine
//    cannot have, and it has to be refused rather than assumed.
//
// The model path is the only argument. The expectations are the file's own
// claims, checked against what the parser recovered, so the same test works
// for every model in the corpus.
#include "GGUFLoader.hpp"
#include "core/QuantBlockTraits.hpp"
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void Check(bool ok, const std::string& what) {
    if (ok) {
        std::cout << "  PASS  " << what << "\n";
    } else {
        std::cout << "  FAIL  " << what << "\n";
        ++g_failures;
    }
}

// The packed bytes a tensor takes, from the block-layout traits.
//
// The traits are the same ones the resident path uses, so the size this
// computes is the size the device reads. A layout the traits cannot describe
// has no size, and the tensor is reported rather than assumed.
uint64_t PackedBytes(const GGUFTensorMeta& meta) {
    const auto type = static_cast<ggml_type>(meta.type);
    const uint32_t elementsPerBlock = deep2::Quant::ElementsPerBlock(type);
    const uint32_t blockBytes = deep2::Quant::BlockBytes(type);
    if (elementsPerBlock == 0 || blockBytes == 0) return 0;
    if (meta.dims.empty()) return 0;
    if (meta.dims.size() == 1) {
        // A one-dimensional tensor is a single row.
        const uint64_t cols = meta.dims[0];
        return ((cols + elementsPerBlock - 1) / elementsPerBlock) * blockBytes;
    }
    // A matrix is rows of cols, and each row is a whole number of blocks.
    const uint64_t rows = meta.dims[0];
    const uint64_t cols = meta.dims[1];
    return rows * (((cols + elementsPerBlock - 1) / elementsPerBlock) * blockBytes);
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: test_gguf_parse_structure <model.gguf> [model.gguf...]\n";
        return 2;
    }

    for (int a = 1; a < argc; ++a) {
        const std::string modelPath = argv[a];
        std::cout << "\n=== " << modelPath << " ===\n";

        EngineContext ctx;
        if (!LoadUniversalBlob(modelPath, &ctx)) {
            std::cout << "  FAIL  the file did not parse at all\n";
            ++g_failures;
            continue;
        }

        std::cout << "  declared tensors: " << ctx.cfg.tensorCount
                  << "   recovered: " << ctx.tensors.size() << "\n";

        // 1. Every declared tensor is recovered.
        Check(ctx.tensors.size() == ctx.cfg.tensorCount,
              "every declared tensor was recovered (" +
                  std::to_string(ctx.tensors.size()) + " of " +
                  std::to_string(ctx.cfg.tensorCount) + ")");

        // 2. No tensor has an empty name.
        size_t emptyNames = 0;
        for (const auto& [name, meta] : ctx.tensors) {
            if (name.empty()) ++emptyNames;
        }
        Check(emptyNames == 0,
              "no tensor has an empty name (" + std::to_string(emptyNames) + " empty)");

        // 3. Every tensor's byte range lies inside the weights pool.
        const uint64_t poolBytes = static_cast<uint64_t>(ctx.tensorWeightsPool.size());
        size_t outOfRange = 0;
        size_t undescribed = 0;
        std::string firstBad;
        for (const auto& [name, meta] : ctx.tensors) {
            const uint64_t bytes = PackedBytes(meta);
            if (bytes == 0) {
                ++undescribed;
                continue;
            }
            if (meta.offset > poolBytes || (poolBytes - meta.offset) < bytes) {
                if (outOfRange == 0) firstBad = name;
                ++outOfRange;
            }
        }
        Check(outOfRange == 0,
              "every tensor's byte range is inside the weights pool (" +
                  std::to_string(outOfRange) + " outside" +
                  (outOfRange ? ", first is '" + firstBad + "'" : "") + ")");
        // A type the traits cannot describe is reported, not failed: the
        // file may legitimately hold a format this engine does not execute.
        if (undescribed) {
            std::cout << "  NOTE  " << undescribed
                      << " tensor(s) use a format with no block layout\n";
        }

        // 4. The required architecture metadata is present.
        Check(ctx.cfg.hiddenDim > 0, "the hidden dimension is stated");
        Check(ctx.cfg.numLayers > 0, "the layer count is stated");
        Check(ctx.cfg.numHeads > 0, "the head count is stated");
        Check(ctx.cfg.vocabSize > 0, "the vocabulary size is stated");
        Check(ctx.cfg.intermediateDim > 0, "the feed-forward width is stated");
    }

    std::cout << "\n";
    if (g_failures) {
        std::cout << "RESULT: FAIL (" << g_failures << " check(s) failed)\n";
        return 1;
    }
    std::cout << "RESULT: PASS (every structural invariant held)\n";
    return 0;
}
