// ============================================================================
// GenerationSelfTest.cpp — the gate for whether the model speaks.
//
// Every certification in this tree is about the engine's internal
// numbers: the shapes, the layers, the bytes, the cache layout. None of
// them is about whether the model produces text.
//
// A run can pass every gate there is and still answer a question with
// the same word over and over, because the decode pass is broken and the
// first token is all that was ever right. That is not a theory: it is
// what this gate was written to catch, and it caught it.
//
// The gate asks a model a question whose answer is known, and it checks
// that the answer is made of words and not of a repetition.
//
// The exit code is 0 when the model speaks and 1 when it does not, and
// the text is printed either way so that a failure can be read.
//
//   rawr-generation-test --model phi3-mini --tokens 24
// ============================================================================

#include "core/ModelShow.hpp"
#include "core/RunCommand.hpp"

#include "Deep2Engine.hpp"
#include "core/GgufTokenizer.hpp"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    std::string modelName = "phi3-mini";
    uint32_t maxTokens = 24;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--model" && i + 1 < argc) {
            modelName = argv[++i];
        } else if (arg == "--tokens" && i + 1 < argc) {
            maxTokens = static_cast<uint32_t>(std::stoul(argv[++i]));
        } else {
            std::fprintf(stderr, "rawr-generation-test: the option '%s' was not understood\n",
                         arg.c_str());
            return 2;
        }
    }

    const deep2::ModelShow::Resolved resolved = deep2::ModelShow::Resolve(modelName);
    if (!resolved.found) {
        std::fprintf(stderr, "rawr-generation-test: %s\n", resolved.reason.c_str());
        return 1;
    }

    Deep2Rom::Inference::GgufTokenizer tokenizer;
    if (!tokenizer.loadFromGGUF(resolved.path)) {
        std::fprintf(stderr, "rawr-generation-test: the tokenizer could not be loaded\n");
        return 1;
    }

    Deep2Engine engine;
    if (!engine.Initialize(resolved.path, "", false)) {
        std::fprintf(stderr, "rawr-generation-test: the model could not be loaded\n");
        return 1;
    }

    deep2::RunOptions options;
    options.model = modelName;
    options.maxTokens = maxTokens;
    options.greedy = true;      // reproducible
    options.temperature = 0.0f;
    options.topP = 1.0f;
    options.seed = 42;
    options.stream = false;
    options.gpu = true;         // the device the machine has, not the slow one
    options.quiet = true;

    const std::string prompt = "The capital of France is";
    const deep2::TurnOutput turn = deep2::RunOneTurn(engine, tokenizer, options, prompt, false);
    engine.Shutdown();

    if (!turn.ok) {
        std::fprintf(stderr, "rawr-generation-test: the turn failed: %s\n",
                     turn.failureReason.c_str());
        return 1;
    }

    const std::string& text = turn.text;

    // The pieces of the answer, one per token.
    std::vector<std::string> pieces;
    pieces.reserve(turn.tokens.size());
    for (uint32_t id : turn.tokens) pieces.push_back(tokenizer.decode(id));

    // The longest run of one token repeated.
    size_t longestRun = 0;
    size_t run = 0;
    std::string previous;
    for (const std::string& piece : pieces) {
        if (piece == previous) {
            ++run;
        } else {
            run = 1;
            previous = piece;
        }
        if (run > longestRun) longestRun = run;
    }

    // How many different tokens the answer used.
    std::vector<std::string> unique = pieces;
    std::sort(unique.begin(), unique.end());
    unique.erase(std::unique(unique.begin(), unique.end()), unique.end());

    // The gate.
    //
    // A model that answers a question with a repetition is not speaking.
    // The answer has to have some length, it has to use more than a
    // couple of different tokens, and it must not be the same token over
    // and over.
    const bool speaks = !text.empty() &&
                        pieces.size() >= 4 &&
                        longestRun <= 3 &&
                        unique.size() >= 3;

    std::printf("the model said: %s\n", text.c_str());
    std::printf("the answer was %zu tokens, %zu of them different, the longest run of one was %zu\n",
                pieces.size(), unique.size(), longestRun);
    std::printf("RAWR_GENERATION=%s\n", speaks ? "PASS" : "FAIL");
    return speaks ? 0 : 1;
}
