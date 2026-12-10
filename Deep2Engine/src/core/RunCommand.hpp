// The run command.
//
// It is the part of the command line that runs a model: it resolves a model
// name to a file, loads the tokenizer, drives the decode session and writes
// the answer out.
//
// ---------------------------------------------------------------------------
// What it is built on
// ---------------------------------------------------------------------------
//
// Nothing here is a second implementation of anything. The run is the same
// run the certification gate performs, through the same pieces:
//
//   the resolver        ModelShow::Resolve
//   the tokenizer       GgufTokenizer
//   the engine          Deep2Engine::executeROMForwardStep
//   the session         DecodeSession::generate
//   the sampler         Deep2Rom::Inference::Sampler
//
// A run that took a different path from the gate would be a run that
// certified nothing, so the run is the gate's path with a name and a
// prompt in front of it. The session is the gate's session, so the prompt
// is one pass, the cache is one ring, and the boundaries are the ones the
// gate records.
//
// ---------------------------------------------------------------------------
// The failure behaviour
// ---------------------------------------------------------------------------
//
// The command fails closed. It returns:
//
//   0   the run produced tokens
//   1   the run failed, and the reason is on the error stream
//   2   the arguments could not be read
//
// A run that produced nothing is a failure and not an empty answer: a
// command that prints nothing and exits zero is indistinguishable from a
// model that thought the answer was silence.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

// The engine and the tokenizer live outside this namespace, and the
// declarations below have to name the same types the definitions do.
struct Deep2Engine;
namespace Deep2Rom {
namespace Inference {
class GgufTokenizer;
} // namespace Inference
} // namespace Deep2Rom

namespace deep2 {

// One run.
struct RunOptions {
    // The model: a path, the name of a file in a model directory, or a name
    // and a tag as the Ollama manifest store writes them, such as
    // "nemotron-3.5-lightning:30b".
    std::string model;

    // The prompt. The text the model continues.
    std::string prompt;

    // How many tokens to generate at most.
    uint32_t maxTokens = 32;

    // The device the step runs on.
    //
    // The CPU path and the resident path are different code, so the choice
    // is explicit and it is reported in the receipt. It is not a fallback
    // order: a run asked for the GPU does not quietly become a CPU run.
    bool gpu = false;

    // Whether the tokens are written as they are produced.
    bool stream = true;

    // Whether the run takes the largest logit every time.
    //
    // A greedy run is reproducible, which is what a receipt can attest to.
    // A sampled run depends on the seed, and the seed is in the receipt.
    bool greedy = true;

    // The sampling temperature. Zero means greedy.
    float temperature = 0.0f;

    // The top-k and top-p filtering of a sampled run.
    int32_t topK = 0;
    float topP = 1.0f;

    // The seed of a sampled run.
    uint32_t seed = 42;

    // The context to run with. Zero means the window the engine chooses.
    uint32_t context = 0;

    // Whether the run reads prompts from the standard input, one after the
    // other, and keeps the conversation between them.
    bool interactive = false;

    // Whether the prompt is wrapped in the model's own chat template.
    bool chat = false;

    // Where the receipt is written. Empty means no receipt file.
    std::string receiptPath;

    // Whether the result is printed as JSON.
    bool json = false;

    // Whether the boundaries of the run are printed.
    bool trace = false;

    // Whether the diagnostics are suppressed. The answer is still written.
    bool quiet = false;

    // Agent mode fields
    bool agent = false;

    // The model's own chat template, when the model has one and the build
    // can render it. An agent turn is an instruction, and an instruction has
    // to reach the model the way the model was trained to be spoken to.
    std::string chatTemplate;
    uint32_t maxSteps = 64;
    std::string workspace;

    // Where the model came from, as the resolver found it: "file" for a
    // local GGUF, "ollama-manifest" for a model in Ollama's store,
    // "registry" for one an IDE registry knows. The receipt says which, so
    // that a local run is never described as a store run.
    std::string modelSource;
};

// Run a model and return the exit code.
//
// The answer is written to the standard output and the diagnostics to the
// standard error, so that a caller can pipe the answer somewhere and still
// see why a run failed.
int RunModel(RunOptions& options);

// One turn of a model: the prompt, the tokens and whether it worked.
//
// The agent loop runs its turns through this, so an agent speaks with the
// model the same way the command line does and there is one session, one
// tokenizer and one engine between them.
struct TurnOutput {
    bool ok = false;
    std::string text;
    std::vector<uint32_t> tokens;
    std::string failureStage;
    std::string failureReason;
    double promptMs = 0.0;
    double decodeMs = 0.0;
    double decodeTokensPerSecond = 0.0;
};

TurnOutput RunOneTurn(Deep2Engine& engine,
                      const Deep2Rom::Inference::GgufTokenizer& tokenizer,
                      const RunOptions& options,
                      const std::string& prompt,
                      bool stream);

} // namespace deep2
