// The model description, checked against the real files.
//
// Three things are checked, and they are the three the description depends
// on: the metadata comes out of the file, an alias and a manifest resolve to
// the file they name, and the body the server sends has the shape a client
// expects.
//
// The models used are the ones on this machine, so a field that is wrong
// here is wrong for a model anybody would actually ask about.
#include "core/ModelShow.hpp"
#include "core/TinyJson.hpp"

#include <cmath>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool ok, const std::string& what) {
    ++g_checks;
    if (ok) {
        std::cout << "  PASS  " << what << "\n";
    } else {
        std::cout << "  FAIL  " << what << "\n";
        ++g_failures;
    }
}

const char* kPhi3 = "G:/~dev/rawrxd/models/phi3-mini-Q2_K.gguf";
const char* kTinyLlama = "G:/~dev/rawrxd/models/tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf";
const char* kLlama32 = "G:/~dev/rawrxd/models/llama3.2-3b-Q2_K.gguf";
const char* kQwen3 = "G:/~dev/rawrxd/models/nemotron30b.gguf";

bool FileExists(const char* path) {
    std::ifstream f(path, std::ios::binary);
    return f.is_open();
}

// ---------------------------------------------------------------------------
// The JSON reader, on its own.
//
// A reader that cannot read is a reader that cannot be trusted to have
// failed correctly.
// ---------------------------------------------------------------------------
void TestTinyJson() {
    std::cout << "\n=== the JSON reader ===\n";

    deep2::tinyjson::Value v;
    std::string error;
    bool ok = deep2::tinyjson::parse(
        R"({"a":1,"b":"two","c":[1,2,3],"d":{"e":true},"f":null,"g":-2.5})", v, error);
    Check(ok, "a document with every kind of value is read");
    if (ok) {
        Check(v.find("a") && v.find("a")->asInt() == 1, "an integer reads as an integer");
        Check(v.findString("b") == "two", "a string reads as a string");
        Check(v.find("c") && v.find("c")->elements().size() == 3, "an array reads as an array");
        Check(v.find("d") && v.find("d")->find("e") && v.find("d")->find("e")->asBool(),
              "a nested object reads");
        Check(v.find("f") && v.find("f")->isNull(), "a null reads as null");
        Check(v.find("g") && std::fabs(v.find("g")->asDouble() + 2.5) < 1e-9,
              "a negative double reads");
    }

    // The escapes, which are where a reader usually goes wrong.
    deep2::tinyjson::Value esc;
    ok = deep2::tinyjson::parse(R"({"s":"a\"b\\c\nd\te"})", esc, error);
    Check(ok, "a string with escapes is read");
    if (ok) {
        Check(esc.findString("s") == "a\"b\\c\nd\te", "the escapes come back as themselves");
    }

    // A code point outside the basic plane, which is a surrogate pair.
    deep2::tinyjson::Value uni;
    ok = deep2::tinyjson::parse(R"({"s":"\ud83d\ude00"})", uni, error);
    Check(ok, "a surrogate pair is read");
    if (ok) {
        Check(uni.findString("s") == "\xf0\x9f\x98\x80", "a surrogate pair is one code point");
    }

    // The refusals.
    deep2::tinyjson::Value bad;
    Check(!deep2::tinyjson::parse("{", bad, error), "a truncated object is refused");
    Check(!deep2::tinyjson::parse("{\"a\":}", bad, error), "a missing value is refused");
    Check(!deep2::tinyjson::parse("{} trailing", bad, error), "trailing content is refused");
    Check(!deep2::tinyjson::parse("[1,2,]", bad, error), "a trailing comma is refused");

    // The round trip.
    deep2::tinyjson::Value again;
    ok = deep2::tinyjson::parse(v.dump(), again, error);
    Check(ok, "a document reads back from its own text");
    if (ok) {
        Check(again.findString("b") == "two", "the round trip keeps the values");
    }
}

// ---------------------------------------------------------------------------
// The description of a real model.
// ---------------------------------------------------------------------------
void TestDescribe() {
    std::cout << "\n=== the description of a real model ===\n";

    if (!FileExists(kPhi3)) {
        std::cout << "  SKIP  the model is not on this machine\n";
        return;
    }

    const deep2::ModelShowResult r = deep2::ModelShow::DescribeByName(kPhi3);
    Check(r.metadataValid, "the model is described");
    if (!r.metadataValid) return;

    Check(r.architecture == "phi3", "the architecture is the one the file states (" + r.architecture + ")");
    Check(r.embeddingLength == 3072, "the embedding length is read from the file");
    Check(r.layerCount == 32, "the layer count is read from the file");
    Check(r.attentionHeads == 32, "the head count is read from the file");
    Check(r.contextLength == 131072, "the context length is read from the file");
    Check(r.tensorCount == 197, "every tensor is counted (" + std::to_string(r.tensorCount) + ")");
    Check(r.parameterCount > 3000000000ull && r.parameterCount < 4000000000ull,
          "the parameter count is the model's own (" + r.parameterSize + ")");
    Check(!r.quantization.empty(), "the quantization is reported (" + r.quantization + ")");
    Check(r.fileBytes == 1509949440ull, "the file size is the file's own");
    Check(r.estimatedVramBytes > r.weightVramBytes,
          "the admission estimate is more than the weights alone");

    // The working memory is broken into its parts rather than given as one
    // number, because the parts are what decide whether a model fits.
    Check(r.activationBytes > 0, "the live set of one layer is estimated (" +
          std::to_string(r.activationBytes) + " bytes)");
    Check(r.stagingBytes > 0, "the staging buffers are estimated");
    Check(r.allocationOverheadBytes > 0, "the allocator overhead is estimated");
    Check(r.estimatedVramBytes ==
              r.weightVramBytes + r.kvCacheBytes + r.persistentScratchBytes +
                  r.activationBytes + r.stagingBytes + r.allocationOverheadBytes,
          "the total is the sum of the parts");
    Check(r.kvCacheBytes > 0, "the key/value cache is estimated at the stated context");

    // The chat template is in the file, so it is read from the file.
    Check(!r.chatTemplate.empty(), "the chat template is read from the file");

    // A field the file does not carry is not invented.
    Check(r.systemPrompt.empty(), "a system prompt the file does not have is not invented");
    Check(r.modelfile.empty(), "a modelfile is not invented for a file with no manifest");

    // A model that is not there is a failure, not an empty description.
    const deep2::ModelShowResult missing =
        deep2::ModelShow::DescribeByName("G:/~dev/rawrxd/models/no-such-model.gguf");
    Check(!missing.metadataValid, "a model that is not there is not described");
}

// ---------------------------------------------------------------------------
// The resolution of a name.
// ---------------------------------------------------------------------------
void TestResolve() {
    std::cout << "\n=== the resolution of a name ===\n";

    if (!FileExists(kPhi3)) {
        std::cout << "  SKIP  the model is not on this machine\n";
        return;
    }

    // A path.
    deep2::ModelShow::Resolved r = deep2::ModelShow::Resolve(kPhi3);
    Check(r.found && r.source == "file", "a path resolves to the file");

    // A name that is the file's own name.
    r = deep2::ModelShow::Resolve("phi3-mini-Q2_K");
    Check(r.found, "a file name resolves to the file");

    // A name that is not there.
    r = deep2::ModelShow::Resolve("no-such-model-anywhere");
    Check(!r.found && !r.reason.empty(), "a name that is not there is reported, not guessed");

    // The Ollama manifest store, when it has the model.
    const deep2::ModelShow::SearchPaths& paths = deep2::ModelShow::GetSearchPaths();
    if (!paths.ollamaHome.empty()) {
        const std::string manifest = paths.ollamaHome + "/models/manifests/registry.ollama.ai/library/qwen3/8b";
        if (FileExists(manifest.c_str())) {
            r = deep2::ModelShow::Resolve("qwen3:8b");
            Check(r.found && r.source == "ollama-manifest",
                  "an Ollama name and tag resolve through the manifest");
            if (r.found) {
                Check(!r.path.empty() && FileExists(r.path.c_str()),
                      "the manifest resolves to a file that exists");
                const deep2::ModelShowResult m = deep2::ModelShow::Describe(r);
                Check(m.metadataValid, "the model the manifest names can be described");
                Check(m.architecture == "qwen3",
                      "the architecture is the one the file states (" + m.architecture + ")");
                Check(m.gqaRatio == 4,
                      "the grouped-query ratio is read from the head counts (" +
                          std::to_string(m.gqaRatio) + ")");
                Check(!m.stopSequences.empty(),
                      "the stop sequences come from the manifest (" +
                          std::to_string(m.stopSequences.size()) + ")");
                Check(!m.modelfile.empty(), "the modelfile is assembled from the manifest");
                Check(!m.license.empty(), "the licence comes from the manifest");
            }
        } else {
            std::cout << "  SKIP  the Ollama manifest store does not have qwen3:8b\n";
        }
    }
}

// ---------------------------------------------------------------------------
// The body the server sends.
// ---------------------------------------------------------------------------
void TestApiBody() {
    std::cout << "\n=== the body the server sends ===\n";

    if (!FileExists(kPhi3)) {
        std::cout << "  SKIP  the model is not on this machine\n";
        return;
    }
    const deep2::ModelShowResult r = deep2::ModelShow::DescribeByName(kPhi3);
    const std::string body = deep2::ModelShow::ToOllamaJsonText(r);

    deep2::tinyjson::Value doc;
    std::string error;
    Check(deep2::tinyjson::parse(body, doc, error), "the body is a readable document");
    if (!doc.isObject()) return;

    // The fields a client of this endpoint reads.
    for (const char* field : { "license", "modelfile", "parameters", "template",
                               "details", "model_info" }) {
        Check(doc.has(field), std::string("the body carries ") + field);
    }
    const deep2::tinyjson::Value* details = doc.find("details");
    Check(details && details->isObject(), "the details are an object");
    if (details) {
        for (const char* field : { "parent_model", "format", "family", "families",
                                   "parameter_size", "quantization_level" }) {
            Check(details->has(field), std::string("the details carry ") + field);
        }
        Check(details->findString("format") == "gguf", "the format is the file's own");
        Check(details->findString("family") == "phi3", "the family is the architecture");
        Check(details->findString("parameter_size") == r.parameterSize,
              "the parameter size is the one that was computed");
    }
    const deep2::tinyjson::Value* info = doc.find("model_info");
    Check(info && info->isObject(), "the model info is an object");
    if (info) {
        Check(info->findString("general.architecture") == "phi3",
              "the model info carries the architecture");
    }
}

} // namespace

int main() {
    std::cout << "=== the model description ===\n";
    TestTinyJson();
    TestDescribe();
    TestResolve();
    TestApiBody();

    std::cout << "\n";
    if (g_failures) {
        std::cout << "RESULT: FAIL (" << g_failures << " of " << g_checks << " checks failed)\n";
        return 1;
    }
    std::cout << "RESULT: PASS (" << g_checks << " checks passed)\n";
    return 0;
}
