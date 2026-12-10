// The certification gates.
//
// The implementation of the gates that live in src/core/CertificationGates.hpp.
//
// The gates are the evidence that the ROM execution path is correct, and
// they live in their own translation unit so that the certification path
// does not depend on the build of the tool it certifies. A gate that is
// compiled with the thing it certifies stops running when that thing stops
// building, and a gate that stops running passes.
//
// The Llama reference is here, and not in the header, because it is an
// implementation detail of the gates: it is written from the model's own
// layout and shares no code with the executor beyond the tensor reader.
//
// This is the tool that decides whether the ROM execution path is correct.
//
// It exists as its own program, and not as a command inside the oracle
// tool, for one reason: the certification path must not depend on the
// oracle tool's build. A gate that is compiled with the thing it certifies
// is a gate that stops running when the thing it certifies stops building,
// and a gate that stops running is a gate that passes.
//
// ---------------------------------------------------------------------------
// What it checks
// ---------------------------------------------------------------------------
//
//   llama-parity  The executor against an independent reference, stage by
//                 stage and over a whole decode.
//
//   generate      A generation through the ROM path, with a receipt.
//
// ---------------------------------------------------------------------------
// The reference
// ---------------------------------------------------------------------------
//
// The Llama reference in this file is written from the model's own layout
// and shares no code with the executor beyond the tensor reader. It reads
// the weights where it uses them and releases them afterwards, so the peak
// host memory is one layer rather than the whole model.
//
// The key and the value cache is held in the same half precision the
// executor's ring holds it in. A reference that kept them in f32 would
// differ from the executor for a reason that has nothing to do with
// whether the executor is right.
//
// ---------------------------------------------------------------------------
// The failure behaviour
// ---------------------------------------------------------------------------
//
// The harness fails closed. It returns:
//
//   0   the check passed and the receipt was written
//   1   the check failed, and the reason is in the output
//   3   the run threw, and the exception is in the output
//   77  there is no model, so the check could not run
//
// A gate that dies without saying why is a gate that cannot be trusted, so
// the exception is caught here and reported rather than left to terminate
// the process with a status code that names nothing.

#include "core/CertificationGates.hpp"
#include "TensorROM.hpp"
#include "Deep2Engine.hpp"
#include "quant_kernels.hpp"
#include "core/DecodeSession.hpp"
#include "core/GgufTokenizer.hpp"
#include "core/KvWindowPlan.hpp"
#include "core/LlamaReference.hpp"
#include "core/ParityTolerance.hpp"
#include "core/Sampling.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <windows.h>
#include <bcrypt.h>

namespace deep2 {
namespace cert {

using Deep2Rom::Inference::GgufTokenizer;
using Deep2Rom::Inference::Sampler;

// ---------------------------------------------------------------------------
// The receipt.
//
// A receipt is evidence, so it has to be trustworthy.
//
//   - it is written to a temporary file next to the target and renamed into
//     place, so a reader never sees a half-written receipt;
//   - a run that was asked to produce a receipt but could not is a failure,
//     not a silent success;
//   - the receipt records the identity of the model it came from, the run it
//     belongs to, and the configuration it was produced under, so a later
//     reader can tell whether the evidence is current.
// ---------------------------------------------------------------------------

const char* kReceiptSchemaVersion = "deep2.cert.receipt/1";

std::string certificationRunId() {
    const char* fromEnvironment = std::getenv("DEEP2_CERT_RUN_ID");
    if (fromEnvironment && fromEnvironment[0] != '\0') {
        return std::string(fromEnvironment);
    }
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char buffer[64] = {0};
    std::strftime(buffer, sizeof(buffer), "%Y%m%dT%H%M%SZ", &utc);
    return std::string(buffer);
}

bool writeReceiptAtomic(const std::string& path, const std::string& content, std::string& errorOut) {
    if (path.empty()) {
        errorOut = "no receipt path was given";
        return false;
    }
    const std::string temp = path + ".tmp";
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        if (!out) {
            errorOut = "the receipt temporary file could not be opened: " + temp;
            return false;
        }
        out << content;
        out.flush();
        if (!out) {
            errorOut = "the receipt could not be written: " + temp;
            std::remove(temp.c_str());
            return false;
        }
    }
    std::remove(path.c_str());
    if (std::rename(temp.c_str(), path.c_str()) != 0) {
        std::remove(temp.c_str());
        errorOut = "the receipt could not be moved into place: " + path;
        return false;
    }
    return true;
}

// SHA-256 over a buffer, using the Windows cryptography primitives so the
// receipt carries the same hash the rest of the project uses.
bool sha256Hex(const unsigned char* data, size_t size, std::string& hexOut) {
    hexOut.clear();
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }
    DWORD objectLength = 0;
    DWORD returned = 0;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
                          sizeof(objectLength), &returned, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return false;
    }
    std::vector<unsigned char> hashObject(objectLength);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(algorithm, &hash, hashObject.data(), objectLength, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return false;
    }
    bool ok = true;
    if (size > 0 && BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) != 0) {
        ok = false;
    }
    unsigned char digest[32] = {0};
    if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) != 0) {
        ok = false;
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) return false;

    static const char* hex = "0123456789abcdef";
    hexOut.reserve(64);
    for (unsigned char c : digest) {
        hexOut.push_back(hex[c >> 4]);
        hexOut.push_back(hex[c & 0x0F]);
    }
    return true;
}

// The identity of the model a receipt was produced from.
struct ModelIdentity {
    std::string path;
    unsigned long long size = 0;
    std::string sha256HeadTail; // SHA-256 over the first and last megabyte
    bool readable = false;
};

// Hashes the head and the tail of the model file. A full hash of a
// multi-gigabyte model is not worth the time on every certification run, and
// the head and the tail together identify the file unambiguously for the
// purpose of detecting that the model changed.
ModelIdentity describeModel(const std::string& path) {
    ModelIdentity id;
    id.path = path;
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return id;
    const std::streamsize size = in.tellg();
    if (size <= 0) return id;
    id.size = static_cast<unsigned long long>(size);

    constexpr std::streamsize kWindow = 1 << 20;
    std::vector<unsigned char> head(static_cast<size_t>(kWindow));
    std::vector<unsigned char> tail;
    in.seekg(0, std::ios::beg);
    in.read(reinterpret_cast<char*>(head.data()), kWindow);
    const std::streamsize headRead = in.gcount();
    if (headRead <= 0) return id;
    head.resize(static_cast<size_t>(headRead));

    if (id.size > static_cast<unsigned long long>(kWindow)) {
        tail.resize(static_cast<size_t>(kWindow));
        in.seekg(-kWindow, std::ios::end);
        in.read(reinterpret_cast<char*>(tail.data()), kWindow);
        const std::streamsize tailRead = in.gcount();
        tail.resize(static_cast<size_t>(tailRead > 0 ? tailRead : 0));
    }

    std::vector<unsigned char> combined;
    combined.reserve(head.size() + tail.size() + 1);
    combined.insert(combined.end(), head.begin(), head.end());
    combined.push_back(0);
    combined.insert(combined.end(), tail.begin(), tail.end());

    if (sha256Hex(combined.data(), combined.size(), id.sha256HeadTail)) {
        id.readable = true;
    }
    return id;
}

// ---------------------------------------------------------------------------
// The independent Llama reference.
//
// Written from the model's own layout, and sharing no code with the
// executor beyond the tensor reader.
//
//   - the query, the key and the value are three separate matrices, not one
//     fused matrix
//   - the key and the value are narrower than the hidden size when the model
//     groups query heads, and the key head a query head reads is its own
//     divided by the group size
//   - the feed-forward is gated with a separate gate projection
//   - the rotary pairs the elements half a head apart rather than the ones
//     next to each other
//   - the rotary frequency base is a model value and is not always 10000
// ---------------------------------------------------------------------------

// RMSNorm: out = w * x / sqrt(mean(x^2) + eps), in place on x.
//
// The reference has its own copy of this, in core/LlamaReference.hpp, and
// there is one copy of it: two definitions of the same helper in the same
// namespace is a redefinition, and a redefinition that is only a warning
// today is a build that stops tomorrow.



// ---------------------------------------------------------------------------
// The comparison.
// ---------------------------------------------------------------------------

// The difference between two vectors, in the forms a gate has to report.
struct VectorComparison {
    double maxAbsDiff = 0.0;
    double rmsError = 0.0;
    double cosine = 0.0;
    size_t maxAt = 0;
    size_t countA = 0;
    size_t countB = 0;
    bool sameSize = false;
};

VectorComparison CompareVectors(const std::vector<float>& a, const std::vector<float>& b) {
    VectorComparison c;
    c.countA = a.size();
    c.countB = b.size();
    c.sameSize = (a.size() == b.size());
    if (!c.sameSize || a.empty()) return c;

    double sumSquares = 0.0;
    double dot = 0.0;
    double normA = 0.0;
    double normB = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        const double x = static_cast<double>(a[i]);
        const double y = static_cast<double>(b[i]);
        const double d = std::fabs(x - y);
        if (d > c.maxAbsDiff) {
            c.maxAbsDiff = d;
            c.maxAt = i;
        }
        sumSquares += d * d;
        dot += x * y;
        normA += x * x;
        normB += y * y;
    }
    c.rmsError = std::sqrt(sumSquares / static_cast<double>(a.size()));
    const double denom = std::sqrt(normA) * std::sqrt(normB);
    c.cosine = (denom > 0.0) ? (dot / denom) : 0.0;
    return c;
}

// The stages, in the order the pass computes them.
const char* kStageOrder[] = {
    "0.embedding",
    "1.attn_norm_out",
    "2.q", "3.k", "4.v",
    "5.q_rope", "6.k_rope",
    "7.attention",
    "8.attn_proj",
    "9.ffn_norm_out",
    "10.ffn_gate", "11.ffn_up", "12.ffn_swiglu", "13.ffn_down",
    "14.residual",
};

// A stage is divergent when the element-wise difference is above the noise
// floor of the arithmetic.
//
// The floor is the difference that two orderings of the same sum can
// produce. The reference and the executor sum the same terms in a
// different order, so their last bits differ, and a tolerance that is
// smaller than that noise would report a divergence that is not there.
constexpr double kStageMaxAbsTolerance = 1e-3;
constexpr double kStageRelTolerance = 1e-4;

struct StageComparison {
    std::string name;
    VectorComparison comparison;
    bool present = false;
    bool divergent = false;
};

std::vector<StageComparison> CompareStages(
    const std::map<std::string, std::vector<float>>& reference,
    const std::map<std::string, std::vector<float>>& executor) {
    std::vector<StageComparison> out;
    for (const char* name : kStageOrder) {
        StageComparison stage;
        stage.name = name;
        const auto rit = reference.find(name);
        const auto eit = executor.find(name);
        if (rit != reference.end() && eit != executor.end()) {
            stage.present = true;
            stage.comparison = CompareVectors(rit->second, eit->second);
            double refNorm = 0.0;
            for (float v : rit->second) refNorm += std::fabs(static_cast<double>(v));
            const double rel = (refNorm > 1e-12)
                                   ? (stage.comparison.rmsError /
                                      (refNorm / static_cast<double>(rit->second.size())))
                                   : 0.0;
            stage.divergent = (stage.comparison.maxAbsDiff > kStageMaxAbsTolerance) ||
                              (rel > kStageRelTolerance);
        }
        out.push_back(stage);
    }
    return out;
}

// The keys and the values of one layer of the ring, as f32.
//
// The ring holds them in half precision, so the comparison is done on the
// half-precision values: the two paths have to agree on the bits they
// store, not on the f32 values they would have had before the conversion.
std::vector<float> RingRowF32(const HostKvRing& ring, uint32_t layer,
                               uint32_t logicalPos, bool keys) {
    const uint16_t* row = keys ? ring.keyRow(layer, logicalPos) : ring.valueRow(layer, logicalPos);
    if (!row) return {};
    std::vector<float> out(ring.hiddenDim());
    for (uint32_t i = 0; i < ring.hiddenDim(); ++i) {
        out[i] = deep2::KvHalfToFloat(row[i]);
    }
    return out;
}

int argmaxOf(const std::vector<float>& v) {
    if (v.empty()) return -1;
    int best = 0;
    for (size_t i = 1; i < v.size(); ++i) {
        if (v[i] > v[best]) best = static_cast<int>(i);
    }
    return best;
}

// ---------------------------------------------------------------------------
// A small JSON writer.
//
// The report is machine-readable so that a reader does not have to parse
// the human-readable lines to find out what happened.
// ---------------------------------------------------------------------------
class JsonWriter {
public:
    void beginObject() { open('{', '}'); }
    void endObject() { close('}'); }
    void beginArray() { open('[', ']'); }
    void endArray() { close(']'); }

    void key(const std::string& k) {
        prefix();
        m_out << "\"" << escape(k) << "\":";
        m_afterKey = true;
    }
    void value(const std::string& v) { prefix(); m_out << "\"" << escape(v) << "\""; }
    void value(const char* v) { value(std::string(v)); }
    void value(double v) {
        std::ostringstream os;
        os.precision(10);
        os << v;
        prefix();
        m_out << os.str();
    }
    void value(long long v) { prefix(); m_out << std::to_string(v); }
    void value(bool v) { prefix(); m_out << (v ? "true" : "false"); }

    void field(const std::string& k, const std::string& v) { key(k); value(v); }
    void field(const std::string& k, const char* v) { key(k); value(v); }
    void field(const std::string& k, double v) { key(k); value(v); }
    void field(const std::string& k, long long v) { key(k); value(v); }
    void field(const std::string& k, bool v) { key(k); value(v); }
    void field(const std::string& k, int v) { key(k); value(static_cast<long long>(v)); }
    void field(const std::string& k, unsigned int v) { key(k); value(static_cast<long long>(v)); }
    void field(const std::string& k, size_t v) { key(k); value(static_cast<long long>(v)); }

    // The report as a string.
    //
    // It is returned by value: ostringstream::str() hands back a temporary,
    // and a reference to it dangles the moment the call is made. A report
    // that reads back as garbage is worse than no report.
    std::string str() const { return m_out.str(); }

private:
    void prefix() {
        if (m_afterKey) { m_afterKey = false; return; }
        if (!m_first) m_out << ",";
        m_first = false;
    }
    void open(char open, char close) {
        prefix();
        m_out << open;
        m_stack.push_back(close);
        m_depth++;
        m_first = true;
    }
    void close(char close) {
        m_depth--;
        if (!m_first) m_out << "\n" << indent();
        m_out << close;
        if (!m_stack.empty()) m_stack.pop_back();
        m_first = false;
    }
    std::string indent() const { return std::string(static_cast<size_t>(m_depth) * 2, ' '); }
    static std::string escape(const std::string& s) {
        std::string out;
        for (char c : s) {
            if (c == '"' || c == '\\') { out += '\\'; out += c; }
            else if (c == '\n') { out += "\\n"; }
            else out += c;
        }
        return out;
    }

    std::ostringstream m_out;
    std::vector<char> m_stack;
    int m_depth = 0;
    bool m_first = true;
    bool m_afterKey = false;
};

// ---------------------------------------------------------------------------
// The Llama executor against the Llama reference.
//
// This is a gate and not a smoke test. It runs the same input through two
// independently written implementations and it fails when they disagree.
//
// The comparison is made stage by stage and not only at the logits, because
// a difference in the logits says that the two disagree and not where. The
// first stage that differs is the one that names the defect.
//
//   rom_cert llama-parity <model.gguf> "<prompt>" [cpu|gpu] [steps] [receipt.json]
// ---------------------------------------------------------------------------
int RunLlamaParity(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: rom_cert llama-parity <model.gguf> \"<prompt>\" "
                     "[cpu|gpu] [steps] [receipt.json]\n";
        return 1;
    }
    const std::string modelPath = argv[2];
    const std::string prompt = (argc > 3) ? argv[3] : "The capital of France is";
    const std::string mode = (argc > 4) ? argv[4] : "cpu";

    // The step count and the receipt path.
    //
    // The step count was added after the receipt path, so an older caller
    // passes the path where the count now goes. The two are told apart by
    // whether the argument is a number: a path is not.
    uint32_t decodeSteps = 2u;
    std::string receiptPath;
    {
        const char* fifth = (argc > 5) ? argv[5] : nullptr;
        const char* sixth = (argc > 6) ? argv[6] : nullptr;
        if (fifth && sixth) {
            decodeSteps = (uint32_t)std::atoi(fifth);
            receiptPath = sixth;
        } else if (fifth) {
            char* end = nullptr;
            const long asNumber = std::strtol(fifth, &end, 10);
            if (end && *end == '\0' && asNumber >= 0) {
                decodeSteps = (uint32_t)asNumber;
            } else {
                receiptPath = fifth;
            }
        }
    }
    const bool forceCpu = (mode != "gpu");

    // A runner without the model cannot run the gate. 77 is the automake
    // convention for "skipped", so CTest reports the gate as Skipped rather
    // than as Passed. A gate that cannot run must be visible in the test
    // report, not green because it did nothing.
    {
        std::ifstream probe(modelPath, std::ios::binary);
        if (!probe) {
            std::cout << "[LLAMA-PARITY] SKIPPED: no model at " << modelPath << "\n" << std::flush;
            return 77;
        }
    }

    TensorROM rom;
    if (!rom.addShard(modelPath) || !rom.finalizeIndex()) {
        std::cerr << "[LLAMA-PARITY] the model could not be indexed\n";
        return 1;
    }
    if (rom.geometry().arch != ModelArch::Llama) {
        std::cerr << "[LLAMA-PARITY] the model is not a llama-family model\n";
        return 1;
    }

    GgufTokenizer tok;
    if (!tok.loadFromGGUF(modelPath)) {
        std::cerr << "[LLAMA-PARITY] the tokenizer could not be loaded\n";
        return 1;
    }

    std::vector<uint32_t> tokens = tok.encode(prompt);
    if (tokens.empty()) {
        std::cerr << "[LLAMA-PARITY] the prompt produced no tokens\n";
        return 1;
    }
    if (tok.bosTokenId() != 0xFFFFFFFFu) {
        tokens.insert(tokens.begin(), tok.bosTokenId());
    }
    std::cerr << "[LLAMA-PARITY] " << tokens.size() << " prompt token(s)\n";

    // ---- the reference ----
    LlamaReference reference;
    if (!reference.loadRom(rom)) return 1;
    reference.captureStages = true;
    const std::vector<float> referenceLogits = reference.forward(tokens);
    if (referenceLogits.empty()) {
        std::cerr << "[LLAMA-PARITY] the reference produced no logits\n";
        return 1;
    }
    // The stages are captured for the prompt only. A later forward would
    // overwrite them with the positions of the decode, and the comparison
    // would then be between two different positions.
    reference.captureStages = false;

    // ---- the executor, full prefix ----
    Deep2Engine engine;
    if (!engine.Initialize(modelPath, "", false)) {
        std::cerr << "[LLAMA-PARITY] the engine could not be initialized\n";
        return 1;
    }

    engine.m_layer0Trace = true;
    engine.m_layer0Checkpoints.clear();
    std::vector<float> executorLogits, executorBaseline;
    if (!engine.executeLlamaROMForwardPass(tokens, executorLogits, executorBaseline, forceCpu)) {
        std::cerr << "[LLAMA-PARITY] the executor's full-prefix pass failed\n";
        return 1;
    }
    const std::map<std::string, std::vector<float>> executorStages = engine.m_layer0Checkpoints;
    engine.m_layer0Checkpoints.clear();
    engine.m_layer0Trace = false;

    // ---- the executor, incremental ----
    //
    // The same prompt, one token at a time, against a cache that is kept
    // between the steps. The result has to be the same as the full-prefix
    // pass: a cache that is carried wrongly is a defect that the full-prefix
    // comparison cannot see.
    const auto& g = rom.geometry();
    const uint32_t kvHeads = static_cast<uint32_t>(g.numKVHeads ? g.numKVHeads : g.numHeads);
    const uint32_t headDim = static_cast<uint32_t>(g.hiddenDim / g.numHeads);
    const uint32_t kvWidth = kvHeads * headDim;
    HostKvRing ring;
    // The window holds the prompt and the tokens that are generated, so it
    // has to be as long as both.
    ring.reset(static_cast<uint32_t>(g.numLayers),
               static_cast<uint32_t>(tokens.size() + decodeSteps + 1), kvWidth);

    std::vector<float> incrementalLogits, incrementalBaseline;
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::vector<uint32_t> one{ tokens[i] };
        if (!engine.executeLlamaROMForwardStep(one, incrementalLogits, incrementalBaseline,
                                               ring, static_cast<uint32_t>(i), forceCpu)) {
            std::cerr << "[LLAMA-PARITY] the executor's incremental pass failed at position "
                      << i << "\n";
            return 1;
        }
    }

    // ---- the comparisons ----
    //
    // The bar on the logits is the documented one: the larger of the
    // absolute floor and the relative tolerance applied to the largest
    // logit. See src/core/ParityTolerance.hpp for why.
    const double logitBar = LogitDifferenceBar(referenceLogits);
    const VectorComparison fullVsReference = CompareVectors(executorLogits, referenceLogits);
    const VectorComparison incrVsReference = CompareVectors(incrementalLogits, referenceLogits);
    const VectorComparison incrVsFull = CompareVectors(incrementalLogits, executorLogits);
    const std::vector<StageComparison> stages = CompareStages(reference.checkpoints, executorStages);

    std::string firstDivergentStage;
    for (const StageComparison& s : stages) {
        if (s.present && s.divergent) { firstDivergentStage = s.name; break; }
    }

    // The key and the value rows of the last position of the first layer.
    VectorComparison keyComparison, valueComparison;
    {
        const uint32_t last = static_cast<uint32_t>(tokens.size()) - 1;
        const std::vector<float> refKeys = RingRowF32(reference.ring, 0, last, true);
        const std::vector<float> exeKeys = RingRowF32(ring, 0, last, true);
        const std::vector<float> refValues = RingRowF32(reference.ring, 0, last, false);
        const std::vector<float> exeValues = RingRowF32(ring, 0, last, false);
        keyComparison = CompareVectors(refKeys, exeKeys);
        valueComparison = CompareVectors(refValues, exeValues);
    }

    const int argmaxReference = argmaxOf(referenceLogits);
    const int argmaxExecutor = argmaxOf(executorLogits);
    const int argmaxIncremental = argmaxOf(incrementalLogits);
    const bool argmaxAgrees =
        (argmaxReference == argmaxExecutor) && (argmaxReference == argmaxIncremental);

    // ---- the decode, step by step ----
    //
    // The reference has no incremental decode: it re-runs the whole prefix
    // every time, which is what makes it the truth. The executor decodes
    // incrementally, one token at a time, against a cache it keeps.
    //
    // The two are run in lockstep and every step is compared: the logits of
    // the step, the token the reference would sample from them, and the
    // token the executor sampled.
    //
    // The reference's token is the one fed to both. That keeps the
    // comparison about the arithmetic: once the two disagree about the
    // token the sequences would diverge, and every later step would be
    // comparing two different questions.
    //
    // This is the part a first-token comparison cannot see. A model can
    // produce the right first token and then drift, because the drift is in
    // the cache and the cache is only exercised from the second token on.
    struct DecodeStep {
        uint32_t step = 0;
        uint32_t referenceToken = 0;
        uint32_t executorToken = 0;
        bool tokensAgree = false;
        double maxAbsDiff = 0.0;
        double bar = 0.0;
    };
    std::vector<DecodeStep> decodeComparisons;
    int firstDivergentStep = -1;
    double worstStepDiff = 0.0;
    std::vector<uint32_t> generatedTokens;

    if (decodeSteps > 0) {
        std::vector<uint32_t> prefix = tokens;
        std::vector<float> refStep = referenceLogits;
        std::vector<float> exeStep = incrementalLogits;
        for (uint32_t s = 0; s < decodeSteps; ++s) {
            DecodeStep d;
            d.step = s;
            d.referenceToken = static_cast<uint32_t>(argmaxOf(refStep));
            d.executorToken = static_cast<uint32_t>(argmaxOf(exeStep));
            d.tokensAgree = (d.referenceToken == d.executorToken);
            const VectorComparison c = CompareVectors(exeStep, refStep);
            d.maxAbsDiff = c.maxAbsDiff;
            d.bar = LogitDifferenceBar(refStep);
            if (d.maxAbsDiff > worstStepDiff) worstStepDiff = d.maxAbsDiff;
            if (!d.tokensAgree || d.maxAbsDiff > d.bar) {
                if (firstDivergentStep < 0) firstDivergentStep = static_cast<int>(s);
            }
            decodeComparisons.push_back(d);
            generatedTokens.push_back(d.referenceToken);

            // The next step: the reference's token goes into both.
            prefix.push_back(d.referenceToken);
            refStep = reference.forward(prefix);
            const std::vector<uint32_t> one{ d.referenceToken };
            if (!engine.executeLlamaROMForwardStep(one, exeStep, incrementalBaseline, ring,
                                                   static_cast<uint32_t>(prefix.size() - 1),
                                                   forceCpu)) {
                std::cerr << "[LLAMA-PARITY] the executor's decode step failed at step "
                          << s << "\n";
                return 1;
            }
        }
    }

    // ---- the thresholds ----
    //
    // The argmax has to be the same token. A model that produces the same
    // answer to within the noise is a model that agrees, and a model that
    // produces a different answer is not, whatever the size of the
    // difference.
    const bool logitsAgree = (fullVsReference.maxAbsDiff <= logitBar) &&
                             (incrVsReference.maxAbsDiff <= logitBar) &&
                             (incrVsFull.maxAbsDiff <= logitBar);
    const bool stagesAgree = firstDivergentStage.empty();
    const bool ringAgrees = (keyComparison.maxAbsDiff <= 1e-2) &&
                            (valueComparison.maxAbsDiff <= 1e-2);
    // Every decode step has to agree: the same token and the same logits.
    const bool decodeAgrees = (firstDivergentStep < 0);
    const bool pass = logitsAgree && stagesAgree && ringAgrees && argmaxAgrees && decodeAgrees;

    // ---- the report ----
    std::cout << "\n=== LLAMA EXECUTOR AGAINST THE REFERENCE ===\n";
    std::cout << "[LLAMA-PARITY] model=" << modelPath << "\n";
    std::cout << "[LLAMA-PARITY] prompt=" << prompt << "\n";
    std::cout << "[LLAMA-PARITY] mode=" << mode << " tokens=" << tokens.size()
              << " decode_steps=" << decodeSteps << "\n";
    std::cout << "[LLAMA-PARITY] token_ids=";
    for (size_t i = 0; i < tokens.size(); ++i) {
        std::cout << (i ? "," : "") << tokens[i];
    }
    std::cout << "\n";

    std::cout << "\n[LLAMA-PARITY] stage                n       max_abs_diff        rms        cosine   divergent\n";
    for (const StageComparison& s : stages) {
        if (!s.present) {
            std::cout << "[LLAMA-PARITY] " << s.name << "  (not captured)\n";
            continue;
        }
        std::printf("[LLAMA-PARITY] %-18s %6zu  %14.6e  %12.4e  %9.6f  %s\n",
                    s.name.c_str(), s.comparison.countA,
                    s.comparison.maxAbsDiff, s.comparison.rmsError,
                    s.comparison.cosine, s.divergent ? "YES" : "no");
    }

    std::cout << "\n[LLAMA-PARITY] logits full vs reference : max_abs_diff=" << fullVsReference.maxAbsDiff
              << " rms=" << fullVsReference.rmsError
              << " cosine=" << fullVsReference.cosine
              << " argmax=" << argmaxReference << "/" << argmaxExecutor
              << " bar=" << logitBar << "\n";
    std::cout << "[LLAMA-PARITY] logits incr vs reference : max_abs_diff=" << incrVsReference.maxAbsDiff
              << " rms=" << incrVsReference.rmsError
              << " cosine=" << incrVsReference.cosine
              << " argmax=" << argmaxReference << "/" << argmaxIncremental << "\n";
    std::cout << "[LLAMA-PARITY] logits incr vs full     : max_abs_diff=" << incrVsFull.maxAbsDiff
              << " rms=" << incrVsFull.rmsError
              << " cosine=" << incrVsFull.cosine << "\n";
    std::cout << "[LLAMA-PARITY] ring keys  ref vs exe    : max_abs_diff=" << keyComparison.maxAbsDiff << "\n";
    std::cout << "[LLAMA-PARITY] ring values ref vs exe    : max_abs_diff=" << valueComparison.maxAbsDiff << "\n";
    std::cout << "[LLAMA-PARITY] argmax reference=" << argmaxReference
              << " piece=" << tok.piece(static_cast<uint32_t>(argmaxReference))
              << " executor=" << argmaxExecutor
              << " piece=" << tok.piece(static_cast<uint32_t>(argmaxExecutor))
              << " incremental=" << argmaxIncremental
              << " piece=" << tok.piece(static_cast<uint32_t>(argmaxIncremental)) << "\n";
    std::cout << "[LLAMA-PARITY] first divergent stage: "
              << (firstDivergentStage.empty() ? std::string("(none)") : firstDivergentStage) << "\n";

    if (decodeSteps > 0) {
        std::cout << "\n[LLAMA-PARITY] decode step    reference/executor      max_abs_diff        bar   agree\n";
        for (const DecodeStep& d : decodeComparisons) {
            std::printf("[LLAMA-PARITY] %12u  %7u / %-7u  %14.6e  %10.6e  %s\n",
                        d.step, d.referenceToken, d.executorToken, d.maxAbsDiff, d.bar,
                        d.tokensAgree ? "yes" : "NO");
        }
        std::cout << "[LLAMA-PARITY] decode steps=" << decodeComparisons.size()
                  << " worst_max_abs_diff=" << worstStepDiff
                  << " first divergent step: "
                  << (firstDivergentStep < 0 ? std::string("(none)") : std::to_string(firstDivergentStep))
                  << "\n";
    }

    std::cout << "[LLAMA-PARITY] RESULT=" << (pass ? "PASS" : "FAIL") << "\n\n";
    std::cout.flush();

    // The machine-readable receipt.
    {
        JsonWriter j;
        j.beginObject();
        j.field("schema_version", kReceiptSchemaVersion);
        j.field("gate", "llama-parity");
        j.field("cert_run_id", certificationRunId());
        const ModelIdentity modelIdentity = describeModel(modelPath);
        j.field("model", modelPath);
        j.field("model_size_bytes", static_cast<long long>(modelIdentity.size));
        j.field("model_sha256_head_tail", modelIdentity.sha256HeadTail);
        j.field("prompt", prompt);
        j.field("mode", mode);
        j.field("decode_steps", static_cast<long long>(decodeComparisons.size()));
        j.field("result", pass ? "PASS" : "FAIL");
        j.field("first_divergent_stage", firstDivergentStage);
        j.field("first_divergent_step", static_cast<long long>(firstDivergentStep));
        j.field("worst_step_max_abs_diff", worstStepDiff);
        j.field("argmax_reference", static_cast<long long>(argmaxReference));
        j.field("argmax_executor", static_cast<long long>(argmaxExecutor));
        j.field("argmax_incremental", static_cast<long long>(argmaxIncremental));
        j.field("argmax_agrees", argmaxAgrees);
        j.field("logits_agree", logitsAgree);
        j.field("stages_agree", stagesAgree);
        j.field("ring_agrees", ringAgrees);
        j.field("decode_agrees", decodeAgrees);
        j.field("logit_bar", logitBar);
        j.field("logit_bar_absolute_floor", kLogitAbsoluteFloor);
        j.field("logit_bar_relative_tolerance", kLogitRelativeTolerance);
        j.field("max_abs_logit", MaxAbsValue(referenceLogits));

        j.key("token_ids");
        j.beginArray();
        for (uint32_t t : tokens) j.value(static_cast<long long>(t));
        j.endArray();

        j.key("generated_token_ids");
        j.beginArray();
        for (uint32_t t : generatedTokens) j.value(static_cast<long long>(t));
        j.endArray();

        j.key("logits");
        j.beginObject();
        auto writeVector = [&](const char* name, const VectorComparison& c) {
            j.key(name);
            j.beginObject();
            j.field("max_abs_diff", c.maxAbsDiff);
            j.field("rms_error", c.rmsError);
            j.field("cosine_similarity", c.cosine);
            j.field("count", static_cast<long long>(c.countA));
            j.endObject();
        };
        writeVector("full_vs_reference", fullVsReference);
        writeVector("incremental_vs_reference", incrVsReference);
        writeVector("incremental_vs_full", incrVsFull);
        writeVector("ring_keys", keyComparison);
        writeVector("ring_values", valueComparison);
        j.endObject();

        j.key("stages");
        j.beginArray();
        for (const StageComparison& s : stages) {
            j.beginObject();
            j.field("name", s.name);
            j.field("present", s.present);
            j.field("divergent", s.divergent);
            j.field("max_abs_diff", s.comparison.maxAbsDiff);
            j.field("rms_error", s.comparison.rmsError);
            j.field("cosine_similarity", s.comparison.cosine);
            j.endObject();
        }
        j.endArray();

        j.key("decode");
        j.beginArray();
        for (const DecodeStep& d : decodeComparisons) {
            j.beginObject();
            j.field("step", static_cast<long long>(d.step));
            j.field("reference_token", static_cast<long long>(d.referenceToken));
            j.field("executor_token", static_cast<long long>(d.executorToken));
            j.field("tokens_agree", d.tokensAgree);
            j.field("max_abs_diff", d.maxAbsDiff);
            j.field("bar", d.bar);
            j.endObject();
        }
        j.endArray();
        j.endObject();

        const std::string receipt = j.str();
        if (!receiptPath.empty()) {
            std::string error;
            if (!writeReceiptAtomic(receiptPath, receipt + "\n", error)) {
                std::cerr << "[LLAMA-PARITY] the receipt could not be written: " << error << "\n";
                engine.Shutdown();
                return 1;
            }
            std::cout << "[LLAMA-PARITY] the receipt was written to " << receiptPath << "\n";
        } else {
            std::cout << "[LLAMA-PARITY] JSON " << receipt << "\n";
        }
    }

    engine.Shutdown();
    return pass ? 0 : 1;
}

// ---------------------------------------------------------------------------
// The generation gate.
//
// A forward pass is not a generation. The ROM path had the forward pass and
// no generation, and an agent that asked for text got none and no reason.
//
//   rom_cert generate <model.gguf> "<prompt>" [tokens] [cpu|gpu] [receipt.json]
// ---------------------------------------------------------------------------
int RunGenerate(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: rom_cert generate <model.gguf> \"<prompt>\" "
                     "[tokens] [cpu|gpu] [receipt.json]\n";
        return 1;
    }
    const std::string modelPath = argv[2];
    const std::string prompt = (argc > 3) ? argv[3] : "The capital of France is";
    const uint32_t maxTokens = (argc > 4) ? (uint32_t)std::atoi(argv[4]) : 32u;
    const std::string mode = (argc > 5) ? argv[5] : "cpu";
    const std::string receiptPath = (argc > 6) ? argv[6] : "";
    const bool forceCpu = (mode != "gpu");

    {
        std::ifstream probe(modelPath, std::ios::binary);
        if (!probe) {
            std::cout << "[GEN-GATE] SKIPPED: no model at " << modelPath << "\n" << std::flush;
            return 77;
        }
    }

    GgufTokenizer tok;
    if (!tok.loadFromGGUF(modelPath)) {
        std::cerr << "[GEN-GATE] the tokenizer could not be loaded\n";
        return 1;
    }
    std::vector<uint32_t> promptTokens = tok.encode(prompt);
    if (promptTokens.empty()) {
        std::cerr << "[GEN-GATE] the prompt produced no tokens\n";
        return 1;
    }
    if (tok.bosTokenId() != 0xFFFFFFFFu) {
        promptTokens.insert(promptTokens.begin(), tok.bosTokenId());
    }

    const auto loadStart = std::chrono::steady_clock::now();
    Deep2Engine engine;
    if (!engine.Initialize(modelPath, "", false)) {
        std::cerr << "[GEN-GATE] the engine could not be initialized\n";
        return 1;
    }
    const double modelLoadMs = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - loadStart).count();

    const auto& geometry = engine.rom.geometry();
    if (geometry.numHeads == 0 || geometry.hiddenDim == 0 || geometry.numLayers == 0) {
        std::cerr << "[GEN-GATE] the model geometry could not be read\n";
        return 1;
    }
    const uint32_t headDim = static_cast<uint32_t>(geometry.hiddenDim / geometry.numHeads);
    const uint32_t kvHeads = static_cast<uint32_t>(geometry.numKVHeads ? geometry.numKVHeads
                                                                        : geometry.numHeads);
    const uint32_t kvWidth = kvHeads * headDim;
    const uint32_t layers = static_cast<uint32_t>(geometry.numLayers);

    uint32_t window = deep2::DetermineSafeContextWindow(
        static_cast<uint32_t>(geometry.maxSeqLen), layers, kvHeads, headDim,
        deep2::kKvBytesFp16, 4ull * 1024ull * 1024ull * 1024ull);
    const uint32_t needed = static_cast<uint32_t>(promptTokens.size()) + maxTokens + 1;
    if (window < needed) window = needed;
    if (window == 0) window = needed;

    DecodeSession session;
    if (!session.begin(layers, window, kvWidth)) {
        std::cerr << "[GEN-GATE] the session could not be prepared\n";
        return 1;
    }
    session.trace().reached(Stage::kModelFitAdmitted);
    session.trace().reached(Stage::kTensorProviderReady);
    session.trace().reached(Stage::kTokenizerReady);

    Sampler sampler;
    {
        Deep2Rom::Inference::SamplingParams params;
        params.temperature = 0.0f;   // greedy, so the run is reproducible
        params.topP = 1.0f;
        params.topK = 0;
        params.seed = 42;
        sampler.setParams(params);
        sampler.seed(params.seed);
    }

    std::vector<float> logits;
    DecodeSession::Result result;
    {
        // The device the step runs on is the one the caller asked for.
        //
        // A gate that says it runs on the CPU and does not is worse than a
        // gate that fails: the CPU path and the resident path are different
        // code, and a gate that silently measured the resident one was
        // certifying something other than what its name says.
        DecodeSession::Step step =
            [&engine, &session, &logits, forceCpu](const std::vector<uint32_t>& tokens,
                                                    uint32_t position,
                                                    std::vector<float>& out) -> bool {
                return engine.executeROMForwardStep(tokens, out, logits, session.kv(), position,
                                                    forceCpu);
            };
        result = session.generate(step, promptTokens, maxTokens, sampler, true,
                                   tok.eosTokenId());
    }

    // The cold and warm costs, separated.
    result.modelLoadMs = modelLoadMs;
    result.residentPlacementMs = engine.residentPlacementMs();
    result.residentTensorCount = engine.residentTensorCount();
    result.residentPlaced = engine.residentPlaced();

    const std::string text = tok.decode(result.generatedTokens);
    const bool pass = !result.generatedTokens.empty() && result.finished;

    std::cout << "\n=== GENERATION GATE ===\n";
    std::cout << "[GEN-GATE] model=" << modelPath << "\n";
    std::cout << "[GEN-GATE] prompt=" << prompt << "\n";
    std::cout << "[GEN-GATE] mode=" << mode << " max_tokens=" << maxTokens << "\n";
    std::cout << "[GEN-GATE] prompt_tokens=" << result.promptTokens.size()
              << " generated=" << result.generatedTokens.size() << "\n";
    std::cout << "[GEN-GATE] first_token=" << result.firstTokenId
              << " piece=" << tok.piece(result.firstTokenId) << "\n";
    std::cout << "[GEN-GATE] text=" << text << "\n";
    std::cout << "[GEN-GATE] stop_reason=" << result.stopReasonName << "\n";
    std::cout << "[GEN-GATE] context_length=" << result.contextLength << "\n";
    std::cout << "[GEN-GATE] prompt_ms=" << (result.promptSeconds * 1000.0)
              << " decode_ms=" << (result.decodeSeconds * 1000.0)
              << " decode_tps=" << result.decodeTokensPerSecond << "\n";
    std::cout << "[GEN-GATE] model_load_ms=" << result.modelLoadMs
              << " resident_placement_ms=" << result.residentPlacementMs
              << " resident_tensors=" << result.residentTensorCount
              << " resident=" << (result.residentPlaced ? "yes" : "no") << "\n";
    if (!result.failureStage.empty()) {
        std::cout << "[GEN-GATE] failed_at=" << result.failureStage
                  << " reason=" << result.failureReason << "\n";
    }
    std::cout << "[GEN-GATE] RESULT=" << (pass ? "PASS" : "FAIL") << "\n\n";
    result.trace.print();
    std::cout.flush();

    {
        JsonWriter j;
        j.beginObject();
        j.field("schema_version", kReceiptSchemaVersion);
        j.field("gate", "generate");
        j.field("cert_run_id", certificationRunId());
        const ModelIdentity modelIdentity = describeModel(modelPath);
        j.field("model", modelPath);
        j.field("model_size_bytes", static_cast<long long>(modelIdentity.size));
        j.field("model_sha256_head_tail", modelIdentity.sha256HeadTail);
        j.field("prompt", prompt);
        j.field("mode", mode);
        j.field("max_tokens", static_cast<long long>(maxTokens));
        j.field("result", pass ? "PASS" : "FAIL");
        j.field("prompt_token_count", static_cast<long long>(result.promptTokens.size()));
        j.field("generated_token_count", static_cast<long long>(result.generatedTokens.size()));
        j.field("first_token_id", static_cast<long long>(result.firstTokenId));
        j.field("first_token_piece", tok.piece(result.firstTokenId));
        j.field("text", text);
        j.field("stop_reason", result.stopReasonName);
        j.field("context_length", static_cast<long long>(result.contextLength));
        j.field("prompt_ms", result.promptSeconds * 1000.0);
        j.field("decode_ms", result.decodeSeconds * 1000.0);
        j.field("decode_tokens_per_second", result.decodeTokensPerSecond);
        j.field("model_load_ms", result.modelLoadMs);
        j.field("resident_placement_ms", result.residentPlacementMs);
        j.field("resident_tensor_count", static_cast<long long>(result.residentTensorCount));
        j.field("resident_placed", result.residentPlaced);
        j.field("failure_stage", result.failureStage);
        j.field("failure_reason", result.failureReason);

        j.key("token_ids");
        j.beginArray();
        for (uint32_t t : result.generatedTokens) j.value(static_cast<long long>(t));
        j.endArray();

        j.key("boundaries");
        j.beginArray();
        for (const StageEntry& e : result.trace.entries()) {
            j.beginObject();
            j.field("stage", StageName(e.stage));
            j.field("reached", e.reached);
            j.field("failed", e.failed);
            j.field("reason", e.reason);
            j.field("counter", static_cast<long long>(e.counter));
            j.endObject();
        }
        j.endArray();
        j.endObject();

        const std::string receipt = j.str();
        if (!receiptPath.empty()) {
            std::string error;
            if (!writeReceiptAtomic(receiptPath, receipt + "\n", error)) {
                std::cerr << "[GEN-GATE] the receipt could not be written: " << error << "\n";
                engine.Shutdown();
                return 1;
            }
            std::cout << "[GEN-GATE] the receipt was written to " << receiptPath << "\n";
        } else {
            std::cout << "[GEN-GATE] JSON " << receipt << "\n";
        }
    }

    engine.Shutdown();
    return pass ? 0 : 1;
}

// ---------------------------------------------------------------------------
// The Llama family reference, run on its own.
//
// This is the independent answer for a llama-family model, and it is the
// same reference the parity gate compares against.
//
//   llama-oracle <model.gguf> "<prompt>" [topN]
//
// The prompt is tokenized with the model's own tokenizer, the beginning of
// sequence token is prepended, and the reference runs the whole sequence.
// ---------------------------------------------------------------------------
int RunLlamaOracle(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: rom_cert llama-oracle <model.gguf> \"<prompt>\" [tokens]\n";
        return 1;
    }
    const std::string modelPath = argv[2];
    const std::string prompt = (argc > 3) ? argv[3] : "The capital of France is";
    const int topN = (argc > 4) ? std::atoi(argv[4]) : 5;

    TensorROM rom;
    if (!rom.addShard(modelPath) || !rom.finalizeIndex()) {
        std::cerr << "[LLAMA-ORACLE] the model could not be indexed\n";
        return 1;
    }

    GgufTokenizer tok;
    if (!tok.loadFromGGUF(modelPath)) {
        std::cerr << "[LLAMA-ORACLE] the tokenizer could not be loaded\n";
        return 1;
    }

    std::vector<uint32_t> tokens = tok.encode(prompt);
    if (tokens.empty()) {
        std::cerr << "[LLAMA-ORACLE] the prompt produced no tokens\n";
        return 1;
    }
    if (tok.bosTokenId() != 0xFFFFFFFFu) {
        tokens.insert(tokens.begin(), tok.bosTokenId());
    }
    std::cerr << "[LLAMA-ORACLE] " << tokens.size() << " prompt token(s)\n";

    LlamaReference model;
    if (!model.loadRom(rom)) return 1;

    const std::vector<float> logits = model.forward(tokens);
    if (logits.empty()) {
        std::cerr << "[LLAMA-ORACLE] the reference produced no logits\n";
        return 1;
    }

    std::vector<std::pair<float, uint32_t>> ranked;
    ranked.reserve(logits.size());
    for (size_t i = 0; i < logits.size(); ++i) ranked.emplace_back(logits[i], (uint32_t)i);
    std::partial_sort(ranked.begin(),
                      ranked.begin() + (std::min)((size_t)topN, ranked.size()),
                      ranked.end(),
                      [](const auto& a, const auto& b) { return a.first > b.first; });

    std::cout << "[LLAMA-ORACLE] logits=" << logits.size() << " top:";
    for (size_t i = 0; i < ranked.size() && i < (size_t)topN; ++i) {
        std::cout << " [" << tok.piece(ranked[i].second) << ":" << ranked[i].second
                  << "=" << ranked[i].first << "]";
    }
    std::cout << "\n";
    std::cout << "[LLAMA-ORACLE] argmax=" << ranked[0].second
              << " piece=" << tok.piece(ranked[0].second) << "\n";
    std::cout.flush();

    return 0;
}

// ---------------------------------------------------------------------------
// The model admission gate.
//
// Whether a model fits, what it needs, and the largest context that would
// fit. The engine refuses a model that does not fit, and this command
// reports the same numbers without running anything, so the question can
// be asked before the answer is needed.
//
//   admit <model.gguf> [context]
// ---------------------------------------------------------------------------
int RunAdmission(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: rom_cert admit <model.gguf> [context]\n";
        return 1;
    }
    const std::string modelPath = argv[2];
    const uint32_t context = (argc > 3) ? (uint32_t)std::atoi(argv[3]) : 0;

    {
        std::ifstream probe(modelPath, std::ios::binary);
        if (!probe) {
            std::cout << "[ADMISSION] SKIPPED: no model at " << modelPath << "\n" << std::flush;
            return 77;
        }
    }

    TensorROM rom;
    if (!rom.addShard(modelPath) || !rom.finalizeIndex()) {
        std::cerr << "[ADMISSION] the model could not be indexed\n";
        return 1;
    }

    uint64_t packedBytes = 0;
    for (const auto& shard : rom.shards()) {
        packedBytes += shard.dataSize;
    }

    const auto& geometry = rom.geometry();
    uint32_t requested = context;
    if (requested == 0) {
        requested = static_cast<uint32_t>(geometry.maxSeqLen);
        if (requested == 0) requested = 4096;
    }

    deep2::AdmissionPolicy policy;
    policy.countExpandedWeights = false;
    const deep2::AdmissionReport report =
        deep2::EvaluateAdmission(geometry, packedBytes, requested, policy);

    const auto megabytes = [](uint64_t bytes) { return bytes / (1024ull * 1024ull); };

    std::cout << "\n=== MODEL ADMISSION ===\n";
    std::cout << "[ADMISSION] model=" << modelPath << "\n";
    std::cout << "[ADMISSION] arch=" << (int)geometry.arch << " layers=" << geometry.numLayers
              << " hidden=" << geometry.hiddenDim << " heads=" << geometry.numHeads
              << " kvHeads=" << geometry.numKVHeads << " vocab=" << geometry.vocabSize << "\n";
    std::cout << "[ADMISSION] weights=" << megabytes(report.footprint.packedWeightBytes) << " MB"
              << " cache=" << megabytes(report.footprint.kvCacheBytes) << " MB"
              << " scratch=" << megabytes(report.footprint.scratchBytes) << " MB"
              << " reserve=" << megabytes(report.footprint.reserveBytes) << " MB"
              << " total=" << megabytes(report.footprint.totalBytes()) << " MB\n";
    std::cout << "[ADMISSION] commit_limit=" << megabytes(report.commitLimitBytes) << " MB"
              << " commit_available=" << megabytes(report.commitAvailableBytes) << " MB\n";
    std::cout << "[ADMISSION] requested_context=" << report.requestedContext
              << " max_context=" << report.maxContext << "\n";
    std::cout << "[ADMISSION] RESULT=" << (report.admitted ? "ADMITTED" : "REFUSED") << "\n";
    if (!report.admitted) {
        std::cout << "[ADMISSION] reason=" << report.reason << "\n";
    }
    std::cout << "\n";
    std::cout.flush();

    {
        JsonWriter j;
        j.beginObject();
        j.field("schema_version", kReceiptSchemaVersion);
        j.field("gate", "admission");
        j.field("cert_run_id", certificationRunId());
        j.field("model", modelPath);
        j.field("result", report.admitted ? "ADMITTED" : "REFUSED");
        j.field("reason", report.reason);
        j.field("packed_weight_bytes", static_cast<long long>(report.footprint.packedWeightBytes));
        j.field("expanded_weight_bytes", static_cast<long long>(report.footprint.expandedWeightBytes));
        j.field("kv_cache_bytes", static_cast<long long>(report.footprint.kvCacheBytes));
        j.field("scratch_bytes", static_cast<long long>(report.footprint.scratchBytes));
        j.field("reserve_bytes", static_cast<long long>(report.footprint.reserveBytes));
        j.field("total_bytes", static_cast<long long>(report.footprint.totalBytes()));
        j.field("commit_limit_bytes", static_cast<long long>(report.commitLimitBytes));
        j.field("commit_available_bytes", static_cast<long long>(report.commitAvailableBytes));
        j.field("requested_context", static_cast<long long>(report.requestedContext));
        j.field("max_context", static_cast<long long>(report.maxContext));
        j.endObject();
        std::cout << "[ADMISSION] JSON " << j.str() << "\n";
    }

    return report.admitted ? 0 : 1;
}
} // namespace cert
} // namespace deep2
