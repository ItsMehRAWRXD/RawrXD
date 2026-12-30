// X1111 hotpatches through the same Deep2Bridge the IDE uses.
// usage: x1111_bridge_test <tinyllama.gguf> <scratch dir> [--cpu]
#include "Win32IDE_Deep2Bridge.h"
#include "core/native_hotpatch.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using rawrxd::x1111::PatchRecord;
using Bytes = std::vector<unsigned char>;

static int g_failures = 0;
static void check(const std::string& name, bool ok, const std::string& detail = "") {
    std::string flat = detail.substr(0, 140);
    for (char& c : flat) if (c == '\n' || c == '\r') c = ' ';
    std::printf("X1111_CHECK_%s=%s %s\n", name.c_str(), ok ? "PASS" : "FAIL", flat.c_str());
    std::fflush(stdout);
    if (!ok) ++g_failures;
}

static std::string fileHash(const std::string& path) {
    uint64_t size = 0;
    Bytes b;
    if (!NativeHotpatch::inspectModelFile(path, size).success) return {};
    b.resize(static_cast<size_t>(size));
    if (!NativeHotpatch::readFileBytes(path, 0, b.data(), b.size()).success) return {};
    return rawrxd::x1111::sha256(b.data(), b.size());
}

struct Sample { bool ok = false; std::string text; std::vector<float> logits; };
static bool sameLogits(const Sample& a, const Sample& b) {
    return !a.logits.empty() && a.logits.size() == b.logits.size() &&
           std::memcmp(a.logits.data(), b.logits.data(), a.logits.size() * sizeof(float)) == 0;
}

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    const std::string model = argv[1], scratch = argv[2];
    if (argc > 3 && std::string(argv[3]) == "--cpu") _putenv_s("RAWR_REAP_CPU_ONLY", "1");
    if (GetFileAttributesA(model.c_str()) == INVALID_FILE_ATTRIBUTES) return 77;
    CreateDirectoryA(scratch.c_str(), nullptr);
    _putenv_s("RAWRXD_GREEDY", "1");
    const std::string sourceHash = fileHash(model);

    // Session copies are written beside the model, so work from a copy in scratch.
    const std::string work = scratch + "\\x1111_model_" + std::to_string(GetCurrentProcessId()) + ".gguf";
    const bool copied = CopyFileA(model.c_str(), work.c_str(), FALSE) != 0;
    check("SCRATCH_COPY", copied, work);
    if (!copied) return 1;
    SetFileAttributesA(work.c_str(), FILE_ATTRIBUTE_NORMAL);

    Deep2Bridge bridge(nullptr);
    std::string error, how;
    const bool loaded = bridge.HotSwapModel(work, error);
    check("LOAD", loaded, error);
    if (!loaded) { DeleteFileA(work.c_str()); return 1; }
    std::printf("X1111_MODE=%s\n", bridge.TensorPatchMode().c_str());

    auto sample = [&]() {
        Sample s;
        s.ok = bridge.GenerateWithLogits("The capital of France is", 8, s.text, s.logits, error);
        if (!s.ok) s.text = "ERROR " + error;
        return s;
    };
    auto read = [&](const std::string& t) {
        uint64_t off = 0, size = 0;
        Bytes b;
        if (bridge.LocateTensor(t, off, size, error)) bridge.ReadTensorBytes(t, 0, static_cast<size_t>(size), b, error);
        return b;
    };
    const Sample base = sample();
    check("BASELINE", base.ok, base.text);
    const Sample again = sample();
    check("BASELINE_REPEATABLE", again.ok && again.text == base.text && sameLogits(base, again));

    struct Case { const char* name; const char* tensor; const char* op; };
    const Case cases[] = {
        {"F32", "output_norm.weight", "f32.flip,0:4096"},
        {"Q4K", "blk.0.attn_output.weight", "q4k.d=0.25,0:all"},
        {"Q6K", "blk.0.ffn_down.weight", "q6k.clear=5,0:all"},
    };
    for (const Case& c : cases) {
        const std::string n = c.name;
        const Bytes before = read(c.tensor);
        PatchRecord rec;
        const bool applied = bridge.ApplyX1111Patch(std::string(c.tensor) + "," + c.op, rec, error);
        check(n + "_APPLY", applied, applied ? rawrxd::x1111::describe(rec) : error);
        if (applied) std::printf("X1111_%s_MODE=%s\n", c.name, bridge.TensorPatchMode().c_str());
        if (!applied) continue;
        check(n + "_BYTES_CHANGED", read(c.tensor) != before);
        const Sample patched = sample();
        check(n + "_LOGITS_CHANGED", patched.ok && !sameLogits(base, patched), patched.text);
        const bool reversed = bridge.ReverseX1111Patch(rec.id, how, error);
        check(n + "_REVERSE", reversed && read(c.tensor) == before, reversed ? how : error);
        const Sample after = sample();
        check(n + "_RESTORED", after.ok && after.text == base.text && sameLogits(base, after), after.text);
    }

    PatchRecord rec;
    auto refused = [&](const char* name, const char* spec, const char* expect) {
        const bool ok = bridge.ApplyX1111Patch(spec, rec, error);
        check(name, !ok && error.find(expect) != std::string::npos, error);
    };
    refused("REJECT_TYPE", "output_norm.weight,q4k.d=0.5", "needs a Q4_K tensor");
    refused("REJECT_UNALIGNED", "blk.0.attn_k.weight,q4k.d=0.5,10:144", "aligned");
    refused("REJECT_RANGE", "output_norm.weight,f32.flip,0:100000", "outside");
    refused("REJECT_UNKNOWN", "no.such.tensor,f32.flip", "Unknown tensor");
    check("REJECT_MISSING_ID", !bridge.ReverseX1111Patch(999, how, error), error);

    // Independent patches reverse in any order; overlapping ones only newest first.
    const Bytes norm = read("output_norm.weight"), key = read("blk.0.attn_k.weight");
    PatchRecord a, b, c;
    bool ok = bridge.ApplyX1111Patch("output_norm.weight,f32.flip,0:4096", a, error) &&
              bridge.ApplyX1111Patch("output_norm.weight,f32.exp=1,2048:4096", b, error) &&
              bridge.ApplyX1111Patch("blk.0.attn_k.weight,q4k.subscale=5", c, error);
    check("STACK_APPLY", ok && bridge.ListX1111Patches().size() == 3, error);
    check("REJECT_OVERLAP", !bridge.ReverseX1111Patch(a.id, how, error) && error.find("overlapping") != std::string::npos, error);
    check("REVERSE_OUT_OF_ORDER", bridge.ReverseX1111Patch(c.id, how, error) && read("blk.0.attn_k.weight") == key, error);

    // A saved copy reproduces the live patched output.
    const Sample live = sample();
    std::string saved = scratch + "\\x1111_saved_" + std::to_string(GetCurrentProcessId()) + ".gguf";
    DeleteFileA(saved.c_str());
    const bool wrote = bridge.SaveX1111Patches(saved, error);
    check("SAVE_COPY", wrote, error);
    std::string again2 = saved;
    check("SAVE_NO_OVERWRITE", !bridge.SaveX1111Patches(again2, error), error);
    check("REVERSE_STACK", bridge.ReverseX1111Patch(b.id, how, error) && bridge.ReverseX1111Patch(a.id, how, error) &&
                               read("output_norm.weight") == norm && bridge.ActiveTensorPatches() == 0, error);

    ok = bridge.ApplyX1111Patch("output_norm.weight,f32.flip,0:4096", a, error);
    check("UNDO_ALL", ok && bridge.UndoTensorPatches(error) && bridge.ListX1111Patches().empty() &&
                          read("output_norm.weight") == norm, error);

    rawrxd::x1111::VerifyReport report;
    ok = bridge.VerifyX1111("blk.0.attn_v.weight", report, error);
    check("VERIFY", ok && report.bytes > 0 && bridge.ActiveTensorPatches() == 0, error);

    // Hold generation open inside the token callback and try to patch.
    ok = bridge.ApplyX1111Patch("output_norm.weight,f32.flip,0:4096", a, error);
    bool tried = false, applyRefused = false, reverseRefused = false;
    std::string out, genError, busyError;
    bridge.GenerateStreamBlocking("Once upon a time", [&](const std::string&) {
        if (!tried) {
            tried = true;
            PatchRecord r2;
            std::string h;
            applyRefused = !bridge.ApplyX1111Patch("output_norm.weight,f32.flip", r2, busyError) &&
                           busyError.find("eneration") != std::string::npos;
            reverseRefused = !bridge.ReverseX1111Patch(a.id, h, busyError);
        }
        return false;
    }, 16, out, genError);
    check("REJECT_DURING_GENERATION", ok && tried && applyRefused && reverseRefused, busyError);

    if (wrote) {
        const bool swapped = bridge.HotSwapModel(saved, error);
        check("SWAP_CLEARS_PATCHES", swapped && bridge.ListX1111Patches().empty(), error);
        const Sample fromCopy = sample();
        check("SAVED_COPY_MATCHES", fromCopy.ok && fromCopy.text == live.text && sameLogits(live, fromCopy), fromCopy.text);
    }
    bridge.UnloadModel();
    bridge.Stop();
    check("SOURCE_UNCHANGED", !sourceHash.empty() && fileHash(work) == sourceHash, sourceHash);
    DeleteFileA(work.c_str());
    DeleteFileA((work + "_flight.jsonl").c_str());
    DeleteFileA(saved.c_str());
    DeleteFileA((saved + "_flight.jsonl").c_str());
    std::printf("X1111_BRIDGE_FAILURES=%d\n", g_failures);
    return g_failures ? 1 : 0;
}
