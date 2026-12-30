// FG067 model integrity and FG068 model metadata through Deep2Engine.
// Usage: deep2_model_gates_test <integrity|metadata> <work dir> [model.gguf]
#include "Deep2Engine.h"
#include "ModelIntegrity.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

namespace fs = std::filesystem;

namespace {

int g_failures = 0;

void check(bool ok, const std::string& what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what.c_str());
    std::fflush(stdout);
    if (!ok) ++g_failures;
}

std::string digest(const fs::path& p) {
    std::array<uint8_t, 32> d{};
    deep2::sha256_file(p.string(), d);
    return deep2::hex32(d);
}

void writeText(const fs::path& p, const std::string& s) {
    std::ofstream(p, std::ios::binary) << s;
}

void setManifest(const std::string& path) { _putenv_s("RAWRXD_MODEL_MANIFEST", path.c_str()); }

std::unique_ptr<Deep2::Deep2Engine> makeEngine() {
    auto engine = std::make_unique<Deep2::Deep2Engine>();
    Deep2::EngineConfig config;
    config.maxSeqLen = 512;
    check(engine->initialize(config), "engine initializes");
    return engine;
}

void integrity(const fs::path& dir, const fs::path& model) {
    const fs::path sample = dir / "sample.gguf";
    std::string bytes(4096, '\0');
    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = char(i * 13);
    bytes.replace(0, 4, "GGUF");
    writeText(sample, bytes);
    std::string error;
    check(deep2::verifyModelIntegrity(sample.string(), error), "no manifest skips verification");

    const fs::path sidecar = dir / "sample.gguf.sha256";
    writeText(sidecar, digest(sample) + "  sample.gguf\n");
    check(deep2::verifyModelIntegrity(sample.string(), error), "matching sidecar is accepted");

    bytes[2048] ^= 1;
    writeText(sample, bytes);
    check(!deep2::verifyModelIntegrity(sample.string(), error) && error.find("hash mismatch") != std::string::npos,
          "tampered file reports hash mismatch");

    auto engine = makeEngine();
    check(!engine->loadModel(sample.string()) && !engine->isModelLoaded(), "engine refuses tampered model");

    const fs::path other = dir / "other.bin";
    writeText(other, "other");
    writeText(sidecar, digest(other) + "  other.bin\n");
    check(!deep2::verifyModelIntegrity(sample.string(), error), "manifest must list the model");
    writeText(sidecar, "not a digest\n");
    check(!deep2::verifyModelIntegrity(sample.string(), error), "malformed manifest is refused");
    writeText(sidecar, digest(sample) + "  sample.gguf\n" + std::string(64, '0') + "  other.bin\n");
    check(!deep2::verifyModelIntegrity(sample.string(), error), "mismatch in another listed file is refused");

    if (!model.empty()) {
        const fs::path manifest = dir / "model.sha256";
        const std::string good = digest(model);
        std::string bad = good;
        bad[0] = bad[0] == '0' ? '1' : '0';
        writeText(manifest, bad + "  " + model.filename().string() + "\n");
        setManifest(manifest.string());
        check(!engine->loadModel(model.string()), "real model with wrong digest is refused");
        writeText(manifest, good + "  " + model.filename().string() + "\n");
        check(engine->loadModel(model.string()) && engine->isModelLoaded(), "real model with correct digest loads");
        setManifest("");
        engine->unloadModel();
    }
}

void metadata(const fs::path& model) {
    auto engine = makeEngine();
    check(engine->describeModel() == "no model", "no model before load");
    check(engine->loadModel(model.string()), "model loads");
    const std::string info = engine->describeModel();
    std::printf("MODEL_INFO %s\n", info.c_str());
    const auto& meta = engine->getModelMetadata();
    check(!meta.architecture.empty() && info.find("architecture=" + meta.architecture) == 0, "architecture reported");
    check(meta.maxPositionEmbeddings > 0 && info.find(" context=" + std::to_string(meta.maxPositionEmbeddings) + " ") != std::string::npos,
          "context reported");
    check(info.find(" vocab=0 ") == std::string::npos && info.find(" vocab=") != std::string::npos, "vocabulary reported");
    check(info.find(" quant=") != std::string::npos && info.find(" quant=unknown ") == std::string::npos, "quantization reported");
    engine->unloadModel();
    check(engine->describeModel() == "no model", "no model after unload");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: deep2_model_gates_test <integrity|metadata> <work dir> [model.gguf]\n");
        return 2;
    }
    const std::string mode = argv[1];
    const fs::path dir = fs::path(argv[2]) / mode;
    fs::remove_all(dir);
    fs::create_directories(dir);
    fs::path model = argc > 3 ? fs::path(argv[3]) : fs::path();
    if (!model.empty() && !fs::exists(model)) model.clear();
    _putenv_s("RAWRXD_FABRIC_BUDGET_MB", "");
    setManifest("");
    if (mode == "integrity") {
        integrity(dir, model);
    } else if (mode == "metadata") {
        if (model.empty()) {
            std::printf("SKIP: no model available\n");
            return 77;
        }
        metadata(model);
    } else {
        return 2;
    }
    fs::remove_all(dir);
    return g_failures ? 1 : 0;
}
