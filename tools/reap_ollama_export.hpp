// reap_ollama_export.hpp — REAP R12: Ollama-compatible Modelfile generation
// referencing a REAP-exported physical GGUF artifact. CPU-only, no deps.
//
// R12-05: produce a Modelfile that preserves architecture metadata, tokenizer,
// chat template and quantization via FROM + TEMPLATE + PARAMETER. This does NOT
// mark R12 accepted — Ollama import + coherent generation (R12-10) is GPU/real-
// model acceptance. Atomic write (tmp+rename).
#pragma once
#include <string>
#include <fstream>
#include <filesystem>
#include <utility>

namespace reap_ollama {

struct ModelFileSpec {
    std::string artifact_path;       // exported .gguf (physical REAP output)
    std::string template_text;       // chat template (preserved from source)
    std::string license;             // optional
    // generation params (preserved/echoed; Ollama PARAMETER lines)
    double temperature = 0.8;
    double top_p = 0.9;
    int top_k = 40;
    int num_ctx = 4096;
    std::string stop;                // optional stop sequence
};

inline std::string render(const ModelFileSpec& s) {
    std::string out;
    out += "FROM " + s.artifact_path + "\n";
    if (!s.template_text.empty()) {
        out += "TEMPLATE \"\"\"\n" + s.template_text + "\n\"\"\"\n";
    }
    if (!s.license.empty()) out += "LICENSE \"" + s.license + "\"\n";
    out += "PARAMETER temperature " + std::to_string(s.temperature) + "\n";
    out += "PARAMETER top_p " + std::to_string(s.top_p) + "\n";
    out += "PARAMETER top_k " + std::to_string(s.top_k) + "\n";
    out += "PARAMETER num_ctx " + std::to_string(s.num_ctx) + "\n";
    if (!s.stop.empty()) out += "PARAMETER stop \"" + s.stop + "\"\n";
    return out;
}

// Atomic publish of the Modelfile. Returns false on failure.
inline bool publish(const std::string& path, const ModelFileSpec& s) {
    const std::string body = render(s);
    std::filesystem::path p(path);
    const auto pp = p.parent_path();
    if (!pp.empty()) std::filesystem::create_directories(pp);
    const std::string tmp = p.string() + ".partial";
    { std::ofstream o(tmp, std::ios::binary | std::ios::trunc);
      if (!o) return false;
      o.write(body.data(), (std::streamsize)body.size());
      if (!o) return false; }
    std::filesystem::rename(tmp, p);
    return true;
}

} // namespace reap_ollama