// reap_unified_receipt.cpp — REAP P0-03 R20: unified cross-mode acceptance
// receipt emitter. Consumes per-mode result files (key=value) and emits ONE
// consolidated JSON receipt binding commit/exe/model/parity/quality/bytes/
// residency/status/gate verdicts. Missing evidence => UNVERIFIED (never PASS).
// CPU-only, no deps. Production consumer: the acceptance runner invokes emit().
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <map>
#include <vector>

namespace reap_receipt {

struct ModeResult {
    std::string mode = "UNVERIFIED";
    std::string backend = "UNVERIFIED";
    std::string parity = "UNVERIFIED";     // PASS/FAIL/UNVERIFIED
    double parity_maxabs = -1.0;
    std::string quality = "UNVERIFIED";
    double quality_floor = -1.0;
    std::string artifact_bytes = "UNVERIFIED";
    std::string peak_ram = "UNVERIFIED";
    std::string peak_vram = "UNVERIFIED";
    std::string status = "UNVERIFIED";
};

static std::string jsonEsc(const std::string& s) {
    std::string o; o.reserve(s.size()+8);
    for (char c : s) { if (c=='"'||c=='\\') o+='\\'; o+=c; }
    return o;
}

// Parse "key=value" lines (one mode per file).
static ModeResult parseMode(const std::string& path) {
    ModeResult r;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = line.substr(0, eq), v = line.substr(eq+1);
        if (k=="mode") r.mode=v;
        else if (k=="backend") r.backend=v;
        else if (k=="parity") r.parity=v;
        else if (k=="parity_maxabs") r.parity_maxabs=std::stod(v);
        else if (k=="quality") r.quality=v;
        else if (k=="quality_floor") r.quality_floor=std::stod(v);
        else if (k=="artifact_bytes") r.artifact_bytes=v;
        else if (k=="peak_ram") r.peak_ram=v;
        else if (k=="peak_vram") r.peak_vram=v;
        else if (k=="status") r.status=v;
    }
    return r;
}

// Verify a gate: PASS only if evidence is present AND passing; else UNVERIFIED.
static std::string gate(const std::string& verdict, bool haveEvidence) {
    if (!haveEvidence || verdict == "UNVERIFIED") return "UNVERIFIED";
    return verdict;  // PASS or FAIL as measured
}

static std::string emit(const std::vector<std::string>& modeFiles,
                        const std::string& commit, const std::string& exeSha,
                        const std::string& modelSha) {
    std::ostringstream o;
    o << "{\n  \"schema\": \"RAWRXD_REAP_UNIFIED_RECEIPT_001\",\n";
    o << "  \"source_commit\": \"" << jsonEsc(commit) << "\",\n";
    o << "  \"executable_sha256\": \"" << jsonEsc(exeSha) << "\",\n";
    o << "  \"model_sha256\": \"" << jsonEsc(modelSha) << "\",\n";
    o << "  \"modes\": [\n";
    bool allPass = !modeFiles.empty();
    for (size_t i = 0; i < modeFiles.size(); ++i) {
        ModeResult r = parseMode(modeFiles[i]);
        const bool haveParity = r.parity_maxabs >= 0.0;
        const bool haveQuality = r.quality_floor >= 0.0;
        const std::string pg = gate(r.parity, haveParity);
        const std::string qg = gate(r.quality, haveQuality);
        if (!(pg=="PASS" && qg=="PASS")) allPass = false;
        o << "    {\"mode\":\"" << jsonEsc(r.mode) << "\",\"backend\":\"" << jsonEsc(r.backend)
          << "\",\"parity\":\"" << pg << "\",\"parity_maxabs\":" << r.parity_maxabs
          << ",\"quality\":\"" << qg << "\",\"quality_floor\":" << r.quality_floor
          << ",\"artifact_bytes\":\"" << jsonEsc(r.artifact_bytes)
          << "\",\"peak_ram\":\"" << jsonEsc(r.peak_ram)
          << "\",\"peak_vram\":\"" << jsonEsc(r.peak_vram)
          << "\",\"status\":\"" << jsonEsc(r.status) << "\"}"
          << (i+1<modeFiles.size() ? "," : "") << "\n";
    }
    o << "  ],\n";
    // Certification: PASS only if ALL modes fully PASS (no UNVERIFIED/FAIL).
    const std::string cert = allPass ? "PASS" : "HELD";
    o << "  \"certification\": \"" << cert << "\"\n}\n";
    return o.str();
}

} // namespace reap_receipt

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: reap_unified_receipt <commit> <exeSha> <modelSha> <mode1.kv> [mode2.kv ...]\n");
        return 2;
    }
    std::vector<std::string> modes;
    for (int i = 4; i < argc; ++i) modes.emplace_back(argv[i]);
    const std::string out = reap_receipt::emit(modes, argv[1], argv[2], argv[3]);
    std::fputs(out.c_str(), stdout);
    return 0;
}