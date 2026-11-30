// reap_unified_receipt.cpp — REAP P0-03 R20: unified cross-mode acceptance
// receipt emitter (fail-closed). Consumes per-mode key=value result files and
// emits ONE consolidated JSON receipt. Certification PASS requires ALL of:
//   - exactly the three required modes {PHYSICAL,VIRTUAL,STREAMING} present once
//   - each mode status == PASS
//   - each mode parity measured (not UNVERIFIED) and == PASS
//   - each mode quality measured (not UNVERIFIED) and == PASS
//   - every mode's model_sha (if present) matches the certified model identity
// Missing/malformed/duplicate/mismatched evidence => UNVERIFIED + HELD.
// CPU-only, no deps. Production consumer: acceptance runner invokes emit().
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <map>
#include <set>
#include <vector>
#include <cmath>

namespace reap_receipt {

struct ModeResult {
    std::string mode, backend = "UNVERIFIED";
    std::string parity = "UNVERIFIED", quality = "UNVERIFIED", status = "UNVERIFIED";
    std::string model_sha;                 // optional per-mode identity
    double parity_maxabs = -1.0, quality_floor = -1.0;
    bool parityNumericOk = false, qualityNumericOk = false, parseOk = true;
};

static std::string jsonEsc(const std::string& s) {
    std::string o; o.reserve(s.size()+8);
    for (char c : s) { if (c=='"'||c=='\\') o+='\\'; o+=c; }
    return o;
}
static std::string upper(std::string s){ for(char&c:s) c=(char)std::toupper((unsigned char)c); return s; }

static bool toDouble(const std::string& v, double& out) {
    try { size_t idx=0; out=std::stod(v,&idx); return idx==v.size() && std::isfinite(out); }
    catch (...) { return false; }
}

static ModeResult parseMode(const std::string& path) {
    ModeResult r;
    std::ifstream in(path);
    if (!in) { r.parseOk=false; r.mode="UNVERIFIED"; return r; }
    std::string line;
    while (std::getline(in, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = line.substr(0,eq), v = line.substr(eq+1);
        if (k=="mode") r.mode=upper(v);
        else if (k=="backend") r.backend=v;
        else if (k=="parity") r.parity=upper(v);
        else if (k=="quality") r.quality=upper(v);
        else if (k=="status") r.status=upper(v);
        else if (k=="model_sha") r.model_sha=v;
        else if (k=="parity_maxabs") r.parityNumericOk=toDouble(v,r.parity_maxabs);
        else if (k=="quality_floor") r.qualityNumericOk=toDouble(v,r.quality_floor);
    }
    if (r.mode.empty()) r.parseOk=false;
    return r;
}

static std::string emit(const std::vector<std::string>& modeFiles,
                        const std::string& commit, const std::string& exeSha,
                        const std::string& modelSha) {
    const std::set<std::string> required = {"PHYSICAL","VIRTUAL","STREAMING"};
    std::map<std::string,ModeResult> byMode;
    std::set<std::string> seen;
    bool dup=false, parseFail=false, identityMismatch=false;
    for (const auto& f : modeFiles) {
        ModeResult r = parseMode(f);
        if (!r.parseOk) { parseFail=true; continue; }
        if (!seen.insert(r.mode).second) dup=true;   // duplicate mode
        byMode[r.mode]=r;
        if (!r.model_sha.empty() && !modelSha.empty() && r.model_sha!=modelSha) identityMismatch=true;
    }
    bool allPresent = (byMode.size()==required.size());
    for (const auto& m : required) if (!byMode.count(m)) allPresent=false;
    bool allPass = allPresent && !dup && !parseFail && !identityMismatch;
    for (const auto& m : required) {
        auto it=byMode.find(m);
        if (it==byMode.end()) { allPass=false; continue; }
        const ModeResult& r=it->second;
        const bool parityPass = r.parityNumericOk && r.parity=="PASS";
        const bool qualityPass = r.qualityNumericOk && r.quality=="PASS";
        if (!(r.status=="PASS" && parityPass && qualityPass)) allPass=false;
    }

    std::ostringstream o;
    o << "{\n  \"schema\": \"RAWRXD_REAP_UNIFIED_RECEIPT_001\",\n";
    o << "  \"source_commit\": \"" << jsonEsc(commit) << "\",\n";
    o << "  \"executable_sha256\": \"" << jsonEsc(exeSha) << "\",\n";
    o << "  \"model_sha256\": \"" << jsonEsc(modelSha) << "\",\n";
    o << "  \"required_modes\": [\"PHYSICAL\",\"VIRTUAL\",\"STREAMING\"],\n";
    o << "  \"modes\": [\n";
    size_t idx=0;
    for (const auto& kv : byMode) {
        const ModeResult& r=kv.second;
        const bool parityPass = r.parityNumericOk && r.parity=="PASS";
        const bool qualityPass = r.qualityNumericOk && r.quality=="PASS";
        o << "    {\"mode\":\"" << jsonEsc(r.mode) << "\",\"backend\":\"" << jsonEsc(r.backend)
          << "\",\"status\":\"" << jsonEsc(r.status)
          << "\",\"parity\":\"" << (r.parityNumericOk?r.parity:"UNVERIFIED")
          << "\",\"parity_maxabs\":" << (r.parityNumericOk?std::to_string(r.parity_maxabs):"null")
          << ",\"quality\":\"" << (r.qualityNumericOk?r.quality:"UNVERIFIED")
          << "\",\"quality_floor\":" << (r.qualityNumericOk?std::to_string(r.quality_floor):"null")
          << ",\"mode_pass\":" << ((r.status=="PASS"&&parityPass&&qualityPass)?"true":"false") << "}"
          << (++idx<byMode.size()?",":"") << "\n";
    }
    o << "  ],\n";
    o << "  \"reject_reasons\": {\"duplicate_mode\":" << (dup?"true":"false")
      << ",\"parse_failure\":" << (parseFail?"true":"false")
      << ",\"identity_mismatch\":" << (identityMismatch?"true":"false")
      << ",\"missing_modes\":" << (allPresent?"false":"true") << "},\n";
    o << "  \"certification\": \"" << (allPass?"PASS":"HELD") << "\"\n}\n";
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
    std::fputs(reap_receipt::emit(modes, argv[1], argv[2], argv[3]).c_str(), stdout);
    return 0;
}