// reap_unified_receipt.cpp — REAP P0-03 R20: unified cross-mode acceptance
// receipt emitter (fail-closed). Certification PASS requires ALL of:
//   - certified model identity AND config identity nonempty
//   - exactly {PHYSICAL,VIRTUAL,STREAMING} present once (no missing/duplicate)
//   - every mode model_sha == certified model, config_sha == certified config
//   - every mode status == PASS
//   - every mode parity measured (>=0, not negative) and == PASS
//   - every mode quality measured (floor in [0,1]) and == PASS
// Missing/malformed/duplicate/mismatched => UNVERIFIED + HELD. Telemetry
// (artifact_bytes/peak_ram/peak_vram) restored. CPU-only, no deps.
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
    std::string mode, backend="UNVERIFIED", parity="UNVERIFIED", quality="UNVERIFIED", status="UNVERIFIED";
    std::string model_sha, config_sha, artifact_bytes="UNVERIFIED", peak_ram="UNVERIFIED", peak_vram="UNVERIFIED";
    double parity_maxabs=-1.0, quality_floor=-1.0;
    bool parityOk=false, qualityOk=false, parseOk=true;
};

static std::string jsonEsc(const std::string& s){std::string o;o.reserve(s.size()+8);for(char c:s){if(c=='"'||c=='\\')o+='\\';o+=c;}return o;}
static std::string upper(std::string s){for(char&c:s)c=(char)std::toupper((unsigned char)c);return s;}
static bool toD(const std::string&v,double&o){try{size_t i=0;o=std::stod(v,&i);return i==v.size()&&std::isfinite(o);}catch(...){return false;}}

static ModeResult parseMode(const std::string& path){
    ModeResult r; std::ifstream in(path);
    if(!in){r.parseOk=false;return r;}
    std::string line;
    while(std::getline(in,line)){
        auto eq=line.find('='); if(eq==std::string::npos)continue;
        const std::string k=line.substr(0,eq), v=line.substr(eq+1);
        if(k=="mode")r.mode=upper(v);
        else if(k=="backend")r.backend=v;
        else if(k=="parity")r.parity=upper(v);
        else if(k=="quality")r.quality=upper(v);
        else if(k=="status")r.status=upper(v);
        else if(k=="model_sha")r.model_sha=v;
        else if(k=="config_sha")r.config_sha=v;
        else if(k=="artifact_bytes")r.artifact_bytes=v;
        else if(k=="peak_ram")r.peak_ram=v;
        else if(k=="peak_vram")r.peak_vram=v;
        else if(k=="parity_maxabs"){double d;if(toD(v,d)&&d>=0.0){r.parity_maxabs=d;r.parityOk=true;}}
        else if(k=="quality_floor"){double d;if(toD(v,d)&&d>=0.0&&d<=1.0){r.quality_floor=d;r.qualityOk=true;}}
    }
    if(r.mode.empty())r.parseOk=false;
    return r;
}

static std::string emit(const std::vector<std::string>& modeFiles,
                        const std::string& commit, const std::string& exeSha,
                        const std::string& modelSha, const std::string& configSha){
    const std::set<std::string> required={"PHYSICAL","VIRTUAL","STREAMING"};
    std::map<std::string,ModeResult> byMode; std::set<std::string> seen;
    bool dup=false,parseFail=false,identity=false;
    if(modelSha.empty()||configSha.empty()) identity=true;   // certified identity required
    for(const auto&f:modeFiles){
        ModeResult r=parseMode(f);
        if(!r.parseOk){parseFail=true;continue;}
        if(!seen.insert(r.mode).second)dup=true;
        byMode[r.mode]=r;
        if(r.model_sha.empty()||r.config_sha.empty()||r.model_sha!=modelSha||r.config_sha!=configSha) identity=true;
    }
    bool allPresent=(byMode.size()==required.size());
    for(const auto&m:required)if(!byMode.count(m))allPresent=false;
    bool allPass=allPresent&&!dup&&!parseFail&&!identity;
    for(const auto&m:required){
        auto it=byMode.find(m); if(it==byMode.end()){allPass=false;continue;}
        const ModeResult&r=it->second;
        if(!(r.status=="PASS"&&r.parityOk&&r.parity=="PASS"&&r.qualityOk&&r.quality=="PASS"))allPass=false;
    }
    std::ostringstream o;
    o<<"{\n  \"schema\": \"RAWRXD_REAP_UNIFIED_RECEIPT_001\",\n";
    o<<"  \"source_commit\": \""<<jsonEsc(commit)<<"\",\n";
    o<<"  \"executable_sha256\": \""<<jsonEsc(exeSha)<<"\",\n";
    o<<"  \"model_sha256\": \""<<jsonEsc(modelSha)<<"\",\n";
    o<<"  \"config_sha256\": \""<<jsonEsc(configSha)<<"\",\n";
    o<<"  \"required_modes\": [\"PHYSICAL\",\"VIRTUAL\",\"STREAMING\"],\n  \"modes\": [\n";
    size_t idx=0;
    for(const auto&kv:byMode){
        const ModeResult&r=kv.second;
        bool mp=(r.status=="PASS"&&r.parityOk&&r.parity=="PASS"&&r.qualityOk&&r.quality=="PASS");
        o<<"    {\"mode\":\""<<jsonEsc(r.mode)<<"\",\"backend\":\""<<jsonEsc(r.backend)
          <<"\",\"status\":\""<<jsonEsc(r.status)
          <<"\",\"parity\":\""<<(r.parityOk?r.parity:"UNVERIFIED")<<"\",\"parity_maxabs\":"
          <<(r.parityOk?std::to_string(r.parity_maxabs):"null")
          <<",\"quality\":\""<<(r.qualityOk?r.quality:"UNVERIFIED")<<"\",\"quality_floor\":"
          <<(r.qualityOk?std::to_string(r.quality_floor):"null")
          <<",\"artifact_bytes\":\""<<jsonEsc(r.artifact_bytes)
          <<"\",\"peak_ram\":\""<<jsonEsc(r.peak_ram)
          <<"\",\"peak_vram\":\""<<jsonEsc(r.peak_vram)
          <<"\",\"mode_pass\":"<<(mp?"true":"false")<<"}"
          <<(++idx<byMode.size()?",":"")<<"\n";
    }
    o<<"  ],\n";
    o<<"  \"reject_reasons\": {\"duplicate_mode\":"<<(dup?"true":"false")
      <<",\"parse_failure\":"<<(parseFail?"true":"false")
      <<",\"identity\":"<<(identity?"true":"false")
      <<",\"missing_modes\":"<<(allPresent?"false":"true")<<"},\n";
    o<<"  \"certification\": \""<<(allPass?"PASS":"HELD")<<"\"\n}\n";
    return o.str();
}

} // namespace reap_receipt

int main(int argc,char**argv){
    if(argc<6){std::printf("usage: reap_unified_receipt <commit> <exeSha> <modelSha> <configSha> <mode1.kv> [mode2.kv ...]\n");return 2;}
    std::vector<std::string> modes; for(int i=5;i<argc;++i)modes.emplace_back(argv[i]);
    std::fputs(reap_receipt::emit(modes,argv[1],argv[2],argv[3],argv[4]).c_str(),stdout);
    return 0;
}