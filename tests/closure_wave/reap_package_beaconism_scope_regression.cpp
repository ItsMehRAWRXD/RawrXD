#include "deep2/ReapSelfContainedCodec.hpp"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

using Deep2::ReapSelf::PackageReader;

namespace {
void u32(std::vector<uint8_t>& b, uint32_t x) {
    for (int i=0;i<4;++i) b.push_back(static_cast<uint8_t>(x>>(i*8)));
}
void u64(std::vector<uint8_t>& b, uint64_t x) {
    for (int i=0;i<8;++i) b.push_back(static_cast<uint8_t>(x>>(i*8)));
}
bool writeFixture(const std::filesystem::path& p, uint8_t value) {
    // REAPSC v2 on-disk package: one tensor, one 8-byte raw block.
    // Do not substitute the older REAPSELF in-memory container format.
    std::vector<uint8_t> b{'R','E','A','P','S','C'};
    u32(b,2); u64(b,0); // version, empty metadata
    u32(b,1); u32(b,3);
    b.insert(b.end(),{'r','a','w'});
    u64(b,0); u64(b,1); // tensor first record, record count
    for (unsigned i=0;i<8;++i) b.push_back(static_cast<uint8_t>(value+i));
    u64(b,0); u64(b,0); // logical offset, raw payload offset
    u32(b,8); u32(b,8); u32(b,0); b.push_back(0); // Raw record
    u32(b,1); // record footer count
    std::ofstream o(p,std::ios::binary|std::ios::trunc);
    o.write(reinterpret_cast<const char*>(b.data()),
            static_cast<std::streamsize>(b.size()));
    return static_cast<bool>(o);
}
void setMemoryless(bool enabled) {
#ifdef _WIN32
    _putenv_s("RAWRXD_REAPSELF_MEMORYLESS",enabled?"1":"");
#else
    if (enabled) setenv("RAWRXD_REAPSELF_MEMORYLESS","1",1);
    else unsetenv("RAWRXD_REAPSELF_MEMORYLESS");
#endif
}
struct TempDir {
    std::filesystem::path root;
    ~TempDir() {
        if (!root.empty()) {
            std::error_code ec; std::filesystem::remove_all(root,ec);
        }
    }
};
}
int main() {
    int failures=0;
    auto check=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    TempDir fixture;
    const auto tmp=std::filesystem::temp_directory_path();
    const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();
    for(unsigned i=0;i<40;++i) {
        auto candidate=tmp / ("rawrxd-reap-beacon-scope-"+std::to_string(stamp)+"-"+std::to_string(i));
        std::error_code ec;
        if(std::filesystem::create_directory(candidate,ec)) { fixture.root=candidate;break; }
    }
    if(fixture.root.empty())return 2;
    const auto first=fixture.root/"first.reap";
    const auto second=fixture.root/"second.reap";
    check(writeFixture(first,11)&&writeFixture(second,57),"write independent REAPSC packages");
    PackageReader reader;
    auto verify=[&](const std::filesystem::path& path,uint8_t start,
                    bool memoryless,const char* label) {
        setMemoryless(memoryless);
        std::string error;
        if(!reader.open(path.string(),error)){
            std::fprintf(stderr,"FAIL %s open: %s\n",label,error.c_str());
            ++failures;return;
        }
        check(reader.isMemoryless()==memoryless,"reader memoryless mode set at open");
        std::vector<uint8_t> output(8,0xff);
        const bool decoded=reader.readLogicalRange(0,8,output.data(),error);
        bool exact=decoded;
        for(size_t i=0;i<output.size();++i)
            if(output[i]!=static_cast<uint8_t>(start+i))exact=false;
        if(!decoded)std::fprintf(stderr,"FAIL %s range: %s\n",label,error.c_str());
        check(exact,label);
        reader.close();
    };
    verify(first,11,false,"normal package host reservation must admit");
    verify(second,57,false,"reopened different package must not reuse stale scope");
    verify(first,11,true,"memoryless package host reservation must admit");
    verify(second,57,true,"memoryless reopen must be exact and scoped");
    setMemoryless(false);
    std::printf("REAPSELF_BEACONISM_SCOPE_FAIL=%d\n",failures);
    return failures?1:0;
}
