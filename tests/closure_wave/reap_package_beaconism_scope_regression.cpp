#include "deep2/ReapSelfContainedCodec.hpp"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

using Deep2::ReapSelf::PackageReader;

namespace Deep2::ReapSelf {
struct PackageReaderAdmissionFixture {
    static bool limitHost(PackageReader& reader,size_t bytes) {
        return reader.beaconism_.configureHostBudget(bytes);
    }
};
}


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
// Two real on-disk RAW records exercise device lease ownership across
// adjacent spans without a physical GPU. GPU callbacks are simulated, but
// the production PackageReader and actual REAPSC parser are used.
bool writeTwoRecordFixture(const std::filesystem::path& p) {
    std::vector<uint8_t> b{'R','E','A','P','S','C'};
    u32(b,2); u64(b,0);
    u32(b,1); u32(b,3);
    b.insert(b.end(), {'r','a','w'});
    u64(b,0); u64(b,2);
    for (unsigned i=0;i<16;++i) b.push_back(static_cast<uint8_t>(i+17));
    for (unsigned i=0;i<2;++i) {
        u64(b,uint64_t(i)*8); u64(b,uint64_t(i)*8);
        u32(b,8); u32(b,8); u32(b,0); b.push_back(0);
    }
    u32(b,2);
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
    // A cached decoded record is NOT authorization to bypass host admission.
    // Before this change a repeated read succeeded even with the scheduler
    // budget reduced to zero, falsely claiming memory-residency compliance.
    {
        setMemoryless(false);
        PackageReader cached;
        std::string err;
        if (!cached.open(first.string(),err)) {
            ++failures;std::fprintf(stderr,"FAIL open cached package: %s\\n",err.c_str());
        } else {
            std::vector<uint8_t> output(8,0);
            check(cached.readLogicalRange(0,8,output.data(),err)&&output[0]==11,
                  "populate decoded record cache with real REAPSC bytes");
            // Force the request through the record-level L1 cache; the
            // block-object cache is independently bounded and must not
            // mask the record admission path under test.
            cached.setCacheBudgetBytes(0);
            check(Deep2::ReapSelf::PackageReaderAdmissionFixture::limitHost(cached,0),
                  "lower host reservation limit after cached decode");
            std::fill(output.begin(),output.end(),0xee);
            err.clear();
            check(!cached.readLogicalRange(0,8,output.data(),err) &&
                  output==std::vector<uint8_t>(8,0xee),
                  "cached record cannot bypass denied host memory admission");
            check(Deep2::ReapSelf::PackageReaderAdmissionFixture::limitHost(cached,64),
                  "restore host admission limit");
            err.clear();
            check(cached.readLogicalRange(0,8,output.data(),err)&&output[0]==11,
                  "cached record can be read again after budget restoration");
            cached.close();
        }
    }

    verify(second,57,false,"reopened different package must not reuse stale scope");
    verify(first,11,true,"memoryless package host reservation must admit");
    verify(second,57,true,"memoryless reopen must be exact and scoped");
    // Exact GPU-lease identity admission and rollback using the real package
    // parser; no Vulkan device is claimed by these CPU-only callback fixtures.
    setMemoryless(false);
    const auto two=fixture.root/"two-records.reap";
    check(writeTwoRecordFixture(two),"write two-record REAPSC package");
    {
        PackageReader deviceReader;
        std::string error;
        if (!deviceReader.open(two.string(),error)) {
            std::fprintf(stderr,"FAIL two-record open: %s\n",error.c_str());
            ++failures;
        } else {
            std::vector<PackageReader::DeviceSpan> spans;
            check(!deviceReader.decodeRangeToDevice(0,0,spans) && spans.empty(),
                  "open device reader rejects zero-length acquisition");
            int releasedDuplicate=0;
            deviceReader.setGpuLeaseRelease([&](int lease) {
                if (lease==7) ++releasedDuplicate;
            });
            deviceReader.setGpuUpload([](const uint8_t*,size_t) {
                return 7; // deliberately duplicated physical allocation ID
            });
            check(!deviceReader.decodeRangeToDevice(0,16,spans) &&
                  spans.empty() && releasedDuplicate==1,
                  "duplicate lease IDs fail atomically and retire once");

            int nextLease=10;
            std::vector<int> retired;
            deviceReader.setGpuLeaseRelease([&](int lease){ retired.push_back(lease); });
            deviceReader.setGpuUpload([&](const uint8_t*,size_t) {
                return nextLease++;
            });
            int assembled=-1, attempted=0;
            bool result=deviceReader.assembleRangeDevice(
                0,16,[&](uint64_t, uint64_t,
                          const std::vector<PackageReader::DeviceSpan>& parts) {
                    ++attempted;
                    return parts.size()==2 ? -1 : -1;
                },assembled);
            check(!result && assembled==-1 && attempted==1 &&
                  retired.size()==2 && retired[0]==10 && retired[1]==11,
                  "failed assembly retires each independently owned span");
            retired.clear();
            nextLease=20;
            result=deviceReader.assembleRangeDevice(
                0,16,[&](uint64_t,uint64_t,
                          const std::vector<PackageReader::DeviceSpan>& parts) {
                    return parts.empty() ? -1 : parts.front().lease;
                },assembled);
            check(!result && assembled==-1 && retired.size()==2 &&
                  retired[0]==20 && retired[1]==21,
                  "assembled multi-record output cannot alias a source lease");
            deviceReader.close();
        }
    }
    setMemoryless(false);
    std::printf("REAPSELF_BEACONISM_SCOPE_FAIL=%d\n",failures);
    return failures?1:0;
}
