#include "deep2/OutOfCoreRuntime.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <memory>
#include <vector>
#include <filesystem>
#include <fstream>
#include <chrono>

using namespace rawrxd;
class FixtureStorage final : public Storage {
public:
    bool fail=false;
    bool valid() const override {return true;}
    bool read(uint64_t offset,uint8_t* out,size_t bytes) override {
        if(fail||!out||offset>source.size()||bytes>source.size()-offset)return false;
        std::copy_n(source.data()+offset,bytes,out);return true;
    }
    const std::array<uint8_t,8> source{{1,2,3,4,5,6,7,8}};
};
class FixtureBackend final : public ExecutionBackend {
public:
    std::vector<uint8_t> observed;
    bool execute(const TensorDescriptor&,const std::shared_ptr<ExecutionBuffer>& b) override {
        if(!b)return false;observed.assign(b->data(),b->data()+b->size());return true;
    }
};
int main(){
    int failures=0;
    auto check=[&](bool ok,const char* msg){if(!ok){std::fprintf(stderr,"FAIL %s\n",msg);++failures;}};
    auto source=std::make_shared<FixtureStorage>();
    auto backend=std::make_shared<FixtureBackend>();
    OutOfCoreRuntime rt(source,64,0);rt.setBackend(backend);
    TensorDescriptor d;d.name="fixture";d.size=4;
    const auto id=rt.registerFileTensor(d,2);
    check(id!=0&&rt.ramUsed()==4,"source registration");
    check(rt.execute(id)&&backend->observed==std::vector<uint8_t>{3,4,5,6},"original bytes");
    const uint8_t replacement=99;
    const auto p=rt.installPatch(id,PatchKind::Replace,1,&replacement,1);
    check(p!=0&&rt.execute(id)&&backend->observed==std::vector<uint8_t>{3,99,5,6},"replacement applied");
    check(rt.setPatchEnabled(p,false)&&rt.execute(id)&&backend->observed==std::vector<uint8_t>{3,4,5,6},"disabled restores base");
    check(rt.setPatchEnabled(p,true)&&rt.execute(id)&&backend->observed==std::vector<uint8_t>{3,99,5,6},"enabled restores patch");
    source->fail=true;
    check(!rt.removePatch(p)&&rt.execute(id)&&backend->observed==std::vector<uint8_t>{3,99,5,6},"failed removal rolls back");
    source->fail=false;
    check(rt.removePatch(p)&&rt.execute(id)&&backend->observed==std::vector<uint8_t>{3,4,5,6},"removed restores base");
    check(!rt.installPatch(id,PatchKind::Replace,4,&replacement,1),"reject out-of-range patch");
    check(rt.evict(id)&&rt.ramUsed()==0,"eviction charge retired");
    OutOfCoreRuntime tight(source,8,0);tight.setBackend(backend);
    const auto tid=tight.registerFileTensor(d,2);
    check(tid!=0,"tight tensor registration");
    const auto tp=tight.installPatch(tid,PatchKind::Replace,1,&replacement,1);
    check(tp!=0,"tight patch installation");
    check(tight.registerFileTensor(d,0)==0,"registration accounts for retained patch");
    check(!tight.setPatchEnabled(tp,false),"replay staging exceeds aggregate budget");
    check(!tight.removePatch(tp),"removal retains patch charge until commit");
    check(tight.execute(tid)&&backend->observed==std::vector<uint8_t>{3,99,5,6},"rejected replay preserves bytes");
    {
        namespace fs=std::filesystem;
        const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();
        const auto path=fs::temp_directory_path()/
            ("rawrxd-outofcore-"+std::to_string(stamp)+".bin");
        {
            std::ofstream output(path,std::ios::binary);
            const std::array<char,8> bytes{{1,2,3,4,5,6,7,8}};
            output.write(bytes.data(),bytes.size());
            check(static_cast<bool>(output),"disk fixture write");
        }
        {
            auto disk=std::make_shared<FileStorage>(path.string());
            check(disk->valid(),"disk storage opens");
            std::array<uint8_t,4> sample{};
            check(disk->read(2,sample.data(),sample.size())&&
                  sample==std::array<uint8_t,4>{{3,4,5,6}},"disk positional read exact");
            check(!disk->read(6,sample.data(),sample.size()),"disk out-of-range rejected");
            OutOfCoreRuntime diskRuntime(disk,64,0);diskRuntime.setBackend(backend);
            const auto diskTensor=diskRuntime.registerFileTensor(d,2);
            check(diskTensor!=0&&diskRuntime.execute(diskTensor)&&
                  backend->observed==std::vector<uint8_t>{3,4,5,6},
                  "disk-backed tensor execution exact");
            check(diskRuntime.evict(diskTensor)&&diskRuntime.ramUsed()==0,
                  "disk-backed tensor retirement");
        }
        std::error_code ec;fs::remove(path,ec);
    }
    return failures?1:0;
}
