#include "deep2/OutOfCoreRuntime.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <memory>
#include <vector>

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
    return failures?1:0;
}
