#include "reap_gguf_independent_reader.hpp"
#include <cstdio>
#include <vector>
using namespace reap_gguf;
int main() {
    std::vector<uint8_t> b{'G','G','U','F'};
    auto u32=[&](uint32_t v){auto* p=reinterpret_cast<uint8_t*>(&v);b.insert(b.end(),p,p+4);};
    auto u64=[&](uint64_t v){auto* p=reinterpret_cast<uint8_t*>(&v);b.insert(b.end(),p,p+8);};
    auto str=[&](const char* s){const auto n=std::strlen(s);u64(n);b.insert(b.end(),s,s+n);};
    u32(3);u64(1);u64(1);str("general.architecture");u32(8);str("kimi");
    str("blk.0.ffn.weight");u32(1);u64(256);u32(2);u64(0);
    const Header good=parse(b.data(),b.size());
    if (!good.ok || good.tensors.size()!=1 || good.tensors[0].dims[0]!=256) return 1;
    b[0]='X'; if (parse(b.data(),b.size()).ok) return 2;
    std::printf("GGUF_READER_SELFTEST PASS\n"); return 0;
}
