#include "../../genesis/ramf_sha256_native.hpp"
#include "../../genesis/ramf_integrity.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <vector>
using namespace rawr::genesis;
using Digest = std::array<std::byte,32>;
static std::string hex(const Digest& d) {
    constexpr char digits[] = "0123456789abcdef";
    std::string s; s.reserve(64);
    for (auto b : d) { auto v=std::to_integer<unsigned>(b); s+=digits[v>>4]; s+=digits[v&15]; }
    return s;
}
static bool check(const std::byte* data, std::size_t n, const char* known=nullptr) {
    const std::byte empty{};
    const auto expected=RamfSha256(n ? data : &empty,n);
    if (known && expected!=known) return false;
    Digest out{};
    if (Genesis_RamfSha256Native(data,n,out.data()) || hex(out)!=expected) return false;
    for (std::size_t chunk : {1u,7u,64u,257u,4096u}) {
        Sha256NativeContext c{};
        if (Genesis_Sha256Init(&c)) return false;
        for (std::size_t pos=0;pos<n;) {
            const auto len=std::min(chunk,n-pos);
            if (Genesis_Sha256Update(&c,data+pos,len)) return false;
            pos+=len;
        }
        if (Genesis_Sha256Update(&c,nullptr,0) || Genesis_Sha256Final(&c,out.data()) || hex(out)!=expected) return false;
        if (Genesis_Sha256Final(&c,out.data())!=2 || Genesis_Sha256Update(&c,nullptr,0)!=2) return false;
    }
    return true;
}
int main() {
    if (!check(nullptr,0,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) return 1;
    if (!check(reinterpret_cast<const std::byte*>("abc"),3,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return 2;
    std::vector<std::byte> million(1000000,std::byte{0x61});
    if (!check(million.data(),million.size(),"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")) return 3;
    for (std::size_t n : {1u,55u,56u,57u,63u,64u,65u,119u,120u,127u,128u,129u,255u,256u,257u,4096u,65536u}) {
        std::vector<std::byte> data(n);
        for(std::size_t i=0;i<n;++i) data[i]=std::byte((i*131u+17u)&255u);
        data[0]=std::byte{0};
        if (!check(data.data(),n)) { std::printf("FAIL size=%zu\n",n); return 4; }
    }
    Sha256NativeContext c{}; Digest out{};
    if (Genesis_Sha256Init(nullptr)!=1 || Genesis_Sha256Init(&c)!=0 || Genesis_Sha256Update(&c,nullptr,1)!=1 || Genesis_Sha256Final(&c,nullptr)!=1) return 5;
    if (Genesis_RamfSha256Native(nullptr,1,out.data())!=1 || Genesis_RamfSha256Native(nullptr,0,nullptr)!=1) return 6;
    c.bytes=(UINT64_MAX>>3);
    const std::byte b{0};
    if (Genesis_Sha256Update(&c,&b,1)!=3 || c.bytes!=(UINT64_MAX>>3)) return 7;
    std::puts("FG005 native SHA-256 known-answer, differential, streaming and status matrix PASS");
    return 0;
}
