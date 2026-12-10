// rom_vs_test_diff.cpp -- diagnose the 0.205 discrepancy: compare the ROM
// loader's tensor bytes vs the standalone GGUF parser's bytes for the same
// tensor. Reports type, dims, byte count, and byte-for-byte equality.
// Build: g++ -std=c++17 -O2 -I include -I src tools/rom_vs_test_diff.cpp src/Deep2Engine.cpp src/VulkanDevice.cpp src/TensorROM.cpp src/GGUFLoader.cpp -o rvd -lvulkan-1
// Usage: rvd <model.gguf> <tensor_substr>
#include "Deep2Engine.hpp"
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

// Standalone GGUF parser (test's ReadTensor).
static bool ReadTensor(const std::string& path, const std::string& want,
                       std::vector<uint8_t>& out, uint32_t& outType, uint32_t& outRows, uint32_t& outCols) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    char magic[4]; uint32_t ver=0; uint64_t nt=0, nkv=0;
    auto rds=[&](auto& v){ return f.read((char*)&v, sizeof(v)).good(); };
    auto rdus=[&](std::string& s){ uint64_t n=0; if(!f.read((char*)&n,8))return false; s.resize((size_t)n); return f.read(s.data(),n).good(); };
    if(!f.read(magic,4)||std::memcmp(magic,"GGUF",4)!=0||!rds(ver)||!rds(nt)||!rds(nkv)) return false;
    uint32_t alignment = 32;
    auto skip=[&](uint32_t vt)->bool{ auto sk=[&](uint64_t n){ return f.seekg((std::streamoff)n,std::ios::cur).good(); };
        switch(vt){case 0:case 1:case 7:return sk(1);case 2:case 3:return sk(2);case 4:case 5:case 6:return sk(4);case 10:case 11:case 12:return sk(8);
        case 8:{std::string s;return rdus(s);}case 9:{uint32_t at=0;uint64_t al=0;if(!rds(at)||!rds(al))return false;if(at==8){for(uint64_t i=0;i<al;++i){std::string s;if(!rdus(s))return false;}return true;}
          uint64_t e = 0;
          switch (at) {
              case 0: case 1: case 7: e = 1; break;
              case 2: case 3: e = 2; break;
              case 4: case 5: case 6: e = 4; break;
              case 10: case 11: case 12: e = 8; break;
              default: return false;
          }
          return sk(al * e); }
        default:return false;}};
    for(uint64_t i=0;i<nkv;++i){
        std::string k; uint32_t vt=0;
        if(!rdus(k)||!rds(vt)) return false;
        if(k=="general.alignment" && vt==4){ uint32_t a=0; if(!rds(a)) return false; if(a>0) alignment=a; continue; }
        if(!skip(vt)) return false;
    }
    struct TI{std::string name;uint64_t dim[4];uint32_t nd;uint32_t type;uint64_t off;};
    std::vector<TI> infos(nt);
    for(uint64_t i=0;i<nt;++i){auto&t=infos[i];if(!rdus(t.name)||!rds(t.nd)||t.nd>4)return false;for(uint32_t d=0;d<t.nd;++d)if(!rds(t.dim[d]))return false;if(!rds(t.type)||!rds(t.off))return false;}
    uint64_t ds=((uint64_t)f.tellg()+alignment-1)/alignment*alignment;
    auto tb=[](uint32_t t,uint64_t ne)->uint64_t{switch(t){case 0:return ne*4;case 1:return ne*2;case 2:return(ne/32)*18;case 3:return(ne/32)*20;case 6:return(ne/32)*22;case 7:return(ne/32)*24;case 8:return(ne/32)*34;case 9:return(ne/32)*36;case 10:return(ne/256)*84;case 11:return(ne/256)*110;case 12:return(ne/256)*144;case 13:return(ne/256)*176;case 14:return(ne/256)*210;case 15:return(ne/256)*292;default:return 0;}};
    for(auto&t:infos){
        if(t.name.find(want)==std::string::npos) continue;
        if(t.nd != 2) continue;
        uint64_t ne=1; for(uint32_t d=0;d<t.nd;++d) ne*=t.dim[d];
        uint64_t bytes=tb(t.type,ne);
        if(bytes==0) continue;
        out.resize((size_t)bytes);
        f.seekg((std::streamoff)(ds+t.off),std::ios::beg);
        if(!f.read((char*)out.data(),bytes)) return false;
        outType=t.type; outCols=(uint32_t)t.dim[0]; outRows=(uint32_t)t.dim[1];
        std::printf("[TEST PARSER] name=%s type=%u rows=%u cols=%u bytes=%zu dataStart=%llu offset=%llu\n",
            t.name.c_str(), t.type, outRows, outCols, out.size(), (unsigned long long)ds, (unsigned long long)t.off);
        return true;
    }
    return false;
}

int main(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: rvd <model.gguf> <tensor_substr>\n"); return 2; }
    std::string model = argv[1], sub = argv[2];

    // 1. Test parser.
    std::vector<uint8_t> testRaw; uint32_t testType=0, testRows=0, testCols=0;
    bool ok = ReadTensor(model, sub, testRaw, testType, testRows, testCols);
    if (!ok) { std::fprintf(stderr, "test parser: tensor not found\n"); return 1; }

    // 2. ROM loader.
    Deep2Engine engine;
    if (!engine.Initialize(model)) { std::fprintf(stderr, "engine init failed\n"); return 1; }
    const deep2::TensorEntry* e = engine.rom.findTensor(sub);
    if (!e) { std::fprintf(stderr, "ROM: tensor not found\n"); return 1; }
    std::printf("[ROM] name=%s type=%d dims=[", e->name.c_str(), (int)e->type);
    for (size_t i=0;i<e->dims.size();++i) std::printf("%llu%s", (unsigned long long)e->dims[i], i+1<e->dims.size()?",":"");
    std::printf("] byteSize=%zu\n", e->byteSize());
    std::vector<uint8_t> romRaw(static_cast<size_t>(e->byteSize()));
    if (!engine.rom.readTensor(*e, romRaw.data())) { std::fprintf(stderr, "ROM read failed\n"); return 1; }

    // 3. Compare.
    std::printf("type: test=%u rom=%d %s\n", testType, (int)e->type, testType==(uint32_t)e->type?"MATCH":"MISMATCH");
    std::printf("bytes: test=%zu rom=%zu %s\n", testRaw.size(), romRaw.size(), testRaw.size()==romRaw.size()?"MATCH":"MISMATCH");
    if (testRaw.size()==romRaw.size()) {
        size_t diffs=0; size_t firstDiff=SIZE_MAX;
        for (size_t i=0;i<testRaw.size();++i) if (testRaw[i]!=romRaw[i]) { if(firstDiff==SIZE_MAX)firstDiff=i; diffs++; }
        std::printf("byte-compare: %zu/%zu differ, firstDiff=%zd %s\n", diffs, testRaw.size(), (ssize_t)firstDiff, diffs==0?"IDENTICAL":"DIFFER");
        if (diffs>0 && firstDiff!=SIZE_MAX) {
            std::printf("  test[%zd..]=%02x %02x %02x %02x  rom[%zd..]=%02x %02x %02x %02x\n",
                firstDiff, testRaw[firstDiff],testRaw[firstDiff+1],testRaw[firstDiff+2],testRaw[firstDiff+3],
                firstDiff, romRaw[firstDiff],romRaw[firstDiff+1],romRaw[firstDiff+2],romRaw[firstDiff+3]);
        }
    }
    engine.Shutdown();
    return 0;
}
