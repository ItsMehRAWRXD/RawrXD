#include "deep2/ReapTransformedWriter.hpp"
#include <iostream>
#include <iterator>
namespace fs=std::filesystem;
using namespace Deep2::ReapTransform;
using Deep2::ReapQuant::QuantProfile;
int main(){
 const auto root=fs::temp_directory_path()/("reap-writer-test-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
 if(!fs::create_directory(root))return 1;
 struct Cleanup{fs::path p;~Cleanup(){std::error_code e;fs::remove_all(p,e);}} cleanup{root};
 auto src=root/"source.gguf", dst=root/"file.gguf", provider=root/"provider.gguf";
 std::vector<uint8_t> bytes;
 auto u32=[&](uint32_t x){uint8_t b[4];wrU32(b,x);bytes.insert(bytes.end(),b,b+4);};
 auto u64=[&](uint64_t x){uint8_t b[8];wrU64(b,x);bytes.insert(bytes.end(),b,b+8);};
 auto str=[&](const std::string& x){u64(x.size());bytes.insert(bytes.end(),x.begin(),x.end());};
 u32(0x46554747);u32(3);u64(1);u64(1);
 str("general.alignment");u32(4);u32(64);
 str("blk.0.ffn_up.weight");u32(1);u64(256);u32(0);u64(0);
 bytes.resize((bytes.size()+63)/64*64,0);
 const size_t start=bytes.size();
 for(unsigned i=0;i<256;++i){float f=float(i%17)/17;uint32_t bits;std::memcpy(&bits,&f,4);u32(bits);}
 {std::ofstream f(src,std::ios::binary);f.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());if(!f)return 2;}
 auto read=[](const fs::path& p){std::ifstream f(p,std::ios::binary);return std::vector<uint8_t>(std::istreambuf_iterator<char>(f),{});};
 TransformOptions o;o.payloadScratchBudget=31;
 auto a=writeTransformed(src.string(),dst.string(),QuantProfile::PRESERVE,o);
 if(!a.success||a.peakPayloadScratchBytes>31||read(dst)!=bytes){std::cerr<<a.error;return 3;}
 uint64_t consumed=0;
 o.tensorReader=[&](const std::string& name,uint64_t off,uint8_t* out,size_t n){
 if(name!="blk.0.ffn_up.weight"||off!=consumed||n>31||off>1024||n>1024-off)return false;
 std::memcpy(out,bytes.data()+start+off,n);consumed+=n;return true;};
 auto b=writeTransformed(src.string(),provider.string(),QuantProfile::PRESERVE,o);
 if(!b.success||consumed!=1024||read(provider)!=read(dst))return 4;
 std::vector<SrcTensor> ts;uint64_t ds=0,al=0,p=0;std::string err;
 if(!parseSource(provider.string(),ts,ds,al,err,p)||al!=64||ds!=start||ts.size()!=1)return 5;
 if(writeTransformed(src.string(),dst.string(),QuantProfile::PRESERVE,o).success)return 6;
 o.overwrite=true;o.tensorReader=[](const auto&,auto,auto*,auto){return false;};
 if(writeTransformed(src.string(),dst.string(),QuantProfile::PRESERVE,o).success||read(dst)!=bytes)return 7;
 o.tensorReader={};o.payloadScratchBudget=0;
 if(writeTransformed(src.string(),dst.string(),QuantProfile::PRESERVE,o).success||read(dst)!=bytes)return 8;
 o.payloadScratchBudget=31;o.metadataBudget=24;
 if(writeTransformed(src.string(),dst.string(),QuantProfile::PRESERVE,o).success||read(dst)!=bytes)return 9;
 for(const auto& e:fs::directory_iterator(root))if(e.is_directory())return 10;
 if(read(src)!=bytes)return 11;
 std::cout<<"REAP_WRITER_BUDGET_REGRESSION=PASS\n";
}
