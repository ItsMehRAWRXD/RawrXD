#include "deep2/ReapProviderBinding.hpp"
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
 // Exercise multiple quantization chunks using a larger independent fixture.
 auto qsrc=root/"quant-source.gguf";
 auto qb=bytes;
 // The fixture has one dimension; locate its descriptor independently of writer parsing.
 const size_t dimOffset=24+8+std::string("general.alignment").size()+8+
     8+std::string("blk.0.ffn_up.weight").size()+4;
 wrU64(qb.data()+dimOffset,8192);
 qb.resize(start);
 for(unsigned i=0;i<8192;++i){
     float f=float(int(i%127)-63)/64.0f;
     uint32_t bits;std::memcpy(&bits,&f,4);
     uint8_t b4[4];wrU32(b4,bits);qb.insert(qb.end(),b4,b4+4);
 }
 {std::ofstream f(qsrc,std::ios::binary);f.write(reinterpret_cast<const char*>(qb.data()),qb.size());if(!f)return 12;}
 for(uint32_t type:{8u,12u}){
     TransformOptions boundedOptions,referenceOptions;
     boundedOptions.authorizeRequant=true;referenceOptions.authorizeRequant=true;
     boundedOptions.typeOverrides["blk.0.ffn_up.weight"]=type;
     referenceOptions.typeOverrides=boundedOptions.typeOverrides;
     boundedOptions.payloadScratchBudget=8192;referenceOptions.payloadScratchBudget=1u<<20;
     auto p1=root/("small-"+std::to_string(type)+".gguf");
     auto p2=root/("large-"+std::to_string(type)+".gguf");
     auto x=writeTransformed(qsrc.string(),p1.string(),QuantProfile::PRESERVE,boundedOptions);
     auto y=writeTransformed(qsrc.string(),p2.string(),QuantProfile::PRESERVE,referenceOptions);
     if(!x.success||!y.success||x.peakPayloadScratchBytes>boundedOptions.payloadScratchBudget||
        x.transformedTensors!=1||read(p1)!=read(p2)){std::cerr<<x.error<<" "<<y.error;return 13;}
     uint64_t expected=type==8?8192/32*34:8192/256*144;
     if(x.outputBytes!=start+expected)return 14;
     boundedOptions.payloadScratchBudget=1;
     auto rejected=root/("rejected-"+std::to_string(type)+".gguf");
     if(writeTransformed(qsrc.string(),rejected.string(),QuantProfile::PRESERVE,boundedOptions).success||fs::exists(rejected))return 15;
 }
 TransformOptions loss;
 loss.typeOverrides["blk.0.ffn_up.weight"]=10;
 auto q4=root/"large-12.gguf",q2=root/"q2.gguf";
 if(writeTransformed(q4.string(),q2.string(),QuantProfile::PRESERVE,loss).success||fs::exists(q2))return 16;
 loss.authorizeRequant=true;
 auto z=writeTransformed(q4.string(),q2.string(),QuantProfile::PRESERVE,loss);
 if(!z.success||z.transformedTensors!=1||z.outputBytes!=start+8192/256*84)return 17;
 if(read(qsrc)!=qb)return 18;
 // Provider binding: independently specified descriptor, owned bytes, and accounting.
 auto owned=std::make_shared<std::vector<uint8_t>>(bytes);
 SrcTensor desc;desc.name="blk.0.ffn_up.weight";desc.type=0;
 desc.shape={256};desc.relOffset=0;desc.sizeBytes=1024;
 TransformOptions bound;bound.payloadScratchBudget=31;
 std::shared_ptr<ProviderBinding> receipt;
 auto reader=[owned,start](const std::string&,uint64_t off,uint8_t* out,size_t n){
     std::memcpy(out,owned->data()+start+off,n);return true;
 };
 if(!ProviderBinding::Bind(bound,src.string(),{desc},reader,owned,receipt))return 19;
 auto boundDst=root/"bound.gguf";
 if(!writeTransformed(src.string(),boundDst.string(),QuantProfile::PRESERVE,bound).success||
    read(boundDst)!=bytes||receipt->Receipt().bytes!=1024||receipt->Receipt().failures)return 20;
 desc.type=1;
 if(!ProviderBinding::Bind(bound,src.string(),{desc},reader,owned,receipt))return 21;
 bound.overwrite=true;
 if(writeTransformed(src.string(),boundDst.string(),QuantProfile::PRESERVE,bound).success||
    read(boundDst)!=bytes)return 22;
 desc.type=0;
 if(!ProviderBinding::Bind(bound,src.string(),{desc},reader,owned,receipt))return 23;
 auto changed=bound.tensorReader;
 bound.tensorReader=[changed,src](const std::string& name,uint64_t off,uint8_t* out,size_t n){
     if(!changed(name,off,out,n))return false;
     if(off==0){std::ofstream f(src,std::ios::binary|std::ios::app);f.put('x');if(!f)return false;}
     return true;
 };
 if(writeTransformed(src.string(),boundDst.string(),QuantProfile::PRESERVE,bound).success||
    read(boundDst)!=bytes)return 24;
 fs::resize_file(src,bytes.size());
 if(read(src)!=bytes)return 25;
 TransformOptions profile;
 auto profileDst=root/"profile.gguf";
 if(writeTransformed(q4.string(),profileDst.string(),QuantProfile::MINIMUM,profile).success||
    fs::exists(profileDst))return 26;
 std::cout<<"REAP_WRITER_BUDGET_REGRESSION=PASS\n";
}
