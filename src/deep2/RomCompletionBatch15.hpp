#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
#include <optional>
namespace RawrXD::RomCompletion {
// N141: recognize signatures, not full format validation.
enum class Format {Unknown,Elf,PE,GGUF};
inline Format recognize(std::span<const uint8_t> b){
 if(b.size()>=4){
 if(b[0]==0x7f&&b[1]=='E'&&b[2]=='L'&&b[3]=='F')return Format::Elf;
 if(b[0]=='G'&&b[1]=='G'&&b[2]=='U'&&b[3]=='F')return Format::GGUF;
 }
 if(b.size()>=64&&b[0]=='M'&&b[1]=='Z'){
 uint32_t p=0;for(unsigned i=0;i<4;++i)p|=uint32_t(b[60+i])<<(8*i);
 if(p<=b.size()&&b.size()-p>=4&&b[p]=='P'&&b[p+1]=='E'&&!b[p+2]&&!b[p+3])return Format::PE;
 }return Format::Unknown;
}
// N142-N143: immutable file-backed segments.
struct Segment {uint64_t address,offset,bytes;};
inline bool within(uint64_t offset,uint64_t bytes,uint64_t limit){return offset<=limit&&bytes<=limit-offset;}
inline bool validate(std::span<const Segment> s,uint64_t fileBytes){
 if(s.empty())return false;
 for(size_t i=0;i<s.size();++i){
 auto a=s[i];if(!a.bytes||!within(a.offset,a.bytes,fileBytes)||!within(a.address,a.bytes,UINT64_MAX))return false;
 for(size_t j=0;j<i;++j){auto b=s[j];if(a.address<b.address+b.bytes&&b.address<a.address+a.bytes)return false;}
 }return true;
}
inline std::optional<uint64_t> translate(std::span<const Segment> s,uint64_t address,uint64_t bytes,uint64_t fileBytes){
 if(!bytes||!validate(s,fileBytes))return {};
 for(auto a:s)if(address>=a.address&&within(address-a.address,bytes,a.bytes))return a.offset+(address-a.address);
 return {};
}
// N144: bounded RAM regions, no host pointer exposure.
class Memory {
 struct Region {uint64_t base;std::vector<uint8_t> data;};
 std::vector<Region> regions_;size_t budget_,used_=0;
public:
 explicit Memory(size_t budget):budget_(budget){}
 bool add(uint64_t base,size_t bytes){
 if(!bytes||bytes>budget_-used_||!within(base,bytes,UINT64_MAX))return false;
 for(auto& r:regions_)if(base<r.base+r.data.size()&&r.base<base+bytes)return false;
 regions_.push_back({base,std::vector<uint8_t>(bytes)});used_+=bytes;return true;
 }
 bool read(uint64_t address,std::span<uint8_t> out)const{
 for(auto& r:regions_)if(address>=r.base&&within(address-r.base,out.size(),r.data.size())){
 std::copy_n(r.data.begin()+size_t(address-r.base),out.size(),out.begin());return true;}return false;
 }
 bool write(uint64_t address,std::span<const uint8_t> in){
 for(auto& r:regions_)if(address>=r.base&&within(address-r.base,in.size(),r.data.size())){
 std::copy(in.begin(),in.end(),r.data.begin()+size_t(address-r.base));return true;}return false;
 }
};
// N145: reference VM register state, not a real CPU ISA.
struct Registers {std::array<uint64_t,16> r{};uint64_t pc=0,cycles=0;bool halted=false;};
// N146: minimal synthetic instruction format: opcode, destination, source.
enum class Op:uint8_t {Halt=0,Move=1,Add=2,Xor=3};
struct Instruction {Op op;uint8_t dst,src;};
inline std::optional<Instruction> decode(std::span<const uint8_t> b){
 if(b.size()<3||b[0]>3||b[1]>=16||b[2]>=16)return {};
 return Instruction{static_cast<Op>(b[0]),b[1],b[2]};
}
// N147: bounded deterministic reference execution.
inline bool step(Registers& r,Instruction i,uint64_t budget){
 if(r.halted||r.cycles>=budget||r.pc>UINT64_MAX-3||i.dst>=16||i.src>=16)return false;
 switch(i.op){case Op::Halt:r.halted=true;break;case Op::Move:r.r[i.dst]=r.r[i.src];break;
 case Op::Add:r.r[i.dst]+=r.r[i.src];break;case Op::Xor:r.r[i.dst]^=r.r[i.src];break;default:return false;}
 r.pc+=3;++r.cycles;return true;
}
// N148: device interface; implementations own bounds and side effects.
struct Device {virtual ~Device()=default;virtual bool read(uint64_t,std::span<uint8_t>)=0;
 virtual bool write(uint64_t,std::span<const uint8_t>)=0;};
// N149: register-only checkpoint tied to ROM identity.
struct Checkpoint {uint64_t imageIdentity=0;Registers registers;};
inline bool restore(Registers& r,const Checkpoint& c,uint64_t identity,uint64_t budget){
 if(!identity||c.imageIdentity!=identity||c.registers.cycles>budget||c.registers.pc%3)return false;
 r=c.registers;return true;
}
// N150: measured canonical emulator acceptance.
struct Evidence {bool formatValidated=false,mappingVerified=false,instructionParity=false,
 deviceParity=false,fullStateRestored=false,deterministicReplay=false;uint64_t faults=0;};
inline bool accepted(const Evidence& e){return e.formatValidated&&e.mappingVerified&&e.instructionParity&&
 e.deviceParity&&e.fullStateRestored&&e.deterministicReplay&&!e.faults;}
}
