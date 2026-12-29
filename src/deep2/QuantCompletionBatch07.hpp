#pragma once
// Independent CPU reference for GGML packed blocks; not a GPU dispatch replacement.
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstddef>
#include <span>
#include <limits>
namespace Deep2::QuantCompletion {
using B=std::span<const uint8_t>;
using F=std::span<float>;
// N061: canonical packed geometry (GGML K blocks of 256 elements).
enum class Type {Q2K,Q3K,Q4K,Q5K,Q6K,Q8_0,MXFP4};
struct Geometry {size_t bytes,elements;};
inline Geometry geometry(Type t) {
 switch(t){case Type::Q2K:return {84,256};case Type::Q3K:return {110,256};
 case Type::Q4K:return {144,256};case Type::Q5K:return {176,256};
 case Type::Q6K:return {210,256};case Type::Q8_0:return {34,32};
 case Type::MXFP4:return {17,32};}return {};
}
// N069: portable half and bfloat conversions.
inline float half(uint16_t h){
 float v;unsigned e=(h>>10)&31,m=h&1023;
 if(e==31)v=m?std::numeric_limits<float>::quiet_NaN():std::numeric_limits<float>::infinity();
 else v=e?std::ldexp(float(1024+m),int(e)-25):std::ldexp(float(m),-24);
 return h&32768?-v:v;
}
inline float bf16(uint16_t h){return std::bit_cast<float>(uint32_t(h)<<16);}
inline float hAt(B b,size_t i){return half(uint16_t(b[i])|(uint16_t(b[i+1])<<8));}
inline int signedByte(uint8_t x){return x<128?int(x):int(x)-256;}
inline bool decode(Type t,B b,F y){
 auto g=geometry(t);if(!g.bytes||b.size()!=g.bytes||y.size()!=g.elements)return false;
 switch(t){
 // N062: Q2_K.
 case Type::Q2K:{
 float d=hAt(b,80),dm=hAt(b,82);
 for(size_t i=0;i<256;++i){
 size_t n=i/128,j=i%128,plane=j/32,l=j%32;
 unsigned q=(b[16+n*32+l]>>(2*plane))&3,s=b[i/16];
 y[i]=d*float(s&15)*q-dm*float(s>>4);
 }break;}
 // N063: Q3_K, six-bit signed group scales.
 case Type::Q3K:{
 float d=hAt(b,108);
 for(size_t i=0;i<256;++i){
 size_t group=i/16,n=i/128,j=i%128,plane=j/32,l=j%32;
 unsigned lo=(b[96+group%8]>>(group>=8?4:0))&15;
 unsigned hi=(b[104+group%4]>>(2*(group/4)))&3;
 int s=int(lo|(hi<<4))-32;
 int q=int((b[32+n*32+l]>>(2*plane))&3);
 if(!(b[l]&(1u<<(n*4+plane))))q-=4;
 y[i]=d*s*q;
 }break;}
 // N064/N065: shared Q4_K/Q5_K scale/min unpacking.
 case Type::Q4K:case Type::Q5K:{
 float d=hAt(b,0),dm=hAt(b,2);size_t base=t==Type::Q4K?16:48;
 for(size_t i=0;i<256;++i){
 size_t group=i/32,l=i%32;unsigned s,m;
 if(group<4){s=b[4+group]&63;m=b[8+group]&63;}
 else{s=(b[8+group]&15)|((b[group]>>6)<<4);
 m=(b[8+group]>>4)|((b[4+group]>>6)<<4);}
 unsigned q=(b[base+(group/2)*32+l]>>(4*(group%2)))&15;
 if(t==Type::Q5K&& (b[16+l]&(1u<<group)))q+=16;
 y[i]=d*s*q-dm*m;
 }break;}
 // N066: Q6_K.
 case Type::Q6K:{
 float d=hAt(b,208);
 for(size_t i=0;i<256;++i){
 size_t n=i/128,j=i%128,p=j/32,l=j%32;
 unsigned lo=(b[n*64+(p%2)*32+l]>>(p>=2?4:0))&15;
 unsigned hi=(b[128+n*32+l]>>(2*p))&3;
 y[i]=d*signedByte(b[192+i/16])*(int(lo|(hi<<4))-32);
 }break;}
 // N067: Q8_0.
 case Type::Q8_0:{float d=hAt(b,0);for(size_t i=0;i<32;++i)y[i]=d*signedByte(b[2+i]);break;}
 // N068: MXFP4 E2M1, E8M0 shared exponent.
 case Type::MXFP4:{
 if(b[0]==255)return false;
 constexpr float lut[]={0,.5f,1,1.5f,2,3,4,6,-0.f,-.5f,-1,-1.5f,-2,-3,-4,-6};
 for(size_t i=0;i<32;++i){unsigned q=(b[1+i%16]>>(i>=16?4:0))&15;
 y[i]=std::ldexp(lut[q],int(b[0])-127);}
 break;}
 }
 for(float v:y)if(!std::isfinite(v))return false;
 return true;
}
// N070: bounded independent row dot product for GPU differential tests.
inline bool rowDot(Type t,B packed,std::span<const float> x,double& result){
 auto g=geometry(t);result=0;
 if(!g.bytes||packed.empty()||packed.size()%g.bytes||
 x.size()%g.elements||packed.size()/g.bytes!=x.size()/g.elements)return false;
 std::array<float,256> scratch{};
 for(size_t i=0;i<packed.size()/g.bytes;++i){
 auto y=std::span<float>(scratch).first(g.elements);
 if(!decode(t,packed.subspan(i*g.bytes,g.bytes),y))return false;
 for(size_t j=0;j<g.elements;++j)result+=double(y[j])*x[i*g.elements+j];
 }
 return std::isfinite(result);
}
}
