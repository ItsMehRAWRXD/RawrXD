#include "src/deep2/LossyQuant.hpp"
#include <cstdio>
#include <cstring>
#include <cmath>
#include <vector>
namespace lossy=rawrxd::lossy;
int sext4(unsigned nib){ return (nib&8u)? (int)nib-16 : (int)nib; }
int main(){
  // synthetic 4-row x 128-col matrix, quantize, run shader-equivalent math
  unsigned rows=4, cols=128; std::vector<float> W(rows*cols), x(cols);
  for(size_t i=0;i<W.size();++i) W[i]=((i*37)%17-8)*0.01f;
  for(size_t i=0;i<cols;++i) x[i]=std::sin((double)i)*0.1f;
  lossy::BlockCfg cfg; cfg.bits=lossy::QBits::Int4; cfg.block=64;
  lossy::QuantTensor q; lossy::Quantize(W.data(),W.size(),cfg,q);
  unsigned bpr=cols/64;
  // shader-equivalent per-row matvec
  std::vector<float> y(rows,0.f);
  for(unsigned row=0;row<rows;++row){
    float acc=0.f;
    for(unsigned cb=0;cb<bpr;++cb){
      unsigned flat=row*bpr+cb; float scale=lossy::F16ToF32(q.scales[flat]);
      unsigned byteBase=flat*32u;
      for(unsigned tid=0;tid<64;++tid){
        unsigned e=tid; unsigned byteIdx=e>>1;
        size_t wi=(byteBase>>2)+(byteIdx>>2);
        unsigned w2=q.packed[wi]; unsigned bv=(w2>>((byteIdx&3u)*8))&0xffu;
        unsigned nib=(e&1u)?((bv>>4)&0x0fu):(bv&0x0fu);
        float w=(float)sext4(nib)*scale;
        acc+=w*x[cb*64u+e];
      }
    }
    y[row]=acc;
  }
  // reference: dequantize full and matvec
  auto dq=lossy::Dequantize(q); double maxd=0;
  for(unsigned r=0;r<rows;++r){ double a=0; for(unsigned c=0;c<cols;++c) a+=dq[r*cols+c]*x[c]; maxd=std::max(maxd,std::fabs(a-y[r])); }
  printf("shader_sim_vs_dequant_max_diff=%g\n",maxd);
  return maxd<1e-4?0:1;
}
