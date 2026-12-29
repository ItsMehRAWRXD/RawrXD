// W09 driver — physically quantize a real GGUF with writeTransformed (BALANCED).
#include "deep2/ReapTransformedWriter.hpp"
#include <cstdio>
#include <string>
int main(int argc,char**argv){
    if(argc<3){ std::printf("usage: quantize_driver <src.gguf> <dst.gguf>\n"); return 2; }
    Deep2::ReapTransform::TransformOptions opts; opts.overwrite=true; opts.authorizeRequant=true;
    auto R=Deep2::ReapTransform::writeTransformed(argv[1],argv[2],Deep2::ReapQuant::QuantProfile::BALANCED,opts);
    std::printf("success=%d\n",R.success?1:0);
    if(!R.success){ std::printf("error=%s\n",R.error.c_str()); return 1; }
    std::printf("SOURCE_TENSORS=%llu\n",(unsigned long long)R.totalTensors);
    std::printf("COPIED_TENSORS=%llu\n",(unsigned long long)R.copiedTensors);
    std::printf("TRANSFORMED_TENSORS=%llu\n",(unsigned long long)R.transformedTensors);
    std::printf("SOURCE_BYTES=%llu\n",(unsigned long long)R.sourceBytes);
    std::printf("ACTUAL_OUTPUT_BYTES=%llu\n",(unsigned long long)R.outputBytes);
    double pct=R.sourceBytes?100.0*(1.0-(double)R.outputBytes/(double)R.sourceBytes):0.0;
    std::printf("PHYSICAL_SAVINGS_PERCENT=%.4f\n",pct);
    std::printf("OUTPUT_PATH=%s\n",R.outputPath.c_str());
    // role/type distribution
    unsigned q2=0,q4=0,other=0;
    for(auto&r:R.records){ if(r.dstType==Deep2::ReapQuant::kTypeQ2_K)q2++; else if(r.dstType==Deep2::ReapQuant::kTypeQ4_K)q4++; else other++; }
    std::printf("OUTPUT_TYPE_Q2K=%u OUTPUT_TYPE_Q4K=%u OUTPUT_TYPE_OTHER=%u\n",q2,q4,other);
    return 0;
}