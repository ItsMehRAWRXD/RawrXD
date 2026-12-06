#include "reap/ReapStreamingPipeline.hpp"
#include <array>
#include <iostream>
int main(){
 using namespace RawrXD::Reap;
 std::array<uint8_t,12> data{1,1,1,1,2,2,2,2,3,3,3,3};
 SliceTensorDesc desc{"experts",{4,3},12};
 StreamingPipeline p(8,4);p.Register(0,desc,data.data());
 const uint8_t* out=nullptr;
 if(!p.Acquire(0,0,&out)||out[0]!=1)return 1;
 if(!p.Acquire(0,1,&out)||out[0]!=2)return 2;
 if(!p.Acquire(0,0,&out)||p.Hits()!=1)return 3;
 if(!p.Acquire(0,2,&out)||out[0]!=3||p.ResidencyUsed()!=8)return 4;
 if(!p.Acquire(0,1,&out)||out[0]!=2||p.Misses()!=4)return 5;
 p.SetSelection(1);
 if(p.ResidencyUsed()!=0||!p.Acquire(0,0,&out)||p.Misses()!=5)return 6;
 if(p.Acquire(0,99,&out)||out!=nullptr)return 7;
 if(p.Acquire(0,0,nullptr))return 8;
 ExpertSliceLayout layout;std::string error;
 if(ComputeExpertSliceLayout(desc.dims,12,{0,0},layout,error))return 9;
 if(ComputeExpertSliceLayout(desc.dims,0,{0},layout,error))return 10;
 if(!ComputeExpertSliceLayout(desc.dims,12,{0,2},layout,error)||layout.totalBytes!=8)return 11;
 std::cout<<"REAP_STREAMING_REGRESSION=PASS\n";return 0;
}
