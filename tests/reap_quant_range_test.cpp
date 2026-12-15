#include "deep2/ReapQuantRange.hpp"
#include <cstdio>
#include <sstream>
using namespace Deep2::ReapQuant;
int main(){
    int pass=0,fail=0;auto check=[&](bool ok,const char* name){std::printf("%s %s\n",ok?"PASS":"FAIL",name);ok?++pass:++fail;};
    Q4Block source{};StoreHalf(source.data(),0x3c00);
    for(unsigned i=4;i<16;++i)source[i]=1;
    for(unsigned i=16;i<144;++i)source[i]=static_cast<uint8_t>(i);
    std::string raw(reinterpret_cast<const char*>(source.data()),source.size()),many;
    for(unsigned i=0;i<257;++i)many+=raw;
    std::istringstream in(many);std::ostringstream out;RangeStats stats;
    check(ConvertRange(in,out,many.size(),stats)&&stats.blocks==257&&out.str().size()==257*Q2Bytes,"multi-batch exact size");
    Q2Block expected{};Error err;Convert(source,expected,err);
    const std::string block(reinterpret_cast<const char*>(expected.data()),expected.size());
    check(out.str().substr(256*Q2Bytes)==block&&out.str().substr(0,Q2Bytes)==block,"first and final block match codec");
    check(std::abs(stats.squared-257*err.squared)<1e-8&&std::abs(stats.signal-257*err.signal)<1e-8,"measured aggregate error");
    check(std::isfinite(stats.RelativeRmse())&&stats.RelativeRmse()>0,"relative reconstruction metric");
    std::istringstream shortInput(raw);std::ostringstream bad;const auto saved=stats;
    check(!ConvertRange(shortInput,bad,2*Q4Bytes,stats)&&stats.blocks==saved.blocks&&bad.str().empty(),"truncated batch rejected");
    std::istringstream input(raw);check(!ConvertRange(input,bad,Q4Bytes-1,stats),"partial block rejected");
    std::ostringstream closed;closed.setstate(std::ios::badbit);check(!ConvertRange(input,closed,Q4Bytes,stats)&&stats.blocks==saved.blocks,"write failure retains prior stats");
    StoreHalf(source.data(),0x7c00);std::string invalid(reinterpret_cast<const char*>(source.data()),source.size());
    std::istringstream nonfinite(invalid);check(!ConvertRange(nonfinite,bad,Q4Bytes,stats)&&stats.blocks==saved.blocks,"invalid block rejected");
    for (int field=0; field<3; ++field) {
        RangeStats invalidStats{};
        if(field==0) invalidStats.squared=-1;
        if(field==1) invalidStats.signal=std::numeric_limits<double>::infinity();
        if(field==2) invalidStats.maxAbs=std::numeric_limits<double>::quiet_NaN();
        std::istringstream clean(raw);
        std::ostringstream rejected;
        check(!ConvertRange(clean,rejected,Q4Bytes,invalidStats)&&rejected.str().empty()&&clean.tellg()==std::streampos(0),
              field==0?"negative squared error rejected":field==1?"infinite signal rejected":"NaN maximum rejected");
    }
    {
        std::istringstream clean(raw);
        std::ostringstream rejected;
        RangeStats prior=saved;
        check(!ConvertRange(clean,rejected,0,prior)&&clean.tellg()==std::streampos(0)&&rejected.str().empty(),"empty range does not consume input");
        prior.blocks=UINT64_MAX;
        check(!ConvertRange(clean,rejected,Q4Bytes,prior)&&prior.blocks==UINT64_MAX&&clean.tellg()==std::streampos(0),"block count overflow rejected");
        check(prior.squared==saved.squared&&prior.signal==saved.signal&&prior.maxAbs==saved.maxAbs,"overflow preserves prior metrics");
    }
    {
        RangeStats cumulative{};
        std::istringstream first(raw), second(raw);
        std::ostringstream joined;
        check(ConvertRange(first,joined,Q4Bytes,cumulative)&&ConvertRange(second,joined,Q4Bytes,cumulative)&&cumulative.blocks==2,"successive conversion accounting");
        check(joined.str()==block+block&&std::abs(cumulative.squared-2*err.squared)<1e-8,"successive output and error equivalence");
        const auto prior=cumulative;
        std::istringstream late(many.substr(0,256*Q4Bytes));
        std::ostringstream staged;
        check(!ConvertRange(late,staged,257*Q4Bytes,cumulative)&&cumulative.blocks==prior.blocks&&cumulative.squared==prior.squared&&cumulative.signal==prior.signal&&cumulative.maxAbs==prior.maxAbs&&staged.str().size()==256*Q2Bytes,"late truncation preserves committed metrics; staging must be discarded");
    }
    check(RangeStats{}.RelativeRmse()==0,"zero signal zero error");
    {
        RangeStats extreme{};
        extreme.squared=1e300; extreme.signal=1e-300;
        check(std::isfinite(extreme.RelativeRmse())&&std::abs(extreme.RelativeRmse()/1e300-1)<1e-12,"relative RMSE avoids quotient overflow");
        extreme.squared=1e-300; extreme.signal=1e300;
        check(extreme.RelativeRmse()>0&&std::abs(extreme.RelativeRmse()/1e-300-1)<1e-12,"relative RMSE avoids quotient underflow");
        extreme.signal=-1;
        check(std::isinf(extreme.RelativeRmse()),"negative signal invalidates metric");
    }
    std::printf("PASS_COUNT=%d FAIL_COUNT=%d\n",pass,fail);return fail?1:0;
}
