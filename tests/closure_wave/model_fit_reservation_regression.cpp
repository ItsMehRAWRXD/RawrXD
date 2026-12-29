#include "deep2/ModelFit.hpp"
#include <cstdio>
#include <limits>

int main() {
    using rawrxd::FitDevicePlan;
    constexpr auto max = (std::numeric_limits<uint64_t>::max)();
    int failures=0;
    auto check=[&](bool ok,const char* n){if(!ok){std::fprintf(stderr,"FAIL %s\n",n);++failures;}};
    FitDevicePlan d;
    uint64_t bytes=99;
    check(d.checkedUsedBytes(bytes) && bytes==0,"zero bytes");
    d.weightBytes=60; d.kvBytes=20; d.arenaBytes=20; d.budgetBytes=100;
    check(d.checkedUsedBytes(bytes) && bytes==100,"exact sum");
    check(!d.overBudget(),"exact budget");
    check(d.usedBytes()==100,"legacy accessor agrees");
    d.arenaBytes=21;
    check(d.overBudget(),"one byte over budget");
    d.budgetBytes=0;
    check(!d.overBudget(),"unknown budget retained for diagnostics");
    d.weightBytes=max; d.kvBytes=1; d.arenaBytes=0;
    check(!d.checkedUsedBytes(bytes) && bytes==0,"weight plus KV overflow");
    check(d.usedBytes()==max,"overflow saturates legacy accessor");
    check(d.overBudget(),"overflow fails unknown budget");
    d.weightBytes=max-1; d.kvBytes=1; d.arenaBytes=1; d.budgetBytes=max;
    check(!d.checkedUsedBytes(bytes),"arena overflow");
    check(d.overBudget(),"overflow fails maximum budget");
    d.arenaBytes=0;
    check(d.checkedUsedBytes(bytes) && bytes==max,"maximum exact sum");
    check(!d.overBudget(),"maximum exact budget");
    d.weightBytes=0; d.kvBytes=max; d.arenaBytes=1;
    check(!d.checkedUsedBytes(bytes),"KV plus arena overflow");
    d.weightBytes=1; d.kvBytes=2; d.arenaBytes=3;
    check(d.checkedUsedBytes(bytes) && bytes==6,"valid recovery after failure");
    rawrxd::GpuDeviceInfo g;
    g.deviceLocalBytes=100;
    check(g.budgetBytes()==80,"default fraction");
    check(g.budgetBytes(0)==0,"zero fraction");
    check(g.budgetBytes(-1)==0,"negative fraction");
    check(g.budgetBytes(1.01)==0,"above unity fraction");
    check(g.budgetBytes(std::numeric_limits<double>::quiet_NaN())==0,"NaN fraction");
    check(g.budgetBytes(std::numeric_limits<double>::infinity())==0,"infinite fraction");
    g.deviceLocalBytes=max;
    check(g.budgetBytes(1)==max,"exact uint64 capacity");
    check(g.budgetBytes(0.5)<=max/2+1,"large fractional capacity");
    g.availableVramKnown=true; g.availableVramBytes=0;
    check(g.budgetBytes()==0,"known exhausted VRAM");
    g.availableVramBytes=20;
    check(g.budgetBytes()==16,"measured free VRAM");
    rawrxd::HostHardwareSnapshot hw;
    g.availableVramKnown=false;
    hw.gpus={g,g};
    check(hw.combinedVramBytes()==max,"aggregate physical saturates");
    check(hw.combinedBudgetBytes(1)==max,"aggregate budget saturates");
    hw.totalSystemRamBytes=100; hw.availableSystemRamBytes=40;
    check(hw.hostBudgetBytes(10,5,5)==20,"host free budget");
    check(hw.hostBudgetBytes(41,0,0)==0,"host exhaustion");
    hw.availableSystemRamBytes=0;
    check(hw.hostBudgetBytes(0,0,0)==0,"unknown host free not fabricated");
    // Kicker B04: 15 saturated long-running dispatch accounting assertions.
    rawrxd::ModelFitPlan plan;
    check(plan.actualGpuDispatches==0,"execution GPU initially zero");
    check(plan.actualCpuOperations==0,"execution CPU initially zero");
    check(plan.actualLane()==rawrxd::FitExecutionLane::REJECTED,"execution no actual operations");
    plan.recordActualGpuDispatch(0);
    check(plan.actualGpuDispatches==0,"execution zero GPU increment");
    plan.recordActualGpuDispatch(max-1);
    check(plan.actualGpuDispatches==max-1,"execution GPU near maximum");
    plan.recordActualGpuDispatch(1);
    check(plan.actualGpuDispatches==max,"execution GPU exact maximum");
    plan.recordActualGpuDispatch(20);
    check(plan.actualGpuDispatches==max,"execution GPU overflow saturated");
    plan.recordActualCpuOp(1);
    check(plan.actualCpuOperations==1,"execution CPU first operation");
    check(plan.actualLane()==rawrxd::FitExecutionLane::GPU_HOST_HYBRID,"execution hybrid lane");
    plan.recordActualCpuOp(max);
    check(plan.actualCpuOperations==max,"execution CPU overflow saturated");
    plan.recordActualCpuOp(max);
    check(plan.actualCpuOperations==max,"execution CPU repeated overflow saturated");
    plan.accepted=true;plan.lane=rawrxd::FitExecutionLane::GPU_HOST_HYBRID;
    check(plan.planHonored(),"execution accepted hybrid plan");
    plan.lane=rawrxd::FitExecutionLane::GPU_SINGLE;
    check(!plan.planHonored(),"execution mismatched lane rejected");
    plan.lane=rawrxd::FitExecutionLane::GPU_HOST_HYBRID;plan.accepted=false;
    check(!plan.planHonored(),"execution unaccepted plan rejected");
    plan.recordActualGpuDispatch(0);plan.recordActualCpuOp(0);
    check(plan.actualGpuDispatches==max&&plan.actualCpuOperations==max,
          "execution zero updates preserve saturation");

    // Wave 12: byte-accurate K+V capacity is an admission requirement, not a
    // guessed layer-size hint. Quantized vectors round up to whole 32-element
    // blocks including their metadata/header bytes.
    rawrxd::FitModelGeometry geometry;
    geometry.layerCount=2;geometry.numKVHeads=2;geometry.headDim=8;
    check(rawrxd::FitKvBytesPerToken(geometry,rawrxd::KVQuantType::KV_F32)==256,
          "two-layer K and V F32 bytes, both directions");
    check(rawrxd::FitKvBytesPerToken(geometry,rawrxd::KVQuantType::KV_Q8_0)==288,
          "Q8 KV quant block scale metadata and K/V counted");
    check(rawrxd::FitKvBytesPerToken(geometry,rawrxd::KVQuantType::KV_Q4_0)==160,
          "Q4 KV quant block metadata and K/V counted");
    geometry.hasMLA=true; geometry.kvLoraRank=4; geometry.headDim=4;
    check(rawrxd::FitKvBytesPerToken(geometry,rawrxd::KVQuantType::KV_F32)==64,
          "MLA latent plus RoPE scalar bytes");
    geometry.layerCount=1;geometry.headDim=(std::numeric_limits<size_t>::max)();
    check(rawrxd::FitKvBytesPerToken(geometry,rawrxd::KVQuantType::KV_F32)==max,
          "MLA width overflow saturates, never shrinks to a small capacity");
    geometry={};
    geometry.hiddenDim=(std::numeric_limits<size_t>::max)();
    check(rawrxd::FitEstimateArenaBytes(geometry)==max,
          "oversized hidden state saturates scratch bytes");
    check(rawrxd::FitSatAdd(max-1,99)==max && rawrxd::FitSatMul(max/2+1,3)==max,
          "checked additions/multiplications never wrap");
    check(rawrxd::FitFitsBudget(60,20,20,100) &&
          !rawrxd::FitFitsBudget(60,20,21,100) &&
          !rawrxd::FitFitsBudget(max-1,100,1,max),
          "budget subtraction cannot wrap into false admission");
    rawrxd::ModelFitEstimator::Config cfg;
    cfg.hostReserves={0,0,0};
    cfg.minArenaBytes=0;
    cfg.minKvBytes=64;
    rawrxd::HostHardwareSnapshot hostOnly;
    hostOnly.totalSystemRamBytes=1ull<<30;
    hostOnly.availableSystemRamBytes=1ull<<30;
    geometry={}; geometry.totalWeightBytes=max-4096;
    auto rejected=rawrxd::ModelFitEstimator::Estimate(geometry,hostOnly,{},128,cfg);
    check(!rejected.accepted,"CPU-only huge weight sum does not wrap into budget");
    geometry.hiddenDim=(std::numeric_limits<size_t>::max)();
    geometry.totalWeightBytes=4096;
    rejected=rawrxd::ModelFitEstimator::Estimate(geometry,hostOnly,{},128,cfg);
    check(!rejected.accepted && !rejected.rejectReason.empty(),
          "overflow geometry denied before planning any backend");
    cfg.gpuWeightFraction=std::numeric_limits<double>::quiet_NaN();
    geometry={};
    rejected=rawrxd::ModelFitEstimator::Estimate(geometry,hostOnly,{},128,cfg);
    check(!rejected.accepted && rejected.rejectReason=="invalid GPU weight fraction",
          "nonfinite GPU fraction is not an admission authority");
    cfg.gpuWeightFraction=0.65;
    rawrxd::GpuDeviceInfo gpu;
    gpu.deviceLocalBytes=100ull*1024*1024;
    gpu.compute=true;
    hostOnly.gpus={gpu};
    geometry={};
    geometry.layerCount=1;geometry.totalWeightBytes=1ull<<20;
    geometry.hiddenDim=2;geometry.headDim=2;geometry.numKVHeads=1;
    cfg.minArenaBytes=128ull<<20;
    rejected=rawrxd::ModelFitEstimator::Estimate(geometry,hostOnly,{},128,cfg);
    check(!rejected.accepted &&
          rejected.rejectReason=="KV budget cannot hold one token after scratch reservation",
          "GPU context budget clamps zero instead of unsigned underflow");
    geometry={};
    geometry.layerCount=2;geometry.numKVHeads=1;
    geometry.headDim=(std::numeric_limits<size_t>::max)();
    cfg.minArenaBytes=0;
    rejected=rawrxd::ModelFitEstimator::Estimate(geometry,hostOnly,{},128,cfg);
    check(!rejected.accepted,"unrepresentable GPU KV geometry fails closed");
    return failures?1:0;
}
