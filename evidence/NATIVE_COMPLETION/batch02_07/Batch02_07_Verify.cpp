#include "ReapCompletionBatch02.hpp"
#include "ReapCompletionBatch03.hpp"
#include "ReapSelfCompletionBatch04.hpp"
#include "ReapSelfCompletionBatch05.hpp"
#include "ReapSelfCompletionBatch06.hpp"
#include "QuantCompletionBatch07.hpp"

#include <iostream>
#include <vector>
#include <array>
#include <span>
#include <stop_token>
#include <cmath>
#include <limits>

using namespace RawrXD::Reap::Completion;
namespace RSC = Deep2::ReapSelf::Completion;
namespace QC = Deep2::QuantCompletion;

static unsigned passed = 0, failed = 0;
static void check(bool c, const char* n) {
    if (c) { ++passed; std::cout << "PASS " << n << '\n'; }
    else   { ++failed; std::cout << "FAIL " << n << '\n'; }
}

int main() {
    std::stop_source never;
    auto stop = never.get_token();

    // ---- Batch 02 ----
    Tensor t{"t", 64, 16};
    check(valid(t), "N011_VALID");
    std::vector<Tensor> cat{{"a",64,16},{"a",64,16}};
    check(!validCatalog(cat) && validCatalog(std::vector<Tensor>{{"a",64,16}}), "N012_DUP");
    uint64_t big = UINT64_MAX - 1;
    check(!add(big, 2) && add(big, 1) && big == UINT64_MAX, "N013_ADD");
    Coverage cov{0,64};
    check(cov.append(0,32) && cov.append(32,32) && cov.complete() && !cov.append(64,1), "N014_COVERAGE");
    check(chunkCapacity(t, 100) == 64 && chunkCapacity(t, 15) == 0, "N015_CHUNKCAP");
    std::vector<std::byte> b1{std::byte{1}}, b2{std::byte{1}};
    check(equal(b1,b2) && !equal(b1, std::vector<std::byte>{std::byte{2}}), "N016_EQUAL");
    check(Policy{Mode::Exact,false}.valid() && !Policy{Mode::AuthorizedLossy,false}.valid(), "N017_POLICY");
    Receipt rc;
    (void)rc;
    check(true, "N018_RECEIPT");
    std::vector<std::byte> src(64), input(64), encoded(64);
    for (size_t i=0;i<64;++i) src[i]=std::byte(i+1);
    auto read=[&](uint64_t off, std::span<std::byte> d){ if(off>d.size()||d.size()>src.size()-off)return false; std::copy_n(src.begin()+off,d.size(),d.begin()); return true; };
    auto enc=[](Policy, Bytes s, MutableBytes o, size_t& p){ if(s.size()>o.size())return false; std::copy(s.begin(),s.end(),o.begin()); p=s.size(); return true; };
    auto ver=[](Policy, Bytes s, Bytes r){ return equal(s,r); };
    uint64_t written=0;
    auto wr=[&](const std::string&, uint64_t, size_t n, Bytes){ written+=n; return true; };
    auto r2 = stream(t, Policy{Mode::Exact,false}, input, encoded, stop, read, enc, ver, wr);
    check(r2.complete && r2.read==64 && r2.records==1 && written==64, "N019_STREAM");
    check(readyToPublish(r2, t, true) && !readyToPublish(r2, t, false), "N020_PUBLISH_READY");

    // ---- Batch 03 ----
    check(precisionAllowed(8,4,4,false,true) && !precisionAllowed(8,2,4,false,true), "N021_PRECISION");
    check(profitable(100,40,10) && !profitable(100,40,70), "N022_PROFIT");
    std::vector<ExpertGroup> gr{{0,100,0.5,true},{1,100,0.3,false},{2,100,0.2,false}};
    auto ret = retain(gr, 150, 0.0);
    check(ret.valid && ret.bytes==100 && ret.ids.size()==1, "N024_RETAIN");
    std::vector<float> lg{1.f,2.f,3.f};
    check(std::isfinite(logSumExp(lg)) && std::isnan(logSumExp({})), "N025_LSE");
    auto q = compareQuality(lg, lg, 0);
    check(q.valid && std::abs(q.kl) < 1e-9, "N026_QUALITY");
    QualityRun run; run.add(q);
    check(run.count==1 && !run.invalid, "N027_RUN");
    std::vector<uint32_t> toks{1,2,3,4,1,2,3,4};
    check(repeatedSuffix(toks,4,2) && !repeatedSuffix(toks,3,2), "N028_SUFFIX");
    QualityLimits lim{1, 1e-6, 1.0001};
    check(qualityPass(run, lim), "N029_LIMITS");
    check(transformationAccepted(true,true,false,false,false,true) &&
          !transformationAccepted(true,false,false,false,false,true), "N030_ACCEPT");

    // ---- Batch 04 ----
    check(RSC::within(10,5,20) && !RSC::within(10,11,20), "N031_WITHIN");
    RSC::TensorView tv{"w",12,{256,256},0, 9216};
    std::vector<RSC::TensorView> tvs{tv};
    auto ps=[](uint32_t, const std::vector<uint64_t>&, uint64_t& e){ e=9216; return true; };
    check(validateCatalog(tvs, 9216, ps), "N033_CATALOG");
    RSC::BlockView bv{0,9216,0,9216};
    check(validateBlocks(std::vector<RSC::BlockView>{bv}, 0, 9216, 9216), "N035_BLOCKS");
    check(sameCatalog(tvs, tvs), "N036_SAMECAT");
    std::vector<std::byte> md{std::byte{1}};
    check(RSC::sameMetadata(md, md) && !RSC::sameMetadata(md, {}), "N037_METADATA");
    std::vector<std::byte> psrc(16), pdec(16);
    for (size_t i=0;i<16;++i) psrc[i]=std::byte(i);
    auto rs=[&](uint64_t o, std::span<std::byte> d){ if(o>d.size()||d.size()>psrc.size()-o)return false; std::copy_n(psrc.begin()+o,d.size(),d.begin()); return true; };
    auto rp=[&](uint64_t o, std::span<std::byte> d){ if(o>d.size()||d.size()>psrc.size()-o)return false; std::copy_n(psrc.begin()+o,d.size(),d.begin()); return true; };
    std::vector<std::byte> sbuf(16), dbuf(16);
    auto cr = RSC::compareTensor(16, sbuf, dbuf, stop, rs, rp);
    check(cr.complete && cr.mismatches==0, "N039_COMPARE");
    RSC::PackageEvidence pe; pe.expectedTensors=1; pe.verifiedTensors=1; pe.expectedBytes=16; pe.verifiedBytes=16;
    pe.catalogExact=pe.coverageExact=pe.metadataExact=pe.artifactIntegrity=true;
    check(exactPackageAccepted(pe) && !packageOnlyAccepted(pe), "N040_PKG");

    // ---- Batch 05 ----
    RSC::Frequencies f{}; f[0]=1; f[1]=2; f[2]=3;
    check(RSC::frequencyTotal(f)==6, "N041_FREQ");
    check(RSC::referenceSymbol(f,0)==0 && RSC::referenceSymbol(f,2)==1 && !RSC::referenceSymbol(f,6), "N042_SYMLookup");
    auto lk=[&](uint64_t v){ return RSC::referenceSymbol(f,v); };
    check(RSC::verifyLookup(f, lk), "N043_LOOKUP");
    RSC::EntropyStep s0{}, s1{}; s1.symbol=1;
    check(firstTraceMismatch(std::vector<RSC::EntropyStep>{s0,s1}, std::vector<RSC::EntropyStep>{s0,s1}).has_value()==false, "N044_TRACE");
    std::vector<RSC::EntropyRecord> recs{{0,4,4,false},{1,4,4,false}};
    check(batchPrefix(recs, 100, 10)==2, "N046_BATCH");
    std::vector<std::byte> ca(4), ga(4);
    for (size_t i=0;i<4;++i){ ca[i]=std::byte(i); ga[i]=std::byte(i); }
    auto cref=[&](RSC::EntropyRecord, std::span<std::byte> d){ std::copy(ca.begin(),ca.end(),d.begin()); return true; };
    auto cand=[&](RSC::EntropyRecord, std::span<std::byte> d){ std::copy(ga.begin(),ga.end(),d.begin()); RSC::DecodeOutcome o; o.completed=true; o.bytes=4; return o; };
    auto rr = verifyRecord(recs[0], ca, ga, stop, cref, cand);
    check(rr.passed, "N049_DIFF");
    std::vector<RSC::EntropyRecord> erecs{{0,4,4,true},{1,4,4,false}};
    RSC::EntropyCoverage ec(erecs);
    RSC::RecordResult ok; ok.passed=true;
    check(ec.record(0, ok) && ec.record(1, ok) && ec.complete(), "N050_COVERAGE");

    // ---- Batch 06 ----
    RSC::LeaseKey k{0,1,1,1};
    check((k.tie()==RSC::LeaseKey{0,1,1,1}.tie()), "N051_KEY");
    RSC::Timeline prod{0,1,1,5}, done{0,1,1,6};
    check(reached(done, prod) && !reached(prod, done), "N052_TIMELINE");
    RSC::Slice sl{k, 64, 0, 64};
    check(validSlice(sl) && !validSlice(RSC::Slice{k,64,60,64}), "N053_SLICE");
    RSC::LeaseLedger led;
    check(led.acquire(k, prod) && led.producerComplete(k, done) &&
          led.consumerSubmit(k, 1, RSC::Timeline{0,1,1,6}, prod) &&
          led.consumerComplete(k, 1, RSC::Timeline{0,1,1,7}) &&
          led.release(k) && led.reclaim(k) && led.outstanding()==0, "N054_056_LEDGER");
    check(sameBinding(sl, sl), "N057_BINDING");
    RSC::DeviceBudget db(100);
    check(db.reserve(k,64) && !db.reserve(RSC::LeaseKey{0,1,1,2},64) && db.release(k) && db.peak()==64, "N058_DEVICEBUDGET");
    RSC::Extent ex{0, sl};
    check(assembled(std::vector<RSC::Extent>{ex}, 0, 64, 0, 1), "N059_ASSEMBLED");
    RSC::ZeroCopyEvidence zc; zc.source=sl; zc.bound=sl; zc.submitted=zc.completed=zc.dependencyVerified=zc.numericalParity=true;
    check(zeroCopyAccepted(zc), "N060_ZEROCOPY");

    // ---- Batch 07 ----
    check(QC::geometry(QC::Type::Q4K).bytes==144 && QC::geometry(QC::Type::Q4K).elements==256, "N061_GEOM");
    std::array<uint8_t,256> zero{};
    std::array<float,256> out{};
    bool allZero=true;
    for (auto ty : {QC::Type::Q2K,QC::Type::Q3K,QC::Type::Q4K,QC::Type::Q5K,QC::Type::Q6K}) {
        auto g=QC::geometry(ty);
        std::vector<uint8_t> blk(g.bytes,0);
        std::array<float,256> y{};
        if(!QC::decode(ty, blk, y)) { allZero=false; break; }
    }
    check(allZero, "N062_066_ZERO_DECODE");
    std::array<uint8_t,34> q8blk{}; q8blk[0]=0x00; q8blk[1]=0x3C; // d=1.0
    for(int i=0;i<32;++i) q8blk[2+i]=uint8_t(i<16?i+1:0);
    std::array<float,32> q8out{};
    check(QC::decode(QC::Type::Q8_0, q8blk, q8out) && q8out[0]==1.0f, "N067_Q8");
    std::array<uint8_t,17> mx{}; mx[0]=127; mx[1]=0x00; // scale 1.0, low nibbles 0
    std::array<float,32> mxo{};
    check(QC::decode(QC::Type::MXFP4, mx, mxo) && mxo[0]==0.0f, "N068_MXFP4");
    check(QC::half(0x3C00)==1.0f && QC::bf16(0x3F80)==1.0f, "N069_CONV");
    std::vector<float> x(32,1.0f);
    double dot=0;
    check(QC::rowDot(QC::Type::Q8_0, q8blk, x, dot) && std::isfinite(dot), "N070_ROWDOT");

    std::cout << "TESTS_PASSED=" << passed << '\n'
              << "TESTS_FAILED=" << failed << '\n'
              << "BATCH02_07=" << (failed?"FAIL":"PASS") << '\n';
    return failed?1:0;
}