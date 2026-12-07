#include "NativeLogitCapture.hpp"
#include "NativeLogitParity.hpp"

#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

using namespace RawrXD::Deep2::Parity;

namespace {
int failures = 0;
void Check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL " << message << '\n';
        ++failures;
    }
}
}

int main() {
    const auto root = std::filesystem::temp_directory_path() / "rawrxd_native_logit_parity_test";
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);
    Check(!ec, "create temporary directory");

    std::vector<float> reference{0.0f, 2.0f, -1.0f, 0.5f, 3.0f};
    auto candidate = reference;
    Thresholds exact;
    exact.topK = 3;
    exact.minTopKMatches = 3;
    auto result = Compare(reference, candidate, exact);
    Check(result.valid && result.passed, "exact vectors pass");
    Check(result.referenceTop1 == 4 && result.candidateTop1 == 4, "top1 is deterministic");

    candidate[0] += 1.0f;
    result = Compare(reference, candidate, exact);
    Check(result.valid && !result.passed, "different vectors fail strict thresholds");
    Check(result.worstToken == 0, "worst token is reported");
    candidate[4]=std::numeric_limits<float>::infinity();
    result=Compare(reference,candidate,exact);
    Check(!result.valid && !result.passed && result.worstToken==4 &&
          result.maxAbs==0.0 && result.rms==0.0 && result.topKMatches==0,
          "late invalid logit does not expose partial parity metrics");
    candidate=reference;
    auto invalidLimits=exact;
    invalidLimits.maxAbs=-1.0;
    Check(!Compare(reference,candidate,invalidLimits).valid,
          "negative parity threshold rejected");
    invalidLimits=exact;
    invalidLimits.minCosine=std::numeric_limits<double>::quiet_NaN();
    Check(!Compare(reference,candidate,invalidLimits).valid,
          "nonfinite parity threshold rejected");

    Check(TopK({2.0f, 3.0f, 3.0f, 1.0f, 4.0f}, 3) ==
          std::vector<std::size_t>{4, 1, 2}, "bounded top-k deterministic ties");
    Check(TopK(reference, 0).empty(), "zero-rank request");
    Check(TopK(reference, 99).size() == reference.size(), "rank clamps to vocabulary");
    Check(TopK({1.0f, std::numeric_limits<float>::infinity()}, 1).empty(),
          "top-k rejects nonfinite values");

    {
        const std::vector<std::vector<float>> ref{reference,reference,reference};
        auto drift=ref;
        drift[1][0]+=1.0f;
        const auto late=CompareSequence(ref,drift,exact);
        Check(late.valid&&!late.passed&&late.positions==3&&late.firstFailure==1&&late.worstAbs==1.0 &&
              late.firstFailureToken==0 && late.worstPosition==1 && late.worstToken==0,
              "multi-position drift identifies exact first failed logit");
        drift=ref; drift[1][0]+=1.0f; drift[2][4]+=3.0f;
        const auto distinct=CompareSequence(ref,drift,exact);
        Check(distinct.valid&&!distinct.passed && distinct.firstFailure==1 &&
              distinct.firstFailureToken==0 && distinct.worstPosition==2 &&
              distinct.worstToken==4 && distinct.worstAbs==3.0,
              "first failing logit differs from later globally worst logit");
        drift=ref; drift[2].pop_back();
        const auto shape=CompareSequence(ref,drift,exact);
        Check(!shape.valid&&!shape.passed&&shape.firstFailure==2 &&
              shape.firstFailureToken==(std::numeric_limits<std::size_t>::max)(),
              "malformed sequence has no fabricated first failing token");
        drift=ref; drift[2][1]=std::numeric_limits<float>::infinity();
        const auto invalid=CompareSequence(ref,drift,exact);
        Check(!invalid.valid&&!invalid.passed&&invalid.firstFailure==2,"late nonfinite logits rejected");
        Check(invalid.worstPosition==0 && invalid.worstAbs==0.0,
              "invalid frame does not overwrite finite worst-position attribution");
        drift=ref;
        for(auto& frame : drift) frame[1]=std::numeric_limits<float>::infinity();
        const auto allInvalid=CompareSequence(ref,drift,exact);
        Check(!allInvalid.valid&&!allInvalid.passed&&allInvalid.firstFailure==0 &&
              allInvalid.firstFailureToken==1 &&
              allInvalid.worstPosition==(std::numeric_limits<std::size_t>::max)() &&
              allInvalid.worstAbs==0.0,
              "no valid frames cannot fabricate a finite worst-position receipt");
    }

    const auto goodPath = root / "good.rxl";
    CaptureWriter writer(goodPath, static_cast<std::uint32_t>(reference.size()), 1);
    Check(!std::filesystem::exists(goodPath), "unfinished capture is not published");
    Check(writer.Append(0, 4, reference), "capture append");
    Check(!std::filesystem::exists(goodPath), "appended frame is still private");
    Check(writer.Finish(), "capture finish");
    Check(std::filesystem::exists(goodPath), "finished capture published");
    CaptureReader reader(goodPath);
    Check(reader.Ready() && reader.Vocabulary() == reference.size() && reader.Positions() == 1,
          "capture reader geometry");
    LogitFrame frame;
    Check(reader.Next(frame) && frame.position == 0 && frame.inputToken == 4 &&
              frame.values == reference,
          "capture round trip");

    // Existing immutable reference evidence cannot be truncated or replaced,
    // even by a writer that happens to choose exactly the same final path.
    const auto goodBytes = std::filesystem::file_size(goodPath);
    {
        CaptureWriter collision(goodPath, static_cast<std::uint32_t>(reference.size()), 1);
        Check(!collision.Append(0, 4, reference) && !collision.Finish(),
              "existing capture cannot be replaced");
    }
    Check(std::filesystem::file_size(goodPath) == goodBytes,
          "existing capture survives attempted overwrite");
    CaptureReader retainedGood(goodPath);
    LogitFrame retainedGoodFrame;
    Check(retainedGood.Ready() && retainedGood.Next(retainedGoodFrame) &&
              retainedGoodFrame.values == reference,
          "existing capture stays readable and exact");

    {
        // B286 consolidation: CompareCaptures() rejects two readers of the
        // same file (fc87a4c4, independent-capture contract), so parity is
        // checked against an independently published capture of the same frames.
        const auto independentPath=root/"good-independent.rxl";
        CaptureWriter iw(independentPath,static_cast<uint32_t>(reference.size()),1);
        Check(iw.Append(0,4,reference)&&iw.Finish(),"independent capture fixture");
        CaptureReader a(goodPath),b(independentPath);
        const auto alias=CompareCaptures(a,a,exact);
        Check(!alias.valid&&!alias.passed&&a.FramesRead()==0,"aliased reader rejected before consuming");
        {
            CaptureReader samePathA(goodPath),samePathB(goodPath);
            const auto selfWitness=CompareCaptures(samePathA,samePathB,exact);
            Check(!selfWitness.valid&&!selfWitness.passed&&samePathA.FramesRead()==0&&
                      samePathB.FramesRead()==0,
                  "two readers of one capture are not independent witnesses");
        }
        const auto same=CompareCaptures(a,b,exact);
        Check(same.valid&&same.passed&&same.positions==1,"streaming capture parity");
        CaptureReader fresh(goodPath);
        const auto used=CompareCaptures(a,fresh,exact);
        Check(!used.valid&&!used.passed&&fresh.FramesRead()==0,"consumed reader rejected before consuming fresh input");
        const auto wrongPath=root/"wrong-token.rxl";
        CaptureWriter w(wrongPath,static_cast<uint32_t>(reference.size()),1);
        Check(w.Append(0,0,reference)&&w.Finish(),"wrong token fixture");
        CaptureReader c(goodPath),d(wrongPath);
        const auto wrong=CompareCaptures(c,d,exact);
        Check(!wrong.valid&&!wrong.passed&&wrong.firstFailure==0 &&
              wrong.firstFailureToken==(std::numeric_limits<std::size_t>::max)(),
              "mismatched streaming token has no fabricated logit index");
    }
    {
        const auto aPath=root/"seq-reference.rxl",bPath=root/"seq-candidate.rxl";
        CaptureWriter a(aPath,static_cast<uint32_t>(reference.size()),3);
        CaptureWriter b(bPath,static_cast<uint32_t>(reference.size()),3);
        auto divergent=reference;divergent[0]+=1.0f;
        Check(a.Append(0,1,reference)&&a.Append(1,2,reference)&&
              a.Append(2,3,reference)&&a.Finish(),"three-frame reference capture");
        Check(b.Append(0,1,reference)&&b.Append(1,2,divergent)&&
              b.Append(2,3,reference)&&b.Finish(),"three-frame candidate capture");
        CaptureReader src(aPath),dst(bPath);
        const auto compared=CompareCaptures(src,dst,exact);
        Check(compared.valid&&!compared.passed&&compared.positions==3&&
              compared.firstFailure==1,"streaming first divergent frame");
        Check(src.Complete()&&dst.Complete(),"streaming comparison consumes both captures");
    }
    const auto badPath = root / "truncated.rxl";
    {
        std::ifstream in(goodPath, std::ios::binary);
        std::ofstream out(badPath, std::ios::binary);
        out << in.rdbuf();
    }
    std::error_code resizeEc;
    const auto size = std::filesystem::file_size(badPath, resizeEc);
    Check(!resizeEc && size > 0, "truncated fixture size");
    if (!resizeEc) std::filesystem::resize_file(badPath, size - 1, resizeEc);
    CaptureReader truncated(badPath);
    Check(!truncated.Ready(), "truncated capture is rejected");

    {
        const auto widePath=root/"wide.rxl";
        std::vector<float> wide(32000);
        for(size_t i=0;i<wide.size();++i)wide[i]=static_cast<float>(static_cast<int>(i%251)-125)/16.0f;
        CaptureWriter w(widePath,static_cast<uint32_t>(wide.size()),2);
        auto invalid=wide;invalid[1024]=std::numeric_limits<float>::quiet_NaN();
        Check(!w.Append(0,0,invalid),"reject nonfinite before writing frame");
        Check(w.Append(0,0,wide)&&w.Append(1,31999,wide)&&w.Finish(),"large vocabulary multi-frame write");
        CaptureWriter rejected(widePath,0,1);
        Check(!rejected.Finish(),"invalid geometry does not open capture");
        CaptureReader rd(widePath);LogitFrame f;
        Check(rd.Ready()&&rd.Next(f)&&f.values==wide&&f.position==0,"large vocabulary frame zero exact");
        Check(rd.Next(f)&&f.values==wide&&f.position==1&&f.inputToken==31999,"large vocabulary tail exact");
        Check(rd.Complete()&&rd.FramesRead()==2,"complete capture records progress");
        Check(!rd.Next(f)&&f.values==wide&&f.position==1&&f.inputToken==31999,"EOF preserves prior frame");
        Check(rd.Complete(),"EOF does not invalidate completed capture");
        CaptureReader exhausted(widePath);LogitFrame kept;
        Check(exhausted.Next(kept)&&exhausted.Next(kept),"read both frames with reused scratch");
        Check(!exhausted.Next(kept)&&kept.values==wide&&kept.position==1,"reused scratch preserves output");
    }
    // Kicker B03: 15 incomplete-capture lifecycle and publication checks.
    const auto abandoned=root/"abandoned.rxl";
    {
        CaptureWriter w(abandoned,static_cast<uint32_t>(reference.size()),2);
        Check(!std::filesystem::exists(abandoned),"incomplete capture not published");
        Check(w.Append(0,0,reference),"incomplete first frame");
        Check(!std::filesystem::exists(abandoned),"incomplete first frame remains private");
    }
    Check(!std::filesystem::exists(abandoned),"incomplete capture deleted at scope exit");
    const auto partial=root/"partial.rxl";
    {
        CaptureWriter w(partial,static_cast<uint32_t>(reference.size()),2);
        Check(w.Append(0,0,reference),"partial first append");
        Check(!std::filesystem::exists(partial),"partial evidence is never visible");
        Check(!w.Finish(),"partial finish refused");
    }
    Check(!std::filesystem::exists(partial),"partial finish artifact removed");
    const auto invalidPath=root/"invalid-constructor.rxl";
    {
        CaptureWriter w(invalidPath,0,2);
        Check(!w.Finish(),"invalid constructor refuses finish");
    }
    Check(!std::filesystem::exists(invalidPath),"invalid constructor creates no file");
    const auto faulty=root/"nonfinite.rxl";
    {
        CaptureWriter w(faulty,static_cast<uint32_t>(reference.size()),1);
        auto bad=reference;bad[0]=std::numeric_limits<float>::quiet_NaN();
        Check(!w.Append(0,0,bad),"nonfinite frame rejected before writing");
    }
    Check(!std::filesystem::exists(faulty),"unfinalized nonfinite artifact removed");

    // Two active writers cannot both certify the same final filename.
    const auto competing=root/"competing.rxl";
    {
        CaptureWriter a(competing, static_cast<uint32_t>(reference.size()), 1);
        CaptureWriter b(competing, static_cast<uint32_t>(reference.size()), 1);
        Check(a.Append(0,0,reference)&&b.Append(0,0,reference),
              "competing writers can stage independently");
        Check(!std::filesystem::exists(competing),"concurrent staging is private");
        Check(a.Finish(),"first competing capture atomically publishes");
        Check(!b.Finish(),"second competing capture fails without replacement");
    }
    CaptureReader competingReader(competing); LogitFrame competingFrame;
    Check(competingReader.Ready() && competingReader.Next(competingFrame) &&
          competingFrame.values==reference,"winning capture remains exact");

    const auto retained=root/"retained.rxl";
    {
        CaptureWriter w(retained,static_cast<uint32_t>(reference.size()),1);
        Check(w.Append(0,0,reference)&&w.Finish(),"complete capture publishes");
    }
    Check(std::filesystem::exists(retained),"published capture survives destruction");
    CaptureReader retainedReader(retained);LogitFrame retainedFrame;
    Check(retainedReader.Ready(),"published capture readable");
    Check(retainedReader.Next(retainedFrame)&&retainedFrame.values==reference,
          "published capture byte-exact");
    std::filesystem::remove_all(root, ec);
    if (failures != 0) return 1;
    std::cout << "NATIVE_LOGIT_PARITY_TEST=PASS\n";
    return 0;
}
