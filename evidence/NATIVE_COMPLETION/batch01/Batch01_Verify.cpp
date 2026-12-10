#include "ReapCheckedRange.hpp"
#include "ReapScratchOwnership.hpp"
#include "ReapProviderTraversal.hpp"
#include "ReapQuantChunkPlanner.hpp"
#include "ReapNativePositionalRead.hpp"
#include "ReapExactRedundancy.hpp"
#include "ReapStorageAccounting.hpp"
#include "ReapExactComparison.hpp"
#include "ReapTransactionalOutput.hpp"
#include "ReapProductionAcceptance.hpp"

#include <iostream>
#include <vector>
#include <span>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <stop_token>

using namespace rawrxd::reap::native;

static unsigned passed = 0;
static unsigned failed = 0;
static void check(bool c, const char* n) {
    if (c) { ++passed; std::cout << "PASS " << n << '\n'; }
    else   { ++failed; std::cout << "FAIL " << n << '\n'; }
}

int main() {
    // N001
    check(validRange(10, 5, 20) && !validRange(10, 11, 20), "N001_RANGE");
    uint64_t r = 0;
    check(checkedAdd(UINT64_MAX - 1, 2, r) == false && checkedMultiply(0, 5, r) && r == 0, "N001_OVERFLOW");
    check(validAlignment(64, 32, 32) && !validAlignment(1, 32, 32), "N001_ALIGN");

    // N002
    ScratchBudget budget(1024);
    {
        ScratchLease a(budget, 512);
        ScratchLease b(std::move(a));
        check(!a && b && budget.used() == 512, "N002_MOVE");
        check(!ScratchLease(budget, 600), "N002_EXCEED");
    }
    check(budget.used() == 0, "N002_RELEASE");

    // N003
    std::vector<std::byte> src(64);
    for (size_t i = 0; i < src.size(); ++i) src[i] = std::byte(i + 1);
    auto read = [&](uint64_t off, std::span<std::byte> dst) {
        if (off > src.size() || dst.size() > src.size() - off) return false;
        std::copy_n(src.begin() + off, dst.size(), dst.begin());
        return true;
    };
    uint64_t seen = 0;
    std::stop_source none;
    auto r3 = traverseProvider(64, 16, 32, budget, none.get_token(), read,
        [&](uint64_t, std::span<const std::byte> v) { seen += v.size(); return true; });
    check(r3.status == TraverseStatus::Complete && seen == 64 && r3.chunks == 2, "N003_TRAVERSE");
    std::stop_source src2; src2.request_stop();
    check(traverseProvider(64, 16, 32, budget, src2.get_token(), read,
        [&](uint64_t, std::span<const std::byte>) { return true; }).status == TraverseStatus::Cancelled, "N003_CANCEL");
    ScratchBudget tiny(16);
    check(traverseProvider(64, 16, 32, tiny, none.get_token(), read,
        [&](uint64_t, std::span<const std::byte>) { return true; }).status == TraverseStatus::BudgetExceeded, "N003_BUDGET");

    // N004
    auto c = planChunk(64, 16, 16, 32);
    check(c && c->offset == 16 && c->bytes == 32 && c->firstBlock == 1 && c->blockCount == 2, "N004_CHUNK");
    check(!planChunk(64, 15, 16, 32), "N004_MISALIGNED");

    // N005 real overlapped positional read
    auto tmp = std::filesystem::temp_directory_path() /
        ("rawrxd_n005_" + std::to_string(GetCurrentProcessId()) + ".bin");
    {
        std::ofstream w(tmp, std::ios::binary);
        w.write(reinterpret_cast<const char*>(src.data()), src.size());
    }
    HANDLE f = CreateFileW(tmp.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    std::vector<std::byte> got(16);
    bool ok5 = f != INVALID_HANDLE_VALUE &&
        readExactAt(f, src.size(), 16, got) &&
        std::equal(got.begin(), got.end(), src.begin() + 16);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    std::error_code ec; std::filesystem::remove(tmp, ec);
    check(ok5, "N005_POSITIONAL_READ");

    // N006
    std::vector<std::byte> zeros(64, std::byte{0});
    check(detectRedundancy(zeros).representation == ExactRepresentation::Zero, "N006_ZERO");
    std::vector<std::byte> rep(64);
    for (size_t i = 0; i < rep.size(); ++i) rep[i] = std::byte(i % 4);
    auto rr = detectRedundancy(rep);
    check(rr.representation == ExactRepresentation::RepeatedPattern && rr.patternBytes == 4, "N006_REPEAT");
    check(detectRedundancy(src).representation == ExactRepresentation::Raw, "N006_RAW");

    // N007
    StorageAccounting acct;
    acct.originalBytes = 1000;
    acct.payloadBytes = 400;
    acct.metadataBytes = 50;
    uint64_t total = 0;
    check(acct.total(total) && total == 450 && acct.physicallyReduced(), "N007_ACCOUNTING");

    // N008
    std::vector<std::byte> a = src, b = src;
    check(compareExact(a, b).exact(), "N008_EXACT");
    b[0] ^= std::byte{1};
    auto cmp = compareExact(a, b, 100);
    check(cmp.valid && cmp.mismatches == 1 && cmp.firstMismatch == 100 && !cmp.exact(), "N008_MISMATCH");

    // N009 transactional publish
    auto stage = std::filesystem::temp_directory_path() /
        ("rawrxd_n009_stage_" + std::to_string(GetCurrentProcessId()) + ".tmp");
    auto dest = std::filesystem::temp_directory_path() /
        ("rawrxd_n009_dest_" + std::to_string(GetCurrentProcessId()) + ".out");
    std::filesystem::remove(stage, ec); std::filesystem::remove(dest, ec);
    TransactionalOutput out(stage, dest);
    bool ok9 = out.create();
    { std::ofstream w(stage, std::ios::binary); w.put('x'); }
    ok9 = ok9 && out.publish() && std::filesystem::exists(dest) && !std::filesystem::exists(stage);
    std::filesystem::remove(dest, ec);
    check(ok9, "N009_TRANSACTIONAL");

    // N010 acceptance
    ExactTransformEvidence e;
    e.sourceTensors = 340; e.transformedTensors = 340; e.verifiedTensors = 340;
    e.sourceBytes = 1000; e.verifiedBytes = 1000; e.physicalOutputBytes = 400;
    e.peakScratchBytes = 100; e.scratchBudgetBytes = 256;
    e.uniqueTensorCoverage = e.providerPathReached = e.canonicalWriterReached = true;
    e.independentReaderReached = e.sourceIdentityVerified = e.outputIdentityVerified = e.publicationComplete = true;
    check(certifyExactTransform(e), "N010_ACCEPT");
    e.mappedPayloadBytes = 1;
    check(!certifyExactTransform(e), "N010_REJECT_MAPPED");

    std::cout << "TESTS_PASSED=" << passed << '\n'
              << "TESTS_FAILED=" << failed << '\n'
              << "BATCH01=" << (failed ? "FAIL" : "PASS") << '\n';
    return failed ? 1 : 0;
}