#include "deep2/ReapSelfCompletionBatch04.hpp"
#include "deep2/ReapSelfCompletionBatch05.hpp"
#include "deep2/ReapSelfCompletionBatch06.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <stop_token>
#include <vector>

namespace C = Deep2::ReapSelf::Completion;
namespace {
unsigned failures = 0;
void check(const char* name, bool ok) {
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", name); ++failures; }
}
}

int main() {
    // 01-04: canonical tensor geometry and catalog identity.
    check("01_checked_extent_accepts_exact_end", C::within(8, 8, 16));
    check("02_checked_extent_rejects_overflow", !C::within(UINT64_MAX - 3, 8, UINT64_MAX));
    std::array<C::TensorView, 2> catalog{{
        {"a", 4, {4, 4}, 0, 16}, {"b", 4, {2, 4}, 16, 8}
    }};
    auto packed = [](uint32_t type, const std::vector<uint64_t>& shape, uint64_t& bytes) {
        if (type != 4 || shape.empty()) return false;
        bytes = 1;
        for (auto d : shape) { if (!d || d > UINT64_MAX / bytes) return false; bytes *= d; }
        return true;
    };
    check("03_catalog_validates_packed_geometry", C::validateCatalog(catalog, 24, packed));
    auto duplicate = catalog; duplicate[1].name = "a";
    check("04_catalog_rejects_duplicate_names", !C::validateCatalog(duplicate, 24, packed));

    // 05-07: block coverage, order-independent identity and exact metadata.
    std::array<C::BlockView, 2> blocks{{{100, 4, 0, 4}, {104, 6, 4, 6}}};
    check("05_block_directory_requires_exact_coverage", C::validateBlocks(blocks, 100, 10, 10));
    auto gap = blocks; gap[1].logicalOffset = 105;
    check("06_block_directory_rejects_gaps", !C::validateBlocks(gap, 100, 10, 10));
    std::array<C::TensorView, 2> reordered{{catalog[1], catalog[0]}};
    std::array<std::byte, 3> metadata{{std::byte{1}, std::byte{2}, std::byte{3}}};
    check("07_catalog_and_metadata_are_order_independent_and_exact",
          C::sameCatalog(catalog, reordered) && C::sameMetadata(metadata, metadata));

    // 08-11: independent entropy oracle, boundary trace and bounded batching.
    C::Frequencies frequencies{}; frequencies[2] = 3; frequencies[7] = 2;
    check("08_frequency_total_is_wide_and_exact", C::frequencyTotal(frequencies) == 5);
    check("09_reference_symbol_maps_cumulative_boundaries",
          C::referenceSymbol(frequencies, 0) == 2 &&
          C::referenceSymbol(frequencies, 2) == 2 &&
          C::referenceSymbol(frequencies, 3) == 7 &&
          !C::referenceSymbol(frequencies, 5));
    check("10_lookup_oracle_checks_every_symbol_boundary",
          C::verifyLookup(frequencies, [&](uint64_t v) { return C::referenceSymbol(frequencies, v); }));
    std::array<C::EntropyStep, 2> trace{{{0,1,2,3,4,5,0,2,3}, {1,2,3,4,5,5,3,7,2}}};
    auto changed = trace; changed[1].symbol = 8;
    check("11_trace_reports_first_divergent_phase",
          C::firstTraceMismatch(trace, changed) == 1);

    // 12-13: bounded decode planning and byte-exact differential comparison.
    std::array<C::EntropyRecord, 3> records{{{1, 4, 4, true}, {2, 2, 3, false}, {3, 8, 8, true}}};
    check("12_batch_prefix_accounts_encoded_and_decoded_bytes",
          C::batchPrefix(records, 13, 3) == 2);
    std::array<std::byte, 4> exact{{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}}};
    auto diff = C::entropyDifference(exact, exact);
    auto altered = exact; altered[2] = std::byte{9};
    auto mismatch = C::entropyDifference(exact, altered);
    check("13_entropy_diff_is_exact_and_localizes_first_mismatch",
          diff.valid && diff.mismatches == 0 && mismatch.valid &&
          mismatch.mismatches == 1 && mismatch.first == 2);

    // 14: actual producer/consumer timeline ownership gates reclamation.
    C::LeaseLedger ledger;
    C::LeaseKey key{1, 2, 3, 4};
    C::Timeline producer{1, 2, 10, 5}, completed{1, 2, 10, 5};
    C::Timeline consumer{1, 2, 10, 6};
    check("14_lease_reclaim_waits_for_producer_and_consumer",
          ledger.acquire(key, producer) &&
          !ledger.reclaim(key) &&
          ledger.producerComplete(key, completed) &&
          ledger.consumerSubmit(key, 1, consumer, completed) &&
          ledger.release(key) &&
          !ledger.reclaim(key) &&
          ledger.consumerComplete(key, 1, consumer) &&
          ledger.reclaim(key) && ledger.outstanding() == 0);

    // 15: device budget, placement and zero-copy evidence require real parity.
    C::DeviceBudget budget(64);
    C::Slice slice{key, 64, 8, 16};
    C::ZeroCopyEvidence evidence{slice, slice, 0, 0, 0, true, true, true, true, false};
    check("15_budget_slice_and_zero_copy_contract",
          C::validSlice(slice) && budget.reserve(key, 16) &&
          budget.peak() == 16 && budget.release(key) &&
          C::zeroCopyAccepted(evidence));

    if (failures) {
        std::fprintf(stderr, "REAPSELF_COMPLETION_CONTRACTS_FAIL=%u\n", failures);
        return 1;
    }
    std::puts("REAPSELF_COMPLETION_CONTRACTS_PASS=15");
    return 0;
}
