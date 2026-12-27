#include "CompactPosting.h"

#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {
int failures = 0;

void check(bool condition, const char* expression, int line) {
    if (!condition) {
        std::cerr << "FAIL line " << line << ": " << expression << '\n';
        ++failures;
    }
}

#define CHECK(expression) check((expression), #expression, __LINE__)

void test_sorted_unique_postings() {
    CompactPostingIndex index;
    index.add_record(9, "alpha");
    index.add_record(2, "alpha");
    index.add_record(5, "alpha");
    index.add_record(2, "alpha");

    const std::vector<CompactPostingIndex::RecordID> expected{2, 5, 9};
    CHECK(index.query("alpha") == expected);
    CHECK(index.num_tokens() == 1);
    CHECK(index.num_postings() == 1);
}

void test_remove_and_supersede() {
    CompactPostingIndex index;
    index.add_record(10, "beta");
    index.add_record(20, "beta");
    index.remove_record(10, "beta");
    CHECK(index.query("beta") == std::vector<CompactPostingIndex::RecordID>{20});

    index.supersede_record(20, 30, "beta");
    CHECK(index.query("beta") == std::vector<CompactPostingIndex::RecordID>{30});

    index.remove_record(30, "beta");
    CHECK(index.query("beta").empty());
}

void test_persistence_round_trip() {
    CompactPostingIndex original;
    original.add_record(8, "gamma");
    original.add_record(3, "gamma");
    original.add_record(13, "delta");

    std::stringstream storage(std::ios::in | std::ios::out | std::ios::binary);
    original.save(storage);
    storage.seekg(0);

    CompactPostingIndex restored;
    restored.load(storage);
    CHECK(restored.query("gamma") == std::vector<CompactPostingIndex::RecordID>({3, 8}));
    CHECK(restored.query("delta") == std::vector<CompactPostingIndex::RecordID>{13});
    CHECK(restored.query("missing").empty());
}

void test_instance_isolation() {
    CompactPostingIndex first("first");
    CompactPostingIndex second("second");
    first.add_record(1, "shared-token");
    second.add_record(2, "shared-token");

    CHECK(first.query("shared-token") == std::vector<CompactPostingIndex::RecordID>{1});
    CHECK(second.query("shared-token") == std::vector<CompactPostingIndex::RecordID>{2});
}
} // namespace

int main() {
    std::cout << "=== REAP CompactPosting bounded smoke tests ===\n";
    test_sorted_unique_postings();
    test_remove_and_supersede();
    test_persistence_round_trip();
    test_instance_isolation();

    if (failures != 0) {
        std::cerr << "REAP_COMPACT_POSTING=FAIL failures=" << failures << '\n';
        return 1;
    }

    std::cout << "REAP_COMPACT_POSTING=PASS checks=11\n";
    return 0;
}
