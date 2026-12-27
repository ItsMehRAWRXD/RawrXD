#include "CompactPosting.h"
#include <cassert>
#include <cstdint>
#include <iostream>
#include <numeric>
#include <sstream>
#include <vector>

using Id = CompactPostingIndex::RecordID;

static int failures = 0;

#define CHECK(cond) do { if (!(cond)) { std::cerr << "FAIL: " << #cond << " at line " << __LINE__ << "\n"; ++failures; } } while (0)

std::string rand_token(size_t len = 6) {
    static const std::string alphabet = "abcdefghijklmnopqrstuvwxyz";
    std::string s;
    s.reserve(len);
    for (size_t i = 0; i < len; ++i)
        s.push_back(alphabet[static_cast<size_t>(rand()) % alphabet.size()]);
    return s;
}

void test_memory_baseline() {
    CompactPostingIndex idx;
    const size_t records = 2000000;
    const size_t perRec  = 10;
    // Realistic shared vocabulary: tokens are reused across many records,
    // as they would be in a real knowledge index (e.g. "architecture",
    // "memory", "security", ...). This is what makes compact numeric postings
    // win: one dictionary entry per distinct token amortized across all
    // postings that reference it.
    std::vector<std::string> vocab;
    vocab.reserve(10000);
    for (size_t i = 0; i < 10000; ++i)
        vocab.push_back("tok_" + std::to_string(i));
    srand(42);
    for (size_t i = 0; i < records; ++i) {
        Id rid = i + 1;
        for (size_t j = 0; j < perRec; ++j)
            idx.add_record(rid, vocab[static_cast<size_t>(rand()) % vocab.size()]);
    }
    size_t mem = idx.memory_bytes();
    std::cout << "MemoryBaseline: approx bytes = " << mem << " (records=" << records << ", perRec=" << perRec << ", vocab=10000)\n";
    CHECK(mem > 0);
    // With shared tokens: token dictionary (~10K entries) amortized over
    // 20M postings. 2M x 10 x 8 bytes = 160 MiB raw payload; expected
    // footprint well under 2 GiB, typically ~200–400 MiB.
    CHECK(mem < size_t(1) << 31);  // must be under 2 GiB
    CHECK(mem > 150'000'000);     // raw posting payload alone is 160 MiB
}

void test_deterministic_ranking() {
    CompactPostingIndex idx;
    Id r1=1,r2=2,r3=3,r4=4,r5=5;
    std::string tok = "alpha";
    idx.add_record(r1, tok);
    idx.add_record(r2, tok);
    idx.add_record(r3, tok);
    idx.add_record(r4, tok);
    idx.add_record(r5, tok);

    const auto& v = idx.query(tok);
    CHECK(v.size() == 5);
    CHECK(v[0] == r1);
    CHECK(v[1] == r2);
    CHECK(v[2] == r3);
    CHECK(v[3] == r4);
    CHECK(v[4] == r5);
}

void test_scope_isolation() {
    CompactPostingIndex idxA("scopeA");
    CompactPostingIndex idxB("scopeB");
    Id a=10,b=20;
    std::string t="beta";
    idxA.add_record(a, t);
    idxB.add_record(b, t);
    CHECK(idxA.query(t).size() == 1);
    CHECK(idxA.query(t)[0] == a);
    CHECK(idxB.query(t).size() == 1);
    CHECK(idxB.query(t)[0] == b);
}

void test_supersede() {
    CompactPostingIndex idx("supersede");
    Id old=30,newRec=31;
    std::string t="gamma";
    idx.add_record(old, t);
    idx.supersede_record(old, newRec, t);
    auto v = idx.query(t);
    CHECK(v.size() == 1);
    CHECK(v[0] == newRec);
}

void test_persistence() {
    CompactPostingIndex idx;
    Id r=42; std::string t="persist";
    idx.add_record(r, t);
    std::stringstream ss;
    idx.save(ss);

    CompactPostingIndex idx2;
    idx2.load(ss);
    auto v = idx2.query(t);
    CHECK(v.size() == 1);
    CHECK(v[0] == r);
}

void test_scale_full_regression() {
    CompactPostingIndex idx;
    const size_t records = 2000000;
    const size_t perRec  = 10;
    srand(123);
    for (size_t i = 0; i < records; ++i) {
        Id rid = i + 1;
        for (size_t j = 0; j < perRec; ++j)
            idx.add_record(rid, rand_token());
    }
    std::string sample = rand_token();
    idx.add_record(records+1, sample);
    auto v = idx.query(sample);
    CHECK(v.size() > 0);
}

void test_topk_deterministic() {
    CompactPostingIndex idx;
    for (Id r=1; r<=20; ++r)
        idx.add_record(r, "same");
    std::vector<Id> expected(20);
    std::iota(expected.begin(), expected.end(), 1);
    for (size_t k : {1,5,10,20}) {
        auto v = idx.query("same");
        CHECK(v.size() >= k);
        for (size_t i = 0; i < k; ++i)
            CHECK(v[i] == expected[i]);
    }
}

void test_remove_record() {
    CompactPostingIndex idx;
    Id r1=100,r2=200,r3=300;
    std::string t="delta";
    idx.add_record(r1, t);
    idx.add_record(r2, t);
    idx.add_record(r3, t);
    idx.remove_record(r2, t);
    auto v = idx.query(t);
    CHECK(v.size() == 2);
    CHECK(v[0] == r1);
    CHECK(v[1] == r3);
}

void test_unknown_token() {
    CompactPostingIndex idx;
    auto v = idx.query("nonexistent");
    CHECK(v.empty());
}

int main() {
    test_memory_baseline();
    test_deterministic_ranking();
    test_scope_isolation();
    test_supersede();
    test_persistence();
    test_scale_full_regression();
    test_topk_deterministic();
    test_remove_record();
    test_unknown_token();

    if (failures == 0) {
        std::cout << "ALL CompactPostingIndex TESTS PASSED\n";
        return 0;
    } else {
        std::cerr << failures << " TEST(S) FAILED\n";
        return 1;
    }
}
