#include "deep2/Deep2TokenizerAuditContract.hpp"
#include <cstdio>
#include <vector>

struct Fixture {
    std::vector<int> ids;
    std::string decoded;
    std::vector<int> tokenize(const std::string&) const { return ids; }
    std::string detokenize(const std::vector<int>&) const { return decoded; }
};
int main() {
    int failures = 0;
    auto check = [&](bool ok, const char* name) {
        if (!ok) { std::fprintf(stderr, "FAIL %s\n", name); ++failures; }
    };
    Fixture f{{1, 2}, "abcdefghijk"};
    auto a = Deep2::AuditTokenizerExact(f, "abcdefghijk");
    check(a.encodeOk && a.decodeOk && a.roundTripOk && a.nTokens == 2, "exact match");
    check(!Deep2::AuditTokenizerExact(f, "abcdefghXYZ").roundTripOk, "prefix only");
    check(!Deep2::AuditTokenizerExact(f, "different").roundTripOk, "nonempty mismatch");
    check(!Deep2::AuditTokenizerExact(f, "").roundTripOk, "empty input");
    f.ids.clear();
    check(!Deep2::AuditTokenizerExact(f, f.decoded).roundTripOk, "no encoded tokens");
    f.ids = {1};
    f.decoded.clear();
    check(!Deep2::AuditTokenizerExact(f, "abc").roundTripOk, "no decoded bytes");
    f.decoded = std::string("a\0b", 3);
    check(Deep2::AuditTokenizerExact(f, f.decoded).roundTripOk, "embedded NUL exact");
    check(!Deep2::AuditTokenizerExact(f, "a").roundTripOk, "embedded NUL mismatch");
    f.decoded = "\xe2\x82\xac";
    check(Deep2::AuditTokenizerExact(f, f.decoded).roundTripOk, "UTF-8 exact");
    std::printf("TOKENIZER_AUDIT_FAILURES=%d\n", failures);
    return failures ? 1 : 0;
}
