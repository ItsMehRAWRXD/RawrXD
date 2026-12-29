// Standalone source contract: never certify an approximate tokenizer round trip.
#include "deep2/Deep2TokenizerRoundTrip.hpp"
#include <cstdio>
#include <string>
int main() {
    int failures = 0;
    auto check = [&](bool ok, const char* label) {
        if (!ok) { std::fprintf(stderr, "FAIL %s\n", label); ++failures; }
    };
    using Deep2::ExactTokenizerRoundTrip;
    check(ExactTokenizerRoundTrip("abcdefghZ", "abcdefghZ", 4), "complete roundtrip");
    check(!ExactTokenizerRoundTrip("abcdefghZ", "abcdefghQ", 4),
          "matching eight-char prefix cannot pass");
    check(!ExactTokenizerRoundTrip("test", "test trailing", 2), "suffix mismatch");
    check(!ExactTokenizerRoundTrip("test", "test", 0), "missing tokenization");
    check(!ExactTokenizerRoundTrip("", "", 1), "empty input never certifies");
    check(!ExactTokenizerRoundTrip("x", "", 1), "empty decoder");
    check(ExactTokenizerRoundTrip(std::string("a\0b",3), std::string("a\0b",3), 3),
          "embedded NUL exactness");
    std::printf("TOKENIZER_ROUNDTRIP_REGRESSION_FAIL=%d\n", failures);
    return failures ? 1 : 0;
}
