// Architecture certification must be earned by independent forward and
// recurrent-state evidence; classification never trusts arbitrary substrings.
#include "deep2/ArchCertAuthority.hpp"
#include <cstdio>
#include <limits>
int main() {
    using namespace Deep2::ArchCert;
    int failures = 0;
    auto check = [&](bool v, const char* label) {
        if (!v) { ++failures; std::fprintf(stderr, "FAIL %s\n", label); }
    };
    check(Classify("LLAMA") == ArchClass::MHA, "recognized llama family");
    check(Classify("deepseek2") == ArchClass::MLA, "recognized MLA family");
    check(Classify("qwen3.5") == ArchClass::HYBRID, "hybrid model family");
    check(Classify("not-llama") == ArchClass::UNSUPPORTED,
          "suffix spoof is not a family");
    check(Classify("fake-deepseek") == ArchClass::UNSUPPORTED,
          "forged MLA prefix blocked");
    check(Classify("llama bad") == ArchClass::UNSUPPORTED,
          "invalid architecture key characters blocked");
    const float valid[2] = {0.25f, 0.75f};
    Reset();
    NoteAttentionComplete(valid, 2);
    check(!ProductSealPass(ArchClass::MHA),
          "attention alone cannot fabricate forward entry");
    NoteForwardEntered();
    check(!ProductSealPass(ArchClass::MHA),
          "past attention callback cannot be retroactively certified");
    NoteAttentionComplete(valid, 2);
    check(ProductSealPass(ArchClass::MHA),
          "forward first followed by finite attention earns MHA seal");
    check(!ProductSealPass(ArchClass::HYBRID),
          "hybrid needs independent recurrent-state evidence");
    NoteRecurrentStateComplete();
    check(ProductSealPass(ArchClass::HYBRID),
          "hybrid seal after recurrent-state completion");
    NoteFallback();
    check(!ProductSealPass(ArchClass::HYBRID),
          "fallback revokes hybrid seal");
    Reset();
    NoteForwardEntered();
    const float nonfinite[] = {std::numeric_limits<float>::quiet_NaN()};
    NoteAttentionComplete(nonfinite, 1);
    check(!ProductSealPass(ArchClass::GQA), "nonfinite output not certified");
    check(!ProductSealPass(ArchClass::UNSUPPORTED),
          "unsupported architecture never seals");
    check(!ProductSealPass(static_cast<ArchClass>(255)),
          "corrupted architecture class can never be certified");
    Reset();
    NoteRecurrentStateComplete();
    NoteForwardEntered();
    NoteAttentionComplete(valid, 2);
    check(!ProductSealPass(ArchClass::HYBRID),
          "pre-forward recurrent callback cannot be credited later");
    NoteRecurrentStateComplete();
    check(ProductSealPass(ArchClass::HYBRID),
          "post-forward recurrent callback earns hybrid witness");
    if (!failures) std::puts("ARCH_CERT_AUTHORITY_GATE=PASS");
    return failures ? 1 : 0;
}
