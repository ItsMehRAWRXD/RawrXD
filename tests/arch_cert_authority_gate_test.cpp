#include "deep2/ArchCertAuthority.hpp"
#include <cmath>
#include <cstdio>
#include <limits>

static bool expect(bool ok, const char* name) {
    if (!ok) std::fprintf(stderr, "FAIL %s\n", name);
    return ok;
}
int main() {
    using namespace Deep2::ArchCert;
    bool ok = true;
    ok &= expect(Classify("LLAMA") == ArchClass::MHA, "recognized model family");
    ok &= expect(Classify("qwen3.5") == ArchClass::HYBRID,
                 "recurrent Qwen 3.5 recognized as hybrid");
    ok &= expect(Classify("deepseek2") == ArchClass::MLA,
                 "MLA family recognized");
    ok &= expect(Classify("gqa") == ArchClass::GQA, "GQA class recognized");
    ok &= expect(Classify("not-llama") == ArchClass::UNSUPPORTED,
                 "nested known-family string is not a family");
    ok &= expect(Classify("fake-deepseek") == ArchClass::UNSUPPORTED,
                 "forged MLA architecture is unsupported");
    ok &= expect(Classify("llama evil") == ArchClass::UNSUPPORTED,
                 "invalid architecture characters rejected");
    const float data[] = {1.0f, 2.0f};
    Reset();
    NoteAttentionComplete(data, 2);
    ok &= expect(!ProductSealPass(ArchClass::MHA),
                 "attention-only evidence cannot invent forward entry");
    NoteForwardEntered();
    ok &= expect(ProductSealPass(ArchClass::MHA),
                 "independent forward and finite attention earn MHA seal");
    ok &= expect(!ProductSealPass(ArchClass::HYBRID),
                 "hybrid requires additional recurrent-state completion");
    NoteRecurrentStateComplete();
    ok &= expect(ProductSealPass(ArchClass::HYBRID),
                 "hybrid with attention+recurrent witnesses can seal");
    NoteUnsafe();
    ok &= expect(!ProductSealPass(ArchClass::HYBRID),
                 "unsafe use revokes hybrid certification");
    Reset();
    NoteForwardEntered();
    const float nan[] = {std::numeric_limits<float>::quiet_NaN()};
    NoteAttentionComplete(nan, 1);
    ok &= expect(!ProductSealPass(ArchClass::GQA),
                 "nonfinite attention never certifies");
    ok &= expect(!ProductSealPass(ArchClass::UNSUPPORTED),
                 "unknown architecture never inherits any seal");
    if (ok) std::puts("ARCH_CERT_AUTHORITY_GATE=PASS");
    return ok ? 0 : 1;
}
