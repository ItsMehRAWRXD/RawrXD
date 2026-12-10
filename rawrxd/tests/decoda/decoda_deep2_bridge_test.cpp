#include "decoda/deep2_bridge.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <limits>
#include <vector>

#define CHECK(expr) do { \
    if (!(expr)) { \
        std::fprintf(stderr, "CHECK_FAIL=%s:%d:%s\n", __FILE__, __LINE__, #expr); \
        return 1; \
    } \
} while (0)

namespace {
struct ExactCtx {
    const float* W = nullptr;
    std::uint32_t rows = 0;
    std::uint32_t cols = 0;
    std::uint64_t calls = 0;
};

bool exactMatvec(void* opaque, const char*, const float* x, float* y,
                 std::uint32_t rows, std::uint32_t cols) {
    auto* c = static_cast<ExactCtx*>(opaque);
    if (!c || !c->W || rows != c->rows || cols != c->cols) return false;
    ++c->calls;
    for (std::uint32_t r = 0; r < rows; ++r) {
        double acc = 0.0;
        for (std::uint32_t k = 0; k < cols; ++k)
            acc += static_cast<double>(c->W[r * cols + k]) * x[k];
        y[r] = static_cast<float>(acc);
    }
    return true;
}
}

int main() {
    constexpr std::uint32_t R = 4, C = 8;
    std::vector<float> W(R * C), x(C), y(R), y_exact(R);
    for (std::uint32_t i = 0; i < R * C; ++i)
        W[i] = std::sin(static_cast<float>(i + 1) * 0.17f);
    for (std::uint32_t i = 0; i < C; ++i)
        x[i] = std::cos(static_cast<float>(i + 1) * 0.23f);

    decoda::BuildOptions opt;
    opt.residual_bits = 6;
    opt.outlier_sigma = 2.0f;
    opt.store_exact_f32 = true;

    decoda::TensorBank bank;
    CHECK(bank.encode("blk.0.attn_q.weight", W.data(), R, C, opt));
    const auto* t = bank.find("blk.0.attn_q.weight");
    CHECK(t && t->valid());

    // Model-level .decoda archive round-trip keeps names and tensor authority.
    const char* archive_path = "decoda_bank_test.decoda";
    std::string archive_error;
    CHECK(bank.saveArchive(archive_path, &archive_error));
    decoda::TensorBank loaded_bank;
    CHECK(loaded_bank.loadArchive(archive_path, &archive_error));
    CHECK(loaded_bank.size() == 1);
    CHECK(loaded_bank.names().size() == 1);
    CHECK(loaded_bank.names()[0] == "blk.0.attn_q.weight");
    CHECK(loaded_bank.find("blk.0.attn_q.weight") != nullptr);

    ExactCtx exact{W.data(), R, C, 0};
    decoda::PrecisionSession session;
    decoda::RuntimePolicy policy;
    policy.requested_quality = 0.0;
    policy.require_certified = true;
    policy.label = "DECODA-TEST";
    session.begin(t->residualBits(), true, true, policy);

    // Approximate matvec is real and carries a real one-layer bound.
    auto mr = decoda::executeMatvec(loaded_bank, session.state(),
        "blk.0.attn_q.weight", x.data(), y.data(), R, C, exactMatvec, &exact);
    CHECK(mr.ok && mr.used_decoda && !mr.used_exact && mr.bound_complete);
    CHECK(mr.output_error_bound >= 0.0);
    CHECK(exact.calls == 0);

    // A complete small bound can certify an easy logit decision early.
    const float easy_logits[3] = {5.0f, 0.0f, -1.0f};
    auto action = session.observeCertifiedLogits(easy_logits, 3, 0.1, true);
    CHECK(action == decoda::RuntimeAction::Commit);
    CHECK(session.committed());
    CHECK(session.receipt().certified_commits == 1);

    // Incomplete transformer bounds must fail closed all the way to exact.
    decoda::PrecisionSession closed;
    policy.requested_quality = 0.0;
    closed.begin(t->residualBits(), true, true, policy);
    const float close_logits[3] = {1.0f, 0.99f, -2.0f};
    for (;;) {
        action = closed.observeCertifiedLogits(close_logits, 3,
                                               std::numeric_limits<double>::infinity(),
                                               false);
        if (action == decoda::RuntimeAction::ExactRequired) break;
        CHECK(action == decoda::RuntimeAction::Refine);
    }
    CHECK(closed.state().exact);
    CHECK(!closed.committed());

    // Exact state delegates to existing Deep2/source authority; only the later
    // exact-logit observation commits the token.
    mr = decoda::executeMatvec(bank, closed.state(),
        "blk.0.attn_q.weight", x.data(), y_exact.data(), R, C, exactMatvec, &exact);
    CHECK(mr.ok && mr.used_exact && !mr.used_decoda && mr.output_error_bound == 0.0);
    CHECK(exact.calls == 1);
    action = closed.observeExactLogits(close_logits, 3);
    CHECK(action == decoda::RuntimeAction::Commit);
    CHECK(closed.receipt().exact_commits == 1);
    CHECK(closed.receipt().used_exact);

    // A tensor absent from Decoda also fails safely to the original operator.
    decoda::FidelityState approx;
    mr = decoda::executeMatvec(bank, approx, "missing.weight",
        x.data(), y_exact.data(), R, C, exactMatvec, &exact);
    CHECK(mr.ok && mr.used_exact && exact.calls == 2);

    // Archive-wide fingerprint covers names and embedded tensor bytes.
    {
        std::FILE* fp = std::fopen(archive_path, "r+b");
        CHECK(fp != nullptr);
        CHECK(std::fseek(fp, -1, SEEK_END) == 0);
        const int ch = std::fgetc(fp);
        CHECK(ch != EOF);
        CHECK(std::fseek(fp, -1, SEEK_END) == 0);
        CHECK(std::fputc(ch ^ 0x01, fp) != EOF);
        std::fclose(fp);
        decoda::TensorBank corrupt;
        CHECK(!corrupt.loadArchive(archive_path, &archive_error));
    }
    std::remove(archive_path);

    std::puts("DECODA_DEEP2_BRIDGE_TEST=PASS");
    return 0;
}
