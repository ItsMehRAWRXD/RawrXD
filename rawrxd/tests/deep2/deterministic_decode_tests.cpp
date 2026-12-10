#include "deterministic_decode.hpp"
#include "deterministic_pipeline.hpp"
#include "decode_workspace.hpp"

#include <cmath>
#include <cstring>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

using namespace deep2;

namespace {

struct GateState {
    int total = 0;
    int failed = 0;
    const char* suite = "UNSET";
};

GateState g_gate;

void begin_suite(const char* name) {
    g_gate.suite = name;
    std::cout << "SUITE_BEGIN=" << name << "\n";
}

void end_suite(int failed_before) {
    const int suite_failed = g_gate.failed - failed_before;
    std::cout << "SUITE_RESULT=" << g_gate.suite
              << " " << (suite_failed == 0 ? "PASS" : "FAIL")
              << " FAILURES=" << suite_failed << "\n";
}

#define DEEP2_CHECK(expr)                                                      \
    do {                                                                       \
        ++g_gate.total;                                                        \
        if (!(expr)) {                                                         \
            ++g_gate.failed;                                                   \
            std::cerr << "CHECK_FAIL suite=" << g_gate.suite                  \
                      << " line=" << __LINE__                                  \
                      << " expr=" << #expr << "\n";                            \
        }                                                                      \
    } while (0)

template <class Fn>
void run_suite(const char* name, Fn&& fn) {
    begin_suite(name);
    const int failed_before = g_gate.failed;
    fn();
    end_suite(failed_before);
}

struct CounterState final : DecodeState {
    int value = 0;

    std::unique_ptr<DecodeState> clone() const override {
        return std::make_unique<CounterState>(*this);
    }

    void assign_from(const DecodeState& other) override {
        value = static_cast<const CounterState&>(other).value;
    }
};

void test_gemv() {
    const float wdata[] = {1,2,3, 4,5,6};
    const float x[] = {1,1,1};
    float y[] = {0,0};

    MatrixView w{wdata, 2, 3, 3};
    gemv_row_invariant(w, x, {y,2});

    DEEP2_CHECK(y[0] == 6.0f);
    DEEP2_CHECK(y[1] == 15.0f);
}

void test_static_parallel_matches_serial() {
    constexpr std::size_t rows = 257;
    constexpr std::size_t cols = 129;

    std::vector<float> w(rows * cols);
    std::vector<float> x(cols);
    std::vector<float> serial(rows), parallel(rows);

    for (std::size_t i=0;i<w.size();++i)
        w[i] = static_cast<float>((int(i % 23) - 11) * 0.03125);
    for (std::size_t i=0;i<x.size();++i)
        x[i] = static_cast<float>((int(i % 17) - 8) * 0.0625);

    MatrixView mv{w.data(), rows, cols, cols};

    gemv_row_invariant(mv, x.data(), {serial.data(), rows});

    StaticRowExecutor exec(7);
    exec.gemv(mv, x.data(), {parallel.data(), rows});

    DEEP2_CHECK(std::memcmp(serial.data(), parallel.data(),
                            rows * sizeof(float)) == 0);
}

void test_rank_order() {
    const float a[] = {1.0f, 1.0e20f, 3.0f};
    const float b[] = {2.0f,-1.0e20f, 4.0f};
    const float c[] = {3.0f, 7.0f, 5.0f};
    float out[3]{};

    reduce_rank_order({a,b,c}, 3, out);

    DEEP2_CHECK(out[0] == 6.0f);
    DEEP2_CHECK(out[2] == 12.0f);
}

void test_argmax() {
    float v[] = {4,9,9,8};
    DEEP2_CHECK(argmax_stable(v,4) == 1);

    float n[] = {
        std::numeric_limits<float>::quiet_NaN(),
        1.0f
    };
    DEEP2_CHECK(argmax_stable(n,2) == 1);

    float all_nan[] = {
        std::numeric_limits<float>::quiet_NaN(),
        std::numeric_limits<float>::quiet_NaN()
    };
    DEEP2_CHECK(argmax_stable(all_nan, 2) == -1);
}

void test_schedule_signature() {
    int x = 0;
    DecodeSchedule s;
    s.add(0x10, [&]{ x += 1; });
    s.add(0x20, [&]{ x *= 4; });

    const auto sig = s.signature();
    DEEP2_CHECK(sig != 0);
    DEEP2_CHECK(s.validate(sig));

    s.replay();
    DEEP2_CHECK(x == 4);

    DecodeSchedule changed;
    changed.add(0x20, []{});
    changed.add(0x10, []{});
    DEEP2_CHECK(changed.signature() != sig);
}

void test_speculative_exactness() {
    CounterState state;

    DraftProposal draft =
        [](const DecodeState&, Token, std::size_t maxn) {
            std::vector<Token> p{1,2,99,4};
            if (p.size() > maxn) p.resize(maxn);
            return p;
        };

    VerifyStep verify =
        [](DecodeState& s, Token) {
            auto& c = static_cast<CounterState&>(s);
            ++c.value;
            return static_cast<Token>(c.value);
        };

    auto r = speculative_verify(state, 0, 4, draft, verify);
    DEEP2_CHECK(r.proposed == 4);
    DEEP2_CHECK(r.accepted == 2);
    DEEP2_CHECK(r.mismatch);
    DEEP2_CHECK((r.emitted == std::vector<Token>{1,2,3}));
    DEEP2_CHECK(state.value == 3);
}

void test_speculative_full_accept() {
    CounterState state;

    DraftProposal draft =
        [](const DecodeState&, Token, std::size_t maxn) {
            std::vector<Token> p;
            for (std::size_t i=0;i<maxn;++i)
                p.push_back(static_cast<Token>(i+1));
            return p;
        };

    VerifyStep verify =
        [](DecodeState& s, Token) {
            auto& c = static_cast<CounterState&>(s);
            ++c.value;
            return static_cast<Token>(c.value);
        };

    auto r = speculative_verify(state, 0, 4, draft, verify);
    DEEP2_CHECK(r.proposed == 4);
    DEEP2_CHECK(r.accepted == 4);
    DEEP2_CHECK(!r.mismatch);
    DEEP2_CHECK((r.emitted == std::vector<Token>{1,2,3,4}));
    DEEP2_CHECK(state.value == 4);
}

void test_workspace() {
    DecodeWorkspace ws;
    ws.reserve_f32(4096);
    auto cap = ws.capacity();
    auto* p = ws.resize_f32(1024);

    DEEP2_CHECK(p != nullptr);
    DEEP2_CHECK(ws.size() == 1024);

    ws.clear_keep_capacity();
    DEEP2_CHECK(ws.size() == 0);
    DEEP2_CHECK(ws.capacity() == cap);
}

void test_pipeline() {
    ScalarDeterministicBackend backend;
    DeterministicPipeline pipe(backend);

    const float wdata[] = {1,0, 0,1};
    const float x[] = {3,7};
    float y[2]{};

    pipe.project({wdata,2,2,2}, x, y, 2);
    DEEP2_CHECK(y[0] == 3);
    DEEP2_CHECK(y[1] == 7);

    float logits[] = {1,5,5,2};
    DEEP2_CHECK(pipe.select_token(logits,4) == 1);
}

void test_hash_stability() {
    float a[] = {1,2,3,4};
    float b[] = {1,2,3,4};

    DEEP2_CHECK(hash_f32(a,4) == hash_f32(b,4));

    b[2] = 9;
    DEEP2_CHECK(hash_f32(a,4) != hash_f32(b,4));
}

} // namespace

int main() {
#ifdef NDEBUG
    std::cout << "NDEBUG_BUILD=1\n";
#else
    std::cout << "NDEBUG_BUILD=0\n";
#endif

    run_suite("GEMV", test_gemv);
    run_suite("STATIC_PARALLEL", test_static_parallel_matches_serial);
    run_suite("RANK_ORDER", test_rank_order);
    run_suite("ARGMAX", test_argmax);
    run_suite("SCHEDULE_SIGNATURE", test_schedule_signature);
    run_suite("SPECULATIVE_MISMATCH", test_speculative_exactness);
    run_suite("SPECULATIVE_FULL_ACCEPT", test_speculative_full_accept);
    run_suite("WORKSPACE", test_workspace);
    run_suite("PIPELINE", test_pipeline);
    run_suite("HASH_STABILITY", test_hash_stability);

    std::cout << "CHECKS_TOTAL=" << g_gate.total << "\n";
    std::cout << "CHECKS_FAILED=" << g_gate.failed << "\n";
    std::cout << "CHECKS_PASSED=" << (g_gate.total - g_gate.failed) << "\n";
    std::cout << "GATE_EXECUTED_CHECKS=" << (g_gate.total > 0 ? 1 : 0) << "\n";

    const bool pass = (g_gate.total > 0 && g_gate.failed == 0);

    std::cout << "RAWRXD_DETERMINISTIC_DECODE_001="
              << (pass ? "PASS" : "FAIL") << "\n";

    return pass ? 0 : 2;
}
