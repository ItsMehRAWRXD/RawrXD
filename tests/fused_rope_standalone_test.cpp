#include "deep2/FusedInferenceKernel.hpp"
#include <cmath>
#include <cstdio>
#include <stdexcept>

int main() {
    Deep2::FusedRoPE rope;
    Deep2::RoPEConfig cfg{};
    cfg.max_seq_len = 8;
    cfg.head_dim = 4;
    cfg.theta = 10000.0f;
    cfg.scaling_factor = 1.0f;
    try { rope.Initialize(cfg); }
    catch (...) { std::fprintf(stderr, "valid RoPE config rejected\n"); return 1; }

    float qk[] = {1.0f, 0.0f, 0.0f, 1.0f};
    rope.RotateInPlace(qk, 4, 0);
    if (std::fabs(qk[0] - 1.0f) > 1e-6f ||
        std::fabs(qk[1]) > 1e-6f ||
        std::fabs(qk[2]) > 1e-6f ||
        std::fabs(qk[3] - 1.0f) > 1e-6f) {
        std::fprintf(stderr, "position-zero RoPE identity failed\n"); return 2;
    }

    float unchanged[] = {1.0f, 2.0f, 3.0f, 4.0f};
    rope.RotateInPlace(unchanged, 2, 0);
    if (unchanged[0] != 1.0f || unchanged[1] != 2.0f ||
        unchanged[2] != 3.0f || unchanged[3] != 4.0f) {
        std::fprintf(stderr, "dimension mismatch modified input\n"); return 3;
    }

    auto invalid = cfg;
    invalid.head_dim = 3;
    try { rope.Initialize(invalid); }
    catch (const std::invalid_argument&) { return 0; }
    catch (...) { std::fprintf(stderr, "unexpected exception for odd head dimension\n"); return 4; }
    std::fprintf(stderr, "odd head dimension was accepted\n");
    return 5;
}
