#pragma once
#include <cmath>
#include <cstddef>
#include <limits>
#include <vector>
namespace Deep2 {
struct LogitsAudit {
    int finite = 1;
    int hasVariance = 0;
    float maxAbs = 0.f;
};
inline LogitsAudit AuditLogits(const float* logits, size_t n) {
    LogitsAudit a{};
    if (!logits || n == 0) { a.finite = 0; return a; }
    double mn = 0.0, mx = 0.0;
    for (size_t i = 0; i < n; ++i) {
        const float v = logits[i];
        if (!std::isfinite(v)) {
            // A rejected logit vector cannot yield valid distribution statistics.
            a.finite = 0;
            a.hasVariance = 0;
            a.maxAbs = 0.f;
            return a;
        }
        const double d = static_cast<double>(v);
        if (i == 0) mn = mx = d;
        if (d < mn) mn = d;
        if (d > mx) mx = d;
        const float av = std::fabs(v);
        if (av > a.maxAbs) a.maxAbs = av;
    }
    // Double arithmetic prevents an FP32 max-minus-min overflow to infinity.
    a.hasVariance = (mx - mn) > 1.0e-6 ? 1 : 0;
    return a;
}
} // namespace Deep2
