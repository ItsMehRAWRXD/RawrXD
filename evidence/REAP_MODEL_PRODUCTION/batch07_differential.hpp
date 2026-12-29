#pragma once
#include <span>
#include <cmath>
#include <cstddef>
#include <limits>

namespace rawrxd::reap::batch07 {
enum class Verdict { Match, ShapeMismatch, Nonfinite, Divergence };
struct Comparison {
    Verdict verdict = Verdict::Match;
    std::size_t first = std::numeric_limits<std::size_t>::max();
    double max_abs = 0;
};
inline Comparison compare(std::span<const float> a, std::span<const float> b,
                          double atol, double rtol) noexcept {
    Comparison r;
    if (a.empty() || a.size()!=b.size() || !std::isfinite(atol) ||
        !std::isfinite(rtol) || atol<0 || rtol<0) {
        r.verdict=Verdict::ShapeMismatch; return r;
    }
    for(std::size_t i=0;i<a.size();++i) {
        if(!std::isfinite(a[i]) || !std::isfinite(b[i])) {
            if(r.verdict==Verdict::Match) r.first=i;
            r.verdict=Verdict::Nonfinite; continue;
        }
        const double d=std::abs(double(a[i])-double(b[i]));
        if(d>r.max_abs) r.max_abs=d;
        if(d>atol+rtol*std::abs(double(a[i])) && r.verdict==Verdict::Match) {
            r.verdict=Verdict::Divergence; r.first=i;
        }
    }
    return r;
}
struct FourWay {
    Comparison cpu_package, gpu_package, original_backend, package_backend;
    bool pass() const noexcept {
        return cpu_package.verdict==Verdict::Match &&
               gpu_package.verdict==Verdict::Match &&
               original_backend.verdict==Verdict::Match &&
               package_backend.verdict==Verdict::Match;
    }
};
inline FourWay differential(std::span<const float> cpu_original,
                            std::span<const float> cpu_package,
                            std::span<const float> gpu_original,
                            std::span<const float> gpu_package,
                            double atol, double rtol) noexcept {
    return {compare(cpu_original,cpu_package,atol,rtol),
            compare(gpu_original,gpu_package,atol,rtol),
            compare(cpu_original,gpu_original,atol,rtol),
            compare(cpu_package,gpu_package,atol,rtol)};
}
}
