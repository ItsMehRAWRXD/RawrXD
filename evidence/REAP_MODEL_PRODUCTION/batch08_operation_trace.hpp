#pragma once
#include "batch07_differential.hpp"
#include <string_view>
#include <cstdint>

namespace rawrxd::reap::batch08 {
struct Operation {
    uint64_t token;
    uint32_t layer;
    std::string_view name;
};
struct Witness {
    uint64_t token=0;
    uint32_t layer=0;
    std::size_t ordinal=0;
    batch07::FourWay comparison{};
};
class Trace {
    std::size_t count_=0;
    bool failed_=false;
    Witness first_{};
public:
    bool observe(const Operation& op,
                 std::span<const float> co, std::span<const float> cp,
                 std::span<const float> go, std::span<const float> gp,
                 double atol, double rtol) noexcept {
        const auto result=batch07::differential(co,cp,go,gp,atol,rtol);
        const auto ordinal=count_++;
        if (!result.pass() && !failed_) {
            first_={op.token,op.layer,ordinal,result};
            failed_=true;
        }
        return result.pass();
    }
    bool pass() const noexcept { return count_!=0 && !failed_; }
    bool failed() const noexcept { return failed_; }
    std::size_t count() const noexcept { return count_; }
    const Witness& first() const noexcept { return first_; }
};
}
