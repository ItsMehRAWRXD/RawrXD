#pragma once
#include <array>
#include <cmath>
#include <cstdint>
#include <span>
#include <limits>

namespace rawrxd::reap::batch06 {
// GGML Q4_0 wire layout: little-endian binary16 scale, 16 packed bytes.
// Low nibbles describe elements 0..15, high nibbles elements 16..31.
inline double half(uint16_t h) noexcept {
    const unsigned exponent = (h >> 10) & 31u;
    const unsigned fraction = h & 1023u;
    double value;
    if (exponent == 31) value = fraction ? std::numeric_limits<double>::quiet_NaN()
                                         : std::numeric_limits<double>::infinity();
    else if (!exponent) value = std::ldexp(double(fraction), -24);
    else value = std::ldexp(double(1024u + fraction), int(exponent) - 25);
    return (h & 0x8000u) ? -value : value;
}
inline bool decode(std::span<const uint8_t> bytes, std::array<double,32>& out) noexcept {
    if (bytes.size() != 18) return false;
    const double scale = half(uint16_t(bytes[0]) | (uint16_t(bytes[1]) << 8));
    if (!std::isfinite(scale)) return false;
    for (unsigned i=0;i<16;++i) {
        out[i] = scale * (int(bytes[2+i] & 15u)-8);
        out[i+16] = scale * (int(bytes[2+i] >> 4)-8);
    }
    return true;
}
inline bool dot(std::span<const uint8_t> bytes, std::span<const float> x, double& result) noexcept {
    if (bytes.size()%18 || x.size()%32 || bytes.size()/18 != x.size()/32) return false;
    double sum=0;
    std::array<double,32> weights{};
    for (size_t b=0;b<bytes.size()/18;++b) {
        if (!decode(bytes.subspan(b*18,18),weights)) return false;
        for (size_t i=0;i<32;++i) {
            if (!std::isfinite(x[b*32+i])) return false;
            sum += weights[i]*double(x[b*32+i]);
        }
    }
    if (!std::isfinite(sum)) return false;
    result=sum;
    return true;
}
}
