#pragma once
#include <cstdint>
#include <cstddef>

extern "C" float ReapWeightEight(const uint8_t*, const float*, float, float, unsigned, float);
extern "C" uint32_t ReapWeightScaleMin(const uint8_t*, unsigned);
extern "C" float ReapWeightBlock(const uint8_t*, const uint8_t*, const float*, const float*);
extern "C" float ReapWeightHalf(uint32_t);
extern "C" float ReapWeightRow(const uint8_t*, const float*, unsigned);
extern "C" void ReapWeightProjection(const uint8_t*, const float*, float*, unsigned, unsigned);
