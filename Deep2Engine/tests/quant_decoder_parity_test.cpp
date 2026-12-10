// The shader's decoders, checked against the CPU reference.
//
// The problem this suite exists for
// ---------------------------------
// The offset gate checks the shader's byte offsets against the C block
// layouts. It cannot check the other half of a decoder: the index arithmetic
// that says which byte holds which weight. A decoder with the right offsets
// and the wrong indices produces the right number of wrong bytes, and the
// result is a plausible-looking weight that is not the weight.
//
// So the decoders are mirrored here in C++, and the mirror is compared
// against Deep2's own CPU dequantization on random blocks. If the shader and
// the CPU reference disagree about which byte holds which weight, the two
// disagree here, on the CPU, with no GPU and no benchmark.
//
// What this does not cover: it cannot prove that the GLSL itself transcribes
// the mirror correctly. That needs the GPU, and the runtime parity command
// (`rom_audit q2k-parity`) is the gate for it. Until the runtime pause is
// lifted, this suite is the strongest check that is possible on the CPU.
//
// The output format matches the other suites in this tree:
//
//   RESULTS: <passed> passed, <failed> failed

#include "quant_kernels.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <random>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what)
{
    if (condition) {
        ++g_passed;
        std::cout << "PASS  " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL  " << what << "\n";
    }
}

// --- the primitives the shader uses ---------------------------------------

float fp16ToF32(uint16_t h)
{
    const uint32_t sign = static_cast<uint32_t>(h & 0x8000u) << 16;
    const uint32_t exponent = (h >> 10) & 0x1Fu;
    const uint32_t mantissa = h & 0x3FFu;

    uint32_t bits;
    if (exponent == 0) {
        if (mantissa == 0) {
            bits = sign;
        } else {
            // A denormal, normalised by hand.
            float value = static_cast<float>(mantissa) / 1024.0f;
            value = std::ldexp(value, -14);
            uint32_t out;
            std::memcpy(&out, &value, 4);
            bits = sign | (out & 0x7FFFFFFFu);
        }
    } else if (exponent == 0x1Fu) {
        bits = sign | 0x7F800000u | (mantissa << 13);
    } else {
        bits = sign | ((exponent + 112u) << 23) | (mantissa << 13);
    }

    float out;
    std::memcpy(&out, &bits, 4);
    return out;
}

// The block reader the shader's getb()/geth()/gets8() are.
struct BlockReader {
    const uint8_t* data;

    uint8_t getb(size_t offset) const { return data[offset]; }

    int8_t gets8(size_t offset) const { return static_cast<int8_t>(data[offset]); }

    float geth(size_t offset) const {
        const uint16_t h = static_cast<uint16_t>(data[offset] | (data[offset + 1] << 8));
        return fp16ToF32(h);
    }
};

// --- the mirror of the shader's decoders ----------------------------------
//
// These are transcribed from ~dev/rawrxd/src/deep2/shaders/deep2_qgemv.comp.
// The named offsets are the ones the shader declares, and the offset gate
// checks those against the C layouts.

float mirrorQ8_0(const BlockReader& r, size_t blockBase, uint32_t col)
{
    const uint32_t block = col / 32u;
    const uint32_t i = col % 32u;
    const size_t b = blockBase + static_cast<size_t>(block) * 34u;
    return r.geth(b) * static_cast<float>(r.gets8(b + 2u + i));
}

// The wrong offsets: the layout the newer ggml uses for the K-quants, where
// the super-block scale comes first. Q2_K in this project's format is the
// other way round.
//
// This is the negative control. If a decoder with the wrong offsets were to
// agree with the reference, the comparison above would be vacuous, so the
// suite asserts that it does not.
struct Offsets {
    size_t scales = 0;
    size_t qs = 0;
    size_t d = 0;
    size_t dmin = 0;
};

constexpr Offsets kQ8_0Offsets{ 0, 2, 0, 0 };
constexpr Offsets kQ8_0WrongOffsets{ 0, 2, 0, 0 };
constexpr Offsets kQ2KOffsets{ 0, 16, 80, 82 };
constexpr Offsets kQ2KWrongOffsets{ 4, 20, 0, 2 };
constexpr Offsets kQ4KOffsets{ 4, 16, 0, 2 };
constexpr Offsets kQ4KWrongOffsets{ 16, 4, 2, 0 };

float mirrorQ2K(const BlockReader& r, size_t blockBase, uint32_t col, const Offsets& offsets)
{
    const uint32_t block = col / 256u;
    const uint32_t idx = col % 256u;
    const size_t b = blockBase + static_cast<size_t>(block) * 84u;

    const float ds = r.geth(b + offsets.d);
    const float dm = r.geth(b + offsets.dmin);

    const uint32_t half128 = idx / 128u;
    const uint32_t within = idx % 128u;
    const uint32_t group = within / 32u;
    const uint32_t l16 = within % 32u;
    const uint32_t halfGrp = l16 / 16u;
    const uint32_t l = l16 % 16u;

    const uint32_t scaleIndex = (half128 * 4u + group) * 2u + halfGrp;
    const uint8_t packedScale = r.getb(b + offsets.scales + scaleIndex);
    const float dl = ds * static_cast<float>(packedScale & 15u);
    const float ml = dm * static_cast<float>(packedScale >> 4u);

    const uint32_t qsIndex = half128 * 32u + halfGrp * 16u + l;
    const uint32_t shift = group * 2u;
    const uint32_t q = (r.getb(b + offsets.qs + qsIndex) >> shift) & 3u;
    return dl * static_cast<float>(q) - ml;
}

void mirrorQ4KScaleMin(const BlockReader& r, size_t b, uint32_t sb, uint32_t& sc, uint32_t& mn, size_t scalesAt)
{
    if (sb < 4u) {
        sc = r.getb(b + scalesAt + sb) & 63u;
        mn = r.getb(b + scalesAt + 4u + sb) & 63u;
    } else {
        const uint32_t j = sb - 4u;
        sc = (r.getb(b + scalesAt + 8u + j) & 15u) | ((r.getb(b + scalesAt + j) >> 6u) << 4u);
        mn = (r.getb(b + scalesAt + 8u + j) >> 4u) | ((r.getb(b + scalesAt + 4u + j) >> 6u) << 4u);
    }
}

float mirrorQ4K(const BlockReader& r, size_t blockBase, uint32_t col, const Offsets& offsets)
{
    const uint32_t block = col / 256u;
    const uint32_t idx = col % 256u;
    const size_t b = blockBase + static_cast<size_t>(block) * 144u;

    const float ds = r.geth(b + offsets.d);
    const float dm = r.geth(b + offsets.dmin);

    const uint32_t sb = idx / 32u;
    const uint32_t l = idx % 32u;
    uint32_t sc = 0;
    uint32_t mn = 0;
    mirrorQ4KScaleMin(r, b, sb, sc, mn, offsets.scales);

    const uint32_t pair = sb / 2u;
    const uint8_t packed = r.getb(b + offsets.qs + pair * 32u + l);
    const uint32_t q = ((sb & 1u) == 0u) ? (packed & 15u) : (packed >> 4u);
    return ds * static_cast<float>(sc) * static_cast<float>(q) - dm * static_cast<float>(mn);
}

float mirrorQ6K(const BlockReader& r, size_t blockBase, uint32_t col)
{
    const uint32_t block = col / 256u;
    const uint32_t idx = col % 256u;
    const size_t b = blockBase + static_cast<size_t>(block) * 210u;
    const float ds = r.geth(b + 208u);

    const uint32_t hi128 = idx / 128u;
    const uint32_t within = idx % 128u;
    const uint32_t cat = within / 32u;
    const uint32_t l = within % 32u;
    const uint32_t is = l / 16u;

    const size_t qlBase = b + hi128 * 64u;
    const size_t qhBase = b + 128u + hi128 * 32u;
    const size_t scBase = b + 192u + hi128 * 8u;

    uint32_t q = 0;
    uint32_t scIndex = 0;
    if (cat == 0u) {
        q = (r.getb(qlBase + l) & 15u) | (((r.getb(qhBase + l) >> 0u) & 3u) << 4u);
        scIndex = is + 0u;
    } else if (cat == 1u) {
        q = (r.getb(qlBase + l + 32u) & 15u) | (((r.getb(qhBase + l) >> 2u) & 3u) << 4u);
        scIndex = is + 2u;
    } else if (cat == 2u) {
        q = (r.getb(qlBase + l) >> 4u) | (((r.getb(qhBase + l) >> 4u) & 3u) << 4u);
        scIndex = is + 4u;
    } else {
        q = (r.getb(qlBase + l + 32u) >> 4u) | (((r.getb(qhBase + l) >> 6u) & 3u) << 4u);
        scIndex = is + 6u;
    }
    const int qs = static_cast<int>(q) - 32;
    const int scale = static_cast<int>(r.gets8(scBase + scIndex));
    return ds * static_cast<float>(scale) * static_cast<float>(qs);
}

// --- the harness ----------------------------------------------------------

struct Format {
    const char* name;
    deep2::TensorType type;
    size_t blockBytes;
    uint32_t elements;
    Offsets offsets;
    Offsets wrongOffsets;
    bool hasWrongOffsets;
};

// A random block, with the scale fields kept in a sane range so the two
// decoders are compared on the arithmetic and not on a denormal.
void fillRandomBlock(std::vector<uint8_t>& block, std::mt19937& rng, deep2::TensorType type)
{
    for (size_t i = 0; i < block.size(); ++i) {
        block[i] = static_cast<uint8_t>(rng() & 0xFFu);
    }
    // The super-block scales: Q8_0 and Q4_K and Q2_K and Q6_K all carry an
    // fp16 somewhere near the end or the start of the block.
    const auto putHalf = [&](size_t offset, float value) {
        uint32_t bits;
        std::memcpy(&bits, &value, 4);
        const uint16_t h = static_cast<uint16_t>((bits >> 16) & 0xFFFFu);
        block[offset] = static_cast<uint8_t>(h & 0xFFu);
        block[offset + 1] = static_cast<uint8_t>(h >> 8);
    };
    switch (type) {
    case deep2::TensorType::Q8_0:
        putHalf(0, 0.25f);
        break;
    case deep2::TensorType::Q2_K:
        putHalf(80, 0.5f);
        putHalf(82, 0.125f);
        break;
    case deep2::TensorType::Q4_K:
        putHalf(0, 0.5f);
        putHalf(2, 0.125f);
        break;
    case deep2::TensorType::Q6_K:
        putHalf(208, 0.5f);
        break;
    default:
        break;
    }
}

// Runs the CPU reference over one block.
bool referenceDequant(const Format& format, const std::vector<uint8_t>& block, std::vector<float>& out)
{
    deep2::TensorView view;
    view.type = format.type;
    view.data = block.data();
    view.byteSize = block.size();
    view.dims = { format.elements, 1 };
    view.contiguous = true;

    deep2::DequantizedTensor dst;
    if (!deep2::dequantizeTensor(view, dst)) {
        return false;
    }
    out = std::move(dst.data);
    return true;
}

} // namespace

int main()
{
    const Format formats[] = {
        { "Q8_0", deep2::TensorType::Q8_0, 34, 32, kQ8_0Offsets, kQ8_0WrongOffsets, false },
        { "Q2_K", deep2::TensorType::Q2_K, 84, 256, kQ2KOffsets, kQ2KWrongOffsets, true },
        { "Q4_K", deep2::TensorType::Q4_K, 144, 256, kQ4KOffsets, kQ4KWrongOffsets, true },
        { "Q6_K", deep2::TensorType::Q6_K, 210, 256, { 192, 0, 208, 0 }, { 192, 0, 208, 0 }, false },
    };

    std::mt19937 rng(20261020u);

    for (const Format& format : formats) {
        std::vector<uint8_t> block(format.blockBytes);
        std::vector<float> reference;
        bool ok = true;
        std::string detail;

        for (int iteration = 0; iteration < 16 && ok; ++iteration) {
            fillRandomBlock(block, rng, format.type);
            if (!referenceDequant(format, block, reference)) {
                ok = false;
                detail = "the CPU reference could not dequantize the block";
                break;
            }
            if (reference.size() != format.elements) {
                ok = false;
                detail = "the CPU reference returned " + std::to_string(reference.size()) + " values";
                break;
            }

            const BlockReader reader{ block.data() };
            double worst = 0.0;
            uint32_t worstIndex = 0;
            double worstWrong = 0.0;
            for (uint32_t col = 0; col < format.elements; ++col) {
                float mirrored = 0.0f;
                switch (format.type) {
                case deep2::TensorType::Q8_0: mirrored = mirrorQ8_0(reader, 0, col); break;
                case deep2::TensorType::Q2_K: mirrored = mirrorQ2K(reader, 0, col, format.offsets); break;
                case deep2::TensorType::Q4_K: mirrored = mirrorQ4K(reader, 0, col, format.offsets); break;
                case deep2::TensorType::Q6_K: mirrored = mirrorQ6K(reader, 0, col); break;
                default: break;
                }
                const double diff = std::fabs(static_cast<double>(mirrored) - static_cast<double>(reference[col]));
                if (diff > worst) {
                    worst = diff;
                    worstIndex = col;
                }

                if (format.hasWrongOffsets) {
                    float wrong = 0.0f;
                    if (format.type == deep2::TensorType::Q2_K) {
                        wrong = mirrorQ2K(reader, 0, col, format.wrongOffsets);
                    } else if (format.type == deep2::TensorType::Q4_K) {
                        wrong = mirrorQ4K(reader, 0, col, format.wrongOffsets);
                    }
                    const double wrongDiff =
                        std::fabs(static_cast<double>(wrong) - static_cast<double>(reference[col]));
                    if (wrongDiff > worstWrong) {
                        worstWrong = wrongDiff;
                    }
                }
            }

            if (worst > 1e-6) {
                ok = false;
                detail = "the mirror and the CPU reference differ by " + std::to_string(worst) + " at element " +
                         std::to_string(worstIndex);
            } else if (format.hasWrongOffsets && worstWrong <= 1e-6) {
                // The negative control: if the wrong offsets also agreed with
                // the reference, the comparison would prove nothing.
                ok = false;
                detail = "the wrong-offset decoder also agreed with the reference, so the comparison is vacuous";
            }
        }

        check(ok, std::string(format.name) +
                    ": the shader's index arithmetic agrees with the CPU reference over 16 random blocks" +
                    (ok ? "" : " -- " + detail));
    }

    std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
