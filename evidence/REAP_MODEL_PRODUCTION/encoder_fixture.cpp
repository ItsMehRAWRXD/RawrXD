// Q12 — Independent encoder fixture for ReapQ4KToQ2K::EncodeQ2 / Convert.
// Header-only; compiled standalone with cl.exe. Verifies the PHYSICAL Q4_K->Q2_K
// encoder (and Q2_K encode) against an INDEPENDENT reference decoder written here
// (not ReapQ4KToQ2K::DecodeQ2). Lossy: exact equality is NOT required; bounded
// error and valid byte counts / scale representation are.
#include "deep2/ReapQ4KToQ2K.hpp"
#include "deep2/ReapDensePlanner.hpp"
#include <cstdio>
#include <cmath>
#include <cstring>
#include <string>
#include <vector>

using namespace Deep2::ReapQuant;

static int g_pass = 0, g_fail = 0;
static void check(bool ok, const std::string& name, const std::string& detail = {}) {
    if (ok) { ++g_pass; std::printf("PASS %s %s\n", name.c_str(), detail.c_str()); }
    else    { ++g_fail; std::printf("FAIL %s %s\n", name.c_str(), detail.c_str()); }
}

// Independent Q2_K decoder (does NOT call DecodeQ2). Layout per GGUF Q2_K:
//  scales[16] bytes at [0..15], qs packed 2-bit at [16..79], d at [80..81], m at [82..83].
static bool refDecodeQ2(const Q2Block& b, Values& out) {
    const float d = Half(LoadHalf(b.data() + 80));
    const float m = Half(LoadHalf(b.data() + 82));
    if (!std::isfinite(d) || !std::isfinite(m)) return false;
    for (unsigned g = 0; g < 16; ++g) {
        const unsigned sc = b[g] & 15u, mn = b[g] >> 4;
        for (unsigned i = 0; i < 16; ++i) {
            const unsigned q = (b[16 + (g / 8) * 32 + (g % 2) * 16 + i] >> (2 * ((g % 8) / 2))) & 3u;
            out[16 * g + i] = d * sc * q - m * mn;
        }
    }
    return true;
}

static double errStats(const Values& a, const Values& b, double& maxAbs) {
    double sq = 0, sig = 0; maxAbs = 0;
    for (size_t i = 0; i < Elements; ++i) {
        const double d = double(a[i]) - double(b[i]);
        sq += d * d; sig += double(a[i]) * double(a[i]);
        maxAbs = std::max(maxAbs, std::abs(d));
    }
    return sig > 0 ? std::sqrt(sq / sig) : std::sqrt(sq);
}

static void runEncodeCase(const std::string& name, const Values& in, bool expectEncodable) {
    Q2Block q2{};
    const bool enc = EncodeQ2(in, q2);
    if (!expectEncodable) {
        check(!enc, name, "correctly rejected un-encodable input");
        return;
    }
    if (!enc) { check(false, name, "encode failed unexpectedly"); return; }
    Values back{};
    const bool dec = refDecodeQ2(q2, back);
    double maxAbs = 0; const double rel = dec ? errStats(in, back, maxAbs) : 1e30;
    // Q2_K ~2.6 bits/weight: relative RMS error should be modest for normal ranges.
    const bool ok = dec && std::isfinite(rel) && rel < 0.75;
    char buf[128]; std::snprintf(buf, sizeof(buf), "relRMS=%.4f maxAbs=%.4g", rel, maxAbs);
    check(ok, name, buf);
}

int main() {
    std::printf("== Q12 ReapQ4KToQ2K encoder fixture ==\n");

    // 1. all-zero
    { Values v{}; runEncodeCase("zero", v, true); }
    // 2. constant +1.0
    { Values v{}; v.fill(1.0f); runEncodeCase("const_pos", v, true); }
    // 3. constant -1.0
    { Values v{}; v.fill(-1.0f); runEncodeCase("const_neg", v, true); }
    // 4. mixed magnitudes (deterministic)
    { Values v{}; for (size_t i=0;i<Elements;++i) v[i]=float((int(i%7)-3))*0.25f + float(i%5)*0.01f; runEncodeCase("mixed", v, true); }
    // 5. tiny values (near fp16 denormal range)
    { Values v{}; for (size_t i=0;i<Elements;++i) v[i]=1e-6f*float(i+1); runEncodeCase("tiny", v, true); }
    // 6. large-but-valid (within fp16 range)
    { Values v{}; for (size_t i=0;i<Elements;++i) v[i]=(i&1)?1000.0f:-1000.0f; runEncodeCase("large_valid", v, true); }
    // 7. overflow beyond fp16 max -> must reject gracefully
    { Values v{}; v.fill(1e9f); runEncodeCase("overflow_reject", v, false); }
    // 8. NaN -> must reject gracefully
    { Values v{}; v.fill(std::nanf("")); runEncodeCase("nan_reject", v, false); }

    // 9. multiblock: several independent 256-elem blocks each encode to 84 bytes
    {
        bool allOk = true; int blocks = 4;
        for (int b = 0; b < blocks; ++b) {
            Values v{}; for (size_t i=0;i<Elements;++i) v[i]=float(b+1)*0.5f*float(i%3);
            Q2Block q2{}; if (!EncodeQ2(v, q2)) { allOk = false; break; }
            if (sizeof(Q2Block) != 84) allOk = false;
        }
        check(allOk, "multiblock", "4 blocks, 84 bytes each");
    }

    // 10. ConvertedBytes size math
    {
        uint64_t bytes = 0;
        const bool ok1 = ConvertedBytes(2048, 8ull * Q4Bytes, bytes) && bytes == 8ull * Q2Bytes;
        check(ok1, "converted_bytes_valid", "rowWidth=2048 8blocks -> 672B");
        uint64_t b2 = 0;
        const bool ok2 = !ConvertedBytes(255, 8ull * Q4Bytes, b2);   // row not block-aligned
        check(ok2, "converted_bytes_bad_row", "rowWidth=255 rejected");
        uint64_t b3 = 0;
        const bool ok3 = !ConvertedBytes(2048, 100, b3);             // original not multiple of 144
        check(ok3, "converted_bytes_bad_len", "origBytes=100 rejected");
    }

    // 11. Convert() on a hand-built all-zero Q4_K block (decodes to zeros)
    {
        Q4Block src{}; Q2Block dst{}; Error e{};
        const bool ok = Convert(src, dst, e);
        Values after{}; const bool dec = refDecodeQ2(dst, after);
        double maxAbs = 0; for (size_t i=0;i<Elements;++i) maxAbs = std::max(maxAbs, (double)std::abs(after[i]));
        check(ok && dec && maxAbs == 0.0, "convert_zero_block", "zero Q4_K -> zero Q2_K, err 0");
    }

    // 12. ReapDensePlanner (Q07/Q08): role classification + sensitivity + profile selection
    {
        using namespace Deep2::ReapQuant;
        check(classifyTensorRole("token_embd.weight") == TensorRole::EMBEDDING, "role_embedding");
        check(classifyTensorRole("blk.0.attn_q.weight") == TensorRole::ATTENTION_Q, "role_attn_q");
        check(classifyTensorRole("blk.0.attn_qkv.weight") == TensorRole::ATTENTION_QKV, "role_attn_qkv");
        check(classifyTensorRole("blk.0.ffn_down.weight") == TensorRole::FFN_DOWN, "role_ffn_down");
        check(classifyTensorRole("blk.0.attn_norm.weight") == TensorRole::NORMALIZATION, "role_norm");
        check(classifyTensorRole("output.weight") == TensorRole::LM_HEAD, "role_lm_head");
        check(classifyTensorRole("something_unknown.weight") == TensorRole::UNKNOWN, "role_unknown");
        check(staticSensitivity(TensorRole::NORMALIZATION) == Sensitivity::PROTECTED, "sens_norm_protected");
        check(staticSensitivity(TensorRole::FFN_DOWN) == Sensitivity::LOW, "sens_ffn_down_low");
        check(staticSensitivity(TensorRole::UNKNOWN) == Sensitivity::PROTECTED, "sens_unknown_protected");
        check(canEncode(kTypeQ4_K, kTypeQ2_K) == true, "enc_q4k_to_q2k");
        check(canEncode(kTypeQ4_K, kTypeQ4_K) == true, "enc_copy_exact");
        // R05 general registry: capability expanded beyond the v1 Q4_K->Q2_K special
        // case. Q4_K->Q6_K is now ENCODABLE but is precision expansion (does NOT
        // recover information already lost). Capability != policy.
        check(canEncode(kTypeQ4_K, kTypeQ6_K) == true, "enc_q4k_to_q6k_general_capable");
        check(classifyConv(kTypeQ4_K, kTypeQ6_K) == ConvClass::PRECISION_EXPANSION, "conv_q4k_to_q6k_expansion_not_recovery");
        // F32->Q2_K is the first-generation production path (high precision -> quantized).
        check(canEncode(kTypeF32, kTypeQ2_K) == true, "enc_f32_to_q2k_firstgen_capable");
        check(classifyConv(kTypeF32, kTypeQ2_K) == ConvClass::FIRST_GENERATION, "conv_f32_to_q2k_firstgen");
        check(classifyConv(kTypeQ4_K, kTypeQ2_K) == ConvClass::LOSSY_REQUANT, "conv_q4k_to_q2k_lossy_requant");
        // BALANCED reduces LOW/MODERATE Q4_K, preserves HIGH/PROTECTED
        check(selectTargetType(kTypeQ4_K, TensorRole::FFN_DOWN, QuantProfile::BALANCED) == kTypeQ2_K, "plan_bal_ffn_down");
        check(selectTargetType(kTypeQ4_K, TensorRole::ATTENTION_Q, QuantProfile::BALANCED) == kTypeQ4_K, "plan_bal_attn_q_kept");
        check(selectTargetType(kTypeQ4_K, TensorRole::NORMALIZATION, QuantProfile::BALANCED) == kTypeQ4_K, "plan_bal_norm_kept");
        // ULTRA reduces all non-PROTECTED Q4_K
        check(selectTargetType(kTypeQ4_K, TensorRole::ATTENTION_Q, QuantProfile::ULTRA) == kTypeQ2_K, "plan_ultra_attn_q");
        check(selectTargetType(kTypeQ4_K, TensorRole::NORMALIZATION, QuantProfile::ULTRA) == kTypeQ4_K, "plan_ultra_norm_kept");
        // PRESERVE never changes
        check(selectTargetType(kTypeQ4_K, TensorRole::FFN_DOWN, QuantProfile::PRESERVE) == kTypeQ4_K, "plan_preserve");
        // First-generation F32: MINIMUM reduces non-PROTECTED roles to Q2_K and keeps
        // PROTECTED roles at F32 (policy, not a capability limit).
        check(selectTargetType(kTypeF32, TensorRole::FFN_DOWN, QuantProfile::MINIMUM) == kTypeQ2_K, "plan_f32_firstgen_min_reduces");
        check(selectTargetType(kTypeF32, TensorRole::NORMALIZATION, QuantProfile::MINIMUM) == kTypeF32, "plan_f32_norm_protected_kept");
        check(selectTargetType(kTypeF32, TensorRole::FFN_DOWN, QuantProfile::PRESERVE) == kTypeF32, "plan_f32_preserve_kept");
    }

    std::printf("== Q12 RESULT pass=%d fail=%d ==\n", g_pass, g_fail);
    std::printf(g_fail == 0 ? "ENCODER_FIXTURE_PASS\n" : "ENCODER_FIXTURE_FAIL\n");
    return g_fail == 0 ? 0 : 1;
}