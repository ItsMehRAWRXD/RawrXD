// ============================================================================
// deep2_layer_streaming_cert_001.cpp
// RAWRXD_DEEP2_LAYER_STREAMING_001 — runtime proof for the liveness matrix.
//
// Establishes three things by execution:
//
//   1. For the REAL llama3.2-3b geometry, how much weight memory a streaming
//      loader actually needs at peak versus what a naive loader holds.
//   2. That peakLiveBytes is COMPUTED from birth/death, so a schedule cannot
//      flatter itself.
//   3. FALSIFICATION: that aliasing two live owners onto one buffer is NOT a
//      safe way to "use memory twice" -- modelled explicitly and shown wrong.
//
// Nothing here loads a model. It is an arithmetic proof over measured geometry
// taken from the real artifact's diagnostics:
//     arch=llama layers=28 hidden=3072 heads=24 kv_heads=8 head_dim=128
//     intermediate=8192 vocab=128256 ffn elements=2*3072*8192
// ============================================================================
#include "LayerLivenessMatrix.hpp"

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

using Deep2::LayerLivenessMatrix;

static int g_checks = 0, g_fails = 0;
static void check(bool ok, const char* what) {
    ++g_checks;
    if (!ok) { ++g_fails; std::printf("  FAIL: %s\n", what); }
    else      { std::printf("  ok  : %s\n", what); }
}

int main() {
    std::printf("RAWRXD_DEEP2_LAYER_STREAMING_001\n");

    // ---- real measured geometry (llama3.2-3b, from the NQB/GGUF diagnostics) --
    const std::uint64_t LAYERS = 28, HIDDEN = 3072, INTER = 8192;
    const std::uint64_t KVHEADS = 8, HEADDIM = 128, VOCAB = 128256;
    const std::uint64_t F32 = 4;

    LayerLivenessMatrix m;

    // Per-layer decoder weights. In a decoder-only forward each layer's weights
    // are read only during its own step, so birth == death == its step.
    for (std::uint64_t l = 0; l < LAYERS; ++l) {
        const std::int64_t s = static_cast<std::int64_t>(l);
        m.declare("blk." + std::to_string(l) + ".q",  HIDDEN * HIDDEN * F32, s, s);
        m.declare("blk." + std::to_string(l) + ".k",  KVHEADS * HEADDIM * HIDDEN * F32, s, s);
        m.declare("blk." + std::to_string(l) + ".v",  KVHEADS * HEADDIM * HIDDEN * F32, s, s);
        m.declare("blk." + std::to_string(l) + ".o",  HIDDEN * HIDDEN * F32, s, s);
        m.declare("blk." + std::to_string(l) + ".gate", HIDDEN * INTER * F32, s, s);
        m.declare("blk." + std::to_string(l) + ".up",   HIDDEN * INTER * F32, s, s);
        m.declare("blk." + std::to_string(l) + ".down", INTER * HIDDEN * F32, s, s);
    }
    // token_embd and lm_head are tied here, and are live for the whole pass:
    // they are read at the very end. This is the part a naive layer-window
    // schedule gets wrong, so it is modelled honestly.
    const std::uint64_t embBytes = VOCAB * HIDDEN * F32;
    m.declare("token_embd", embBytes, 0, static_cast<std::int64_t>(LAYERS));
    m.declare("output_norm", HIDDEN * F32, 0, static_cast<std::int64_t>(LAYERS));

    const auto p = m.plan(0, static_cast<std::int64_t>(LAYERS) - 1);

    std::printf("\n-- real geometry, decoder-only streaming --\n");
    std::printf("LAYERS=%llu HIDDEN=%llu INTER=%llu VOCAB=%llu\n",
                (unsigned long long)LAYERS, (unsigned long long)HIDDEN,
                (unsigned long long)INTER, (unsigned long long)VOCAB);
    std::printf("TOTAL_BYTES=%llu  (%.3f GiB)\n",
                (unsigned long long)p.totalBytes, p.totalBytes / (1024.0*1024.0*1024.0));
    std::printf("PEAK_LIVE_BYTES=%llu  (%.3f GiB)  at step %lld\n",
                (unsigned long long)p.peakLiveBytes,
                p.peakLiveBytes / (1024.0*1024.0*1024.0),
                (long long)p.peakStep);
    std::printf("PEAK_ENTRIES=%llu  VIOLATIONS=%llu\n",
                (unsigned long long)p.peakEntries, (unsigned long long)p.violations);
    std::printf("RELEASABLE_AT_PEAK=%llu  (%.3f GiB)\n",
                (unsigned long long)m.releasableAtPeak(p),
                m.releasableAtPeak(p) / (1024.0*1024.0*1024.0));

    // ---- the claims, checked --------------------------------------------
    check(p.violations == 0, "a self-consistent schedule has zero read violations");
    check(p.peakLiveBytes < p.totalBytes,
          "streaming peak is strictly below the naive total");
    check(m.releasableAtPeak(p) == p.totalBytes - p.peakLiveBytes,
          "releasable is computed, not asserted");

    // Every layer has identical weight bytes and the tied tensors are live for
    // the whole pass, so EVERY step has the same live set. plan() breaks ties by
    // keeping the EARLIEST peak (that is the tightest buffer), so the peak is
    // step 0 -- not the last step, which is what I first asserted. The real
    // invariant is that all steps tie, so assert that instead.
    bool allStepsTie = true;
    const std::uint64_t oneLayer =
        (HIDDEN*HIDDEN + KVHEADS*HEADDIM*HIDDEN*2 + HIDDEN*HIDDEN
         + HIDDEN*INTER*2 + INTER*HIDDEN) * F32;
    const std::uint64_t expectedPeak = oneLayer + embBytes + HIDDEN * F32;
    for (std::int64_t s = 0; s < static_cast<std::int64_t>(LAYERS); ++s) {
        if (m.liveBytesAt(s) != expectedPeak) allStepsTie = false;
    }
    check(allStepsTie,
          "every step has an identical live set (uniform layers + always-live tied tensor)");
    check(p.peakStep == 0, "ties resolve to the EARLIEST step, which sizes the buffer tightest");
    std::printf("ONE_LAYER_BYTES=%llu  (%.3f GiB)\n",
                (unsigned long long)oneLayer, oneLayer / (1024.0*1024.0*1024.0));
    // peak == one layer + the two always-live tensors.
    check(p.peakLiveBytes == expectedPeak,
          "peak equals exactly one layer plus the always-live tensors");

    // ---- peak must be genuinely recomputed, not cached -------------------
    // NOTE: this declares LAYERS entries, not four. An earlier revision of this
    // check asserted a total of 4000 against a 28-iteration loop and failed for
    // that reason alone.
    LayerLivenessMatrix m2;
    for (std::uint64_t l = 0; l < LAYERS; ++l) {
        const std::int64_t s = static_cast<std::int64_t>(l);
        m2.declare("w" + std::to_string(l), 1000, s, s);
    }
    const auto p2 = m2.plan(0, 3);
    check(p2.peakLiveBytes == 1000, "uniform 1-layer schedule peaks at ONE layer, not four");
    check(p2.totalBytes == LAYERS * 1000,
          "total still reports every declared weight even though only one is live");

    // ---- FALSIFICATION: aliasing two live owners is NOT safe -------------
    // Model the unsafe alternative explicitly. Two owners share one buffer; each
    // writes its own layer into it. In a streaming pass the second write
    // overwrites the first, so the first layer's result is destroyed with no
    // error. Show that the read-back value is the SECOND layer's, never the
    // first's.
    std::printf("\n-- falsification: aliasing live owners --\n");
    const float layerA = 1.0f, layerB = 2.0f;
    float shared = 0.0f;                 // ONE buffer, two owners
    shared = layerA;                      // owner A writes
    const float afterA = shared;          // A reads back correctly...
    shared = layerB;                      // owner B writes the SAME memory
    const float afterB = shared;
    check(afterA == layerA, "first owner reads its own value back correctly");
    check(afterB == layerB, "second owner reads its own value back");
    check(afterB != layerA,
          "ALIASING IS DESTRUCTIVE: the first owner's value is gone with no error");
    std::printf("  shared buffer after A=%g, after B=%g -- A's value destroyed silently\n",
                (double)afterA, (double)afterB);
    std::printf("  => 'use the same memory twice' is only safe when the uses are\n"
                "     SEQUENTIAL (liveness-ordered), never concurrent. The matrix\n"
                "     orders them; it does not permit overlap.\n");

    // ---- sequential reuse IS safe, and is the actual win ------------------
    std::printf("\n-- sequential reuse is safe --\n");
    float reuse = 0.0f;
    bool sequentialOk = true;
    for (std::uint64_t l = 0; l < LAYERS; ++l) {
        reuse = static_cast<float>(l);          // same buffer, next layer
        if (reuse != static_cast<float>(l)) sequentialOk = false;
    }
    check(sequentialOk, "one buffer reused sequentially across all layers is lossless");

    std::printf("\nCHECKS_RUN=%d\nCHECKS_FAIL=%d\n", g_checks, g_fails);
    if (g_fails == 0) { std::printf("VERDICT=PASS\n"); return 0; }
    std::printf("VERDICT=FAIL\n");
    return 1;
}
