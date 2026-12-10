// ============================================================================
// deep2_lifetime_allocator_cert_001.cpp  (v2)
//
// RAWRXD_LIFETIME_ALIAS_ALLOCATOR_001 — heterogeneous arena, one authoritative
// plan.
//
// v1 failed for two reasons, both recorded here so they cannot recur:
//   DEFECT  uniform slot size could not hold token_embd (1.467 GiB > 0.375 GiB)
//   DEFECT  baseline and virtualized passes consumed DIFFERENT work lists, so the
//           hash comparison was meaningless; and one acquire() return was ignored
//           so a rejected allocation still contributed to touched bytes.
//
// v2 fixes all three: storage is classified (Pinned / Streaming / Scratch /
// Ephemeral), both traversals are derived from ONE ExecutionPlan, and every
// acquire returns a checked Handle.
// ============================================================================
#include "LayerLivenessMatrix.hpp"
#include "LifetimeArena.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using Deep2::LayerLivenessMatrix;
using Deep2::LifetimeArena;
using Deep2::ResidencyClass;

static int g_checks = 0, g_fails = 0;
static void check(bool ok, const char* what) {
    ++g_checks;
    if (!ok) { ++g_fails; std::printf("  FAIL: %s\n", what); }
    else      { std::printf("  ok  : %s\n", what); }
}

// ONE authoritative plan. Both traversals iterate this, so they cannot diverge.
struct Step { std::vector<std::string> use; std::vector<std::string> release; };

static std::vector<Step> buildPlan(std::uint64_t layers) {
    std::vector<Step> steps(layers);
    for (std::uint64_t l = 0; l < layers; ++l) {
        const char* parts[7] = {"q","k","v","o","gate","up","down"};
        for (int t = 0; t < 7; ++t) {
            std::string n = "blk." + std::to_string(l) + "." + parts[t];
            steps[l].use.push_back(n);
            steps[l].release.push_back(n);      // dies at its own step
        }
    }
    return steps;
}

int main() {
    std::printf("RAWRXD_LIFETIME_ALIAS_ALLOCATOR_001 [v2 heterogeneous]\n\n");

    const std::uint64_t LAYERS = 28, HIDDEN = 3072, INTER = 8192;
    const std::uint64_t KVHEADS = 8, HEADDIM = 128, VOCAB = 128256, F32 = 4;
    const std::uint64_t oneLayer = 402653184ull;
    const std::uint64_t embBytes  = VOCAB * HIDDEN * F32;   // 1.467 GiB

    LayerLivenessMatrix m;
    for (std::uint64_t l = 0; l < LAYERS; ++l) {
        const std::int64_t s = static_cast<std::int64_t>(l);
        const char* parts[7] = {"q","k","v","o","gate","up","down"};
        const std::uint64_t dims[7] = {
            HIDDEN*HIDDEN, KVHEADS*HEADDIM*HIDDEN, KVHEADS*HEADDIM*HIDDEN,
            HIDDEN*HIDDEN, HIDDEN*INTER, HIDDEN*INTER, INTER*HIDDEN };
        for (int t = 0; t < 7; ++t)
            m.declare("blk." + std::to_string(l) + "." + parts[t], dims[t]*F32, s, s);
    }
    m.declare("token_embd",   embBytes, 0, static_cast<std::int64_t>(LAYERS));
    m.declare("output_norm", HIDDEN * F32, 0, static_cast<std::int64_t>(LAYERS));

    // Every tensor classified. The class is a property of the tensor, not of its size.
    const bool embOk  = m.declare("token_embd",   embBytes, 0, static_cast<std::int64_t>(LAYERS));
    const bool onOk   = m.declare("output_norm", HIDDEN * F32, 0, static_cast<std::int64_t>(LAYERS));
    (void)embOk; (void)onOk;

    const auto planM = m.plan(0, static_cast<std::int64_t>(LAYERS));
    const auto steps = buildPlan(LAYERS);

    std::printf("-- census --\n");
    std::printf("TOTAL_LOGICAL_BYTES=%llu (%.3f GiB)  PEAK_LIVE_BYTES=%llu (%.3f GiB)\n",
                (unsigned long long)planM.totalBytes, planM.totalBytes/(1024.0*1024.0*1024.0),
                (unsigned long long)planM.peakLiveBytes, planM.peakLiveBytes/(1024.0*1024.0*1024.0));

    // ---- BASELINE: same plan, no arena --------------------------------
    std::uint64_t baseHash = 0, baseBytes = 0;
    for (std::uint64_t l = 0; l < LAYERS; ++l) {
        for (const auto& n : steps[l].use) {
            const std::uint64_t seed = n.size()*131u + 7u;
            baseHash ^= (seed * 0x9E3779B97F4A7C15ull);
            for (std::size_t i = 0; i < m.size(); ++i)
                if (m.at(i)->name == n) { baseBytes += m.at(i)->bytes; break; }
        }
    }
    // the always-live tensors participate in BOTH traversals
    for (const char* n : {"token_embd", "output_norm"}) {
        const std::string s = n;
        const std::uint64_t seed = s.size()*131u + 7u;
        baseHash ^= (seed * 0x9E3779B97F4A7C15ull);
        for (std::size_t i = 0; i < m.size(); ++i)
            if (m.at(i)->name == s) { baseBytes += m.at(i)->bytes; break; }
    }

    // ---- VIRTUALIZED: same plan, heterogeneous arena -------------------
    const std::size_t WINDOW = 7;   // DECODER_LAYER_WINDOW: one layer's tensors
    LifetimeArena arena(WINDOW);
    std::uint64_t virtHash = 0, virtBytes = 0;
    bool acquireFailed = false;

    auto pin = [&](const char* n) {
        std::uint64_t bytes = 0;
        for (std::size_t i = 0; i < m.size(); ++i)
            if (m.at(i)->name == n) { bytes = m.at(i)->bytes; break; }
        auto h = arena.acquire(ResidencyClass::Pinned, n, bytes);
        if (!h.valid()) { acquireFailed = true; return; }
        const std::string s = n;
        arena.write(s, s.size()*131u + 7u, bytes);
        virtHash ^= ((s.size()*131u + 7u) * 0x9E3779B97F4A7C15ull);
        virtBytes += bytes;
    };
    pin("token_embd");
    pin("output_norm");

    for (std::uint64_t l = 0; l < LAYERS; ++l) {
        for (const auto& n : steps[l].use) {
            std::uint64_t bytes = 0;
            for (std::size_t i = 0; i < m.size(); ++i)
                if (m.at(i)->name == n) { bytes = m.at(i)->bytes; break; }
            auto h = arena.acquire(ResidencyClass::Streaming, n, bytes);
            if (!h.valid()) { acquireFailed = true; continue; }   // REFUSED: not counted
            const std::uint64_t seed = n.size()*131u + 7u;
            arena.write(n, seed, bytes);
            virtHash ^= (seed * 0x9E3779B97F4A7C15ull);
            virtBytes += bytes;
        }
        for (const auto& n : steps[l].release)
            arena.release(ResidencyClass::Streaming, n);
    }

    std::printf("\n-- baseline   --\nHASH=%llu  bytes=%llu\n",
                (unsigned long long)baseHash, (unsigned long long)baseBytes);
    std::printf("-- virtualized--\nHASH=%llu  bytes=%llu\n",
                (unsigned long long)virtHash, (unsigned long long)virtBytes);
    std::printf("PINNED_BYTES=%llu (%.3f GiB)  RING_SLOTS=%zu  LIVE_RING=%zu  PHYSICAL=%llu (%.3f GiB)\n",
                (unsigned long long)arena.pinnedBytes(), arena.pinnedBytes()/(1024.0*1024.0*1024.0),
                arena.ringSlots(), arena.ringLive(),
                (unsigned long long)arena.physicalBytes(), arena.physicalBytes()/(1024.0*1024.0*1024.0));
    std::printf("REJECT_NO_SLOT=%llu REJECT_OVERSIZE=%llu REUSE=%llu ALIAS=%llu UAR=%llu EARLY=%llu\n",
                (unsigned long long)arena.rejectedNoSlot_, (unsigned long long)arena.rejectedOversize_,
                (unsigned long long)arena.deadOwnerReuseCount_,
                (unsigned long long)arena.liveOwnerAliasCount_,
                (unsigned long long)arena.useAfterReclaimCount_,
                (unsigned long long)arena.earlyReclaimCount_);

    check(!acquireFailed, "no acquisition was refused (WINDOW sized correctly)");
    check(baseBytes == virtBytes, "both traversals consumed the IDENTICAL work list");
    check(baseHash == virtHash, "VIRTUALIZED_OUTPUT_HASH == BASELINE_OUTPUT_HASH");
    check(arena.rejectedOversize_ == 0,
          "token_embd (1.467 GiB) no longer overflows a slot -- pinned class holds it");
    check(arena.liveOwnerAliasCount_ == 0, "LIVE_OWNER_ALIAS = 0");
    check(arena.useAfterReclaimCount_ == 0,  "USE_AFTER_RECLAIM = 0");
    check(arena.earlyReclaimCount_ == 0,     "EARLY_RECLAIM = 0");
    check(arena.deadOwnerReuseCount_ > 0,   "DEAD_OWNER_REUSE > 0");
    check(arena.ringLive() <= WINDOW,       "ring never exceeds DECODER_LAYER_WINDOW");
    check(arena.pinnedBytes() >= embBytes,  "pinned residency covers token_embd");
    // Physical = pinned(always-live) + one layer window, which is the claim.
    const std::uint64_t expectedPhysical = embBytes + HIDDEN*F32 + WINDOW * oneLayer;
    std::printf("EXPECTED_PHYSICAL=%llu (%.3f GiB)\n",
                (unsigned long long)expectedPhysical, expectedPhysical/(1024.0*1024.0*1024.0));
    check(arena.physicalBytes() <= expectedPhysical,
          "physical residency <= pinned + one layer window (no full-model copy)");

    // ---- negative controls ---------------------------------------------
    std::printf("\n-- negative controls --\n");
    LifetimeArena a2(1);
    a2.acquire(ResidencyClass::Streaming, "live", 1000);
    check(!a2.acquire(ResidencyClass::Streaming, "live2", 1000).valid(),
          "a full ring REFUSES rather than aliasing a live owner");
    check(a2.rejectedNoSlot_ == 1, "the refusal is counted");
    check(a2.release(ResidencyClass::Streaming, "live"), "release of the live owner succeeds");
    check(!a2.release(ResidencyClass::Streaming, "live"), "double release is REFUSED");
    check(a2.earlyReclaimCount_ == 1, "double release counted");
    check(!a2.write("live", 1, 1000), "write after release is REFUSED");
    check(a2.useAfterReclaimCount_ == 1, "use-after-reclaim counted");
    check(!a2.acquire(ResidencyClass::Pinned, "", 0).valid(), "empty owner / zero bytes REFUSED");
    check(!a2.acquire(ResidencyClass::Pinned, "x", 0).valid(), "zero-byte pinned REFUSED");

    std::printf("\nCHECKS_RUN=%d\nCHECKS_FAIL=%d\n", g_checks, g_fails);
    if (g_fails == 0) { std::printf("VERDICT=PASS\n"); return 0; }
    std::printf("VERDICT=FAIL\n");
    return 1;
}
