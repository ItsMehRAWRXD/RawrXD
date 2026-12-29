// ============================================================================
// reap_execution_seal_test.cpp — positive/negative verification that the
// architecture-aware ExecutionSealPass cannot certify incomplete execution.
//
// These tests exercise the real certification predicate (header-only) and
// assert the fail-closed properties:
//   * Unknown architecture never certifies, even with a full exec witness.
//   * GenericFull/GptOss certify only when every real execution fact is set.
//   * Each missing fact (route, residual, kv write/read, finite, shape,
//     production decode, fallback, unsafe) blocks certification.
//   * MLA architectures require the strict MLA product seal, not the generic
//     execution witness.
//   * Witness state is request-scoped: ResetExec() clears certification.
// ============================================================================
#include "deep2/MlaCertAuthority.hpp"

#include <cstdio>
#include <string>

namespace Mca = Deep2::MlaCertAuthority;

static int g_failures = 0;

static void Check(bool condition, const char* name) {
    if (!condition) {
        std::printf("FAIL: %s\n", name);
        ++g_failures;
    } else {
        std::printf("PASS: %s\n", name);
    }
}

// Record a fully complete execution witness (all facts true).
static void FullExec() {
    Mca::NoteExecCompleteSuccess(/*outputFinite=*/true, /*outputShapeValid=*/true,
                                 /*kvWrite=*/true, /*kvRead=*/true,
                                 /*route=*/true, /*residual=*/true);
}

int main() {
    // --- Unknown architecture fails closed, even with a full witness. ---
    Mca::ResetExec();
    Mca::SetArch(Mca::Arch::Unknown);
    FullExec();
    Check(!Mca::ExecutionSealPass(), "unknown arch fails closed despite full witness");

    // --- GenericFull certifies with a complete witness. ---
    Mca::ResetExec();
    Mca::SetArch(Mca::Arch::GenericFull);
    FullExec();
    Check(Mca::ExecutionSealPass(), "GenericFull certifies complete execution");

    // --- GptOss certifies with a complete witness. ---
    Mca::ResetExec();
    Mca::SetArch(Mca::Arch::GptOss);
    FullExec();
    Check(Mca::ExecutionSealPass(), "GptOss certifies complete execution");

    // --- Request-scoped reset clears certification. ---
    Mca::ResetExec();
    Check(!Mca::ExecutionSealPass(), "ResetExec clears certification");

    // --- Each individual missing fact blocks certification. ---
    struct Neg { const char* name; void (*apply)(); };
    // Each case starts from ResetExec + GptOss + FullExec, then removes one fact.
    auto negFinite = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        Mca::NoteExecCompleteSuccess(false, true, true, true, true, true); };
    auto negShape = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        Mca::NoteExecCompleteSuccess(true, false, true, true, true, true); };
    auto negKvWrite = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        Mca::NoteExecCompleteSuccess(true, true, false, true, true, true); };
    auto negKvRead = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        Mca::NoteExecCompleteSuccess(true, true, true, false, true, true); };
    auto negRoute = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        Mca::NoteExecCompleteSuccess(true, true, true, true, false, true); };
    auto negResidual = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        Mca::NoteExecCompleteSuccess(true, true, true, true, true, false); };
    auto negForward = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        /* no NoteExecCompleteSuccess at all */ };
    auto negFallback = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        FullExec(); Mca::NoteExecFallback(); };
    auto negUnsafe = [](){ Mca::ResetExec(); Mca::SetArch(Mca::Arch::GptOss);
        FullExec(); Mca::NoteExecUnsafe(); };

    const Neg negatives[] = {
        {"missing output finiteness blocks", negFinite},
        {"missing output shape blocks", negShape},
        {"missing kv write blocks", negKvWrite},
        {"missing kv read blocks", negKvRead},
        {"missing route metrics blocks", negRoute},
        {"missing residual metrics blocks", negResidual},
        {"missing forward entry blocks", negForward},
        {"fallback path blocks", negFallback},
        {"unsafe path blocks", negUnsafe},
    };
    for (const auto& n : negatives) {
        n.apply();
        Check(!Mca::ExecutionSealPass(), n.name);
    }

    // --- MLA requires the strict MLA product seal, not the generic witness. ---
    Mca::ResetExec();
    Mca::SetArch(Mca::Arch::Mla);
    FullExec(); // generic witness must NOT satisfy MLA
    Check(!Mca::ExecutionSealPass(),
          "MLA arch not certified by generic witness alone");

    std::printf("REAP_EXECUTION_SEAL_TEST failures=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}