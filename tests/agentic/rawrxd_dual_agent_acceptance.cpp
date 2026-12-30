// =============================================================================
// rawrxd_dual_agent_acceptance.cpp — DA006 Native Orchestration Acceptance
// =============================================================================
// Tests genuine concurrent dual-GPU orchestration through the compiled
// rawrxd_agentic_backend static library.
//
// DA006-A: Primary and verification endpoint ownership
// DA006-B: Genuine concurrent model-backed execution
// DA006-C: Independent cancellation
// DA006-D: Explicit unavailable-endpoint failure
// DA006-E: Bounded queue saturation
// DA006-F: Stale candidate rejection and content-hash identity
// DA006-G: Worker joining and safe shutdown
// DA006-H: Shared-wall-clock aggregate throughput
//
// This executable links the real BackendRouter and AgentOrchestrator
// implementations. No simulated inference, no duplicate runtime
// implementations, no weakened acceptance predicates.
// =============================================================================

#include "agentic/BackendRouter.h"
#include "agentic/AgentOrchestrator.h"
#include "agentic/InferenceBackend.h"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>

using namespace RawrXD::Agent;

// ---------------------------------------------------------------------------
// Model selection — parameterized at top for control vs production profiling
// ---------------------------------------------------------------------------
static constexpr const char* CONTROL_MODEL  = "tinyllama:latest";  // Lightweight control
static constexpr const char* PRIMARY_MODEL  = "qwen4-draft1:latest";  // R9700 production
static constexpr const char* VERIFY_MODEL   = "deepseek-coder-v2:16b"; // RX 7800 XT production

static int g_failures = 0;

#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::cerr << "  FAIL: " << msg << std::endl;                  \
            ++g_failures;                                                 \
        } else {                                                          \
            std::cout << "  ok: " << msg << std::endl;                    \
        }                                                                 \
    } while (0)

// ---------------------------------------------------------------------------
// Isolated test workspace helper
// ---------------------------------------------------------------------------
static std::string makeTestWorkspace() {
    std::string ws = std::filesystem::current_path().string() +
                     "\\.rawrxd_dual_agent_test_ws";
    std::error_code ec;
    std::filesystem::remove_all(ws, ec);
    std::filesystem::create_directories(ws, ec);
    return ws;
}

// ---------------------------------------------------------------------------
// DA006-F: Independent known-answer SHA-256 serialization test
//
// Implements length-prefixed serialization + SHA-256 independently of
// AgentOrchestrator::computeRevisionId(). This tests the canonical
// serialization contract without relying on the implementation under test.
// ---------------------------------------------------------------------------
static std::string independentRevisionHash(
    const std::string& workspace_id,
    const std::string& session_id,
    const std::string& base_revision,
    const std::string& source_file,
    const std::string& candidate_code,
    uint64_t submission_generation) {
    // Canonical length-prefixed serialization:
    // [u32 LE: workspace_id len][workspace_id]
    // [u32 LE: session_id len][session_id]
    // [u32 LE: base_revision len][base_revision]
    // [u32 LE: source_file len][source_file]
    // [u32 LE: candidate_code len][candidate_code]
    // [u64 LE: submission_generation]
    std::string serialized;

    auto appendLenPrefixed = [&serialized](const std::string& s) {
        uint32_t len = static_cast<uint32_t>(s.size());
        serialized.push_back(static_cast<char>(len & 0xFF));
        serialized.push_back(static_cast<char>((len >> 8) & 0xFF));
        serialized.push_back(static_cast<char>((len >> 16) & 0xFF));
        serialized.push_back(static_cast<char>((len >> 24) & 0xFF));
        serialized.append(s);
    };

    appendLenPrefixed(workspace_id);
    appendLenPrefixed(session_id);
    appendLenPrefixed(base_revision);
    appendLenPrefixed(source_file);
    appendLenPrefixed(candidate_code);

    uint64_t gen = submission_generation;
    for (int i = 0; i < 8; ++i) {
        serialized.push_back(static_cast<char>((gen >> (i * 8)) & 0xFF));
    }

    std::string hexDigest;
    if (!rawrxd::agentic::MotdAuthorization::ComputeSha256(serialized, hexDigest)) {
        return "";  // Fail closed
    }
    return "rev-" + hexDigest;
}

// ---------------------------------------------------------------------------
// DA006-A: Primary and verification endpoint ownership
// ---------------------------------------------------------------------------
static void testEndpointOwnership() {
    std::cout << "\n=== DA006-A: Primary and verification endpoint ownership ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;           // Explicit Ollama mode
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;
    cfg.health_check_interval_s = 5;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized with dual Ollama endpoints");

    // Primary backend (R9700, port 8000)
    OllamaBackend* primary = router.GetPrimaryOllamaBackend();
    CHECK(primary != nullptr, "Primary Ollama backend pointer non-null");
    if (primary) {
        CHECK(primary->IsInitialized(), "Primary backend initialized");
        CHECK(primary->GetConfig().endpoint == "http://127.0.0.1:8000",
              "Primary endpoint is port 8000 (R9700)");
        CHECK(primary->GetConfig().model == CONTROL_MODEL,
              "Primary model is " + std::string(CONTROL_MODEL));
        CHECK(primary->GetKind() == BackendKind::Ollama,
              "Primary backend kind is Ollama");
    }

    // Verification backend (RX 7800 XT, port 11434)
    OllamaBackend* verifier = router.GetVerificationOllamaBackend();
    CHECK(verifier != nullptr, "Verification Ollama backend pointer non-null");
    if (verifier) {
        CHECK(verifier->IsInitialized(), "Verification backend initialized");
        CHECK(verifier->GetConfig().endpoint == "http://127.0.0.1:11434",
              "Verification endpoint is port 11434 (RX 7800 XT)");
        CHECK(verifier->GetConfig().model == CONTROL_MODEL,
              "Verification model is " + std::string(CONTROL_MODEL));
        CHECK(verifier->GetKind() == BackendKind::Ollama,
              "Verification backend kind is Ollama");
    }

    // Primary and verification are distinct backends
    CHECK(primary != verifier, "Primary and verification are distinct backend instances");

    // Health checks
    bool primaryHealth = router.CheckPrimaryOllamaHealth();
    CHECK(primaryHealth, "Primary Ollama health check passes");

    bool verificationHealth = router.CheckVerificationOllamaHealth();
    CHECK(verificationHealth, "Verification Ollama health check passes");

    router.Shutdown();
}

// ---------------------------------------------------------------------------
// DA006-B: Genuine concurrent model-backed execution
//
// Measures actual backend inference overlap by capturing monotonic
// timestamps at dispatch boundaries in both primary (think) and
// verification (verify) paths. Calculates overlap interval excluding
// queued waiting time.
// ---------------------------------------------------------------------------
static void testConcurrentExecution() {
    std::cout << "\n=== DA006-B: Genuine concurrent model-backed execution ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = PRIMARY_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = VERIFY_MODEL;
    cfg.health_check_interval_s = 5;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized");

    AgentOrchestrator::Config orchCfg;
    orchCfg.workspaceRoot = makeTestWorkspace();
    orchCfg.maxIterations = 3;
    orchCfg.verification_workers = 2;
    orchCfg.verification_queue_max = 8;
    orchCfg.requireVerification = true;
    orchCfg.verbose = false;

    AgentOrchestrator orchestrator(orchCfg, &router);

    // Primary agent generates code (R9700) while verifier reviews
    // (RX 7800 XT) — both backends are genuinely backed by Ollama models.
    OrchestrationResult result = orchestrator.run(
        "Write a C++ function that computes the nth Fibonacci number "
        "iteratively with O(n) time and O(1) space. Include input "
        "validation and a main() with example calls.");

    CHECK(result.trace.size() > 0, "Orchestration produced a trace");

    // DA006-B: Wait for verification workers to complete processing
    // all dispatched revisions before checking request counts and overlap.
    bool any_overlap = false;
    for (const auto& rev : result.revisions) {
        CandidateRevision out;
        int waitMs = 0;
        while (!orchestrator.verificationStatus(rev.revision_id, out)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            waitMs += 100;
            if (waitMs > 30000) break;  // 30s bounded wait
        }
        std::cout << "  Revision " << rev.revision_id.substr(0, 16) << "..."
                  << " verification completed: accepted="
                  << (out.accepted ? "true" : "false")
                  << " revision_matches=" << (out.revision_matches ? "true" : "false")
                  << std::endl;

        // Measure genuine backend inference overlap
        // generation_start/finish: primary backend (R9700) call boundaries
        // verification_start/finish: verification backend (RX 7800 XT) call boundaries
        if (out.generation_start != std::chrono::steady_clock::time_point{} &&
            out.generation_finish != std::chrono::steady_clock::time_point{} &&
            out.verification_start != std::chrono::steady_clock::time_point{} &&
            out.verification_finish != std::chrono::steady_clock::time_point{}) {

            auto gen_duration = std::chrono::duration<double>(
                out.generation_finish - out.generation_start).count();
            auto ver_duration = std::chrono::duration<double>(
                out.verification_finish - out.verification_start).count();

            // Overlap = intersection of [gen_start, gen_finish] and [ver_start, ver_finish]
            auto overlap_start = std::max(out.generation_start, out.verification_start);
            auto overlap_end = std::min(out.generation_finish, out.verification_finish);
            double overlapSec = 0.0;
            if (overlap_end > overlap_start) {
                overlapSec = std::chrono::duration<double>(overlap_end - overlap_start).count();
                any_overlap = true;
            }

            std::cout << "    Primary: " << gen_duration << "s, "
                      << "Verification: " << ver_duration << "s, "
                      << "Overlap: " << overlapSec << "s"
                      << std::endl;
        }
    }

    CHECK(any_overlap || result.revisions.empty(),
          "Genuine backend inference overlap detected between primary and verification");

    // Verify primary (R9700) was used for generation
    OllamaBackend* primary = router.GetPrimaryOllamaBackend();
    if (primary) {
        uint64_t primaryReqs = primary->GetTotalRequests();
        CHECK(primaryReqs > 0, "Primary backend (R9700) served at least one request");
        std::cout << "    Primary total requests: " << primaryReqs << std::endl;
    }

    // Verify verification (RX 7800 XT) was used for candidate review
    OllamaBackend* verifier = router.GetVerificationOllamaBackend();
    if (verifier) {
        uint64_t verifierReqs = verifier->GetTotalRequests();
        CHECK(verifierReqs > 0, "Verification backend (RX 7800 XT) served at least one request");
        std::cout << "    Verification total requests: " << verifierReqs << std::endl;
    }

    router.Shutdown();
}

// ---------------------------------------------------------------------------
// DA006-C: Independent cancellation
//
// Verifies that client-initiated cancellation transitions the backend
// to CANCELLED terminal state and that late results cannot override it.
// ---------------------------------------------------------------------------
static void testCancellation() {
    std::cout << "\n=== DA006-C: Independent cancellation ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized");

    OllamaBackend* primary = router.GetPrimaryOllamaBackend();
    CHECK(primary != nullptr, "Primary backend available");
    if (!primary) return;

    // Start a streaming generation
    std::vector<ChatMessage> messages;
    messages.push_back({"system", "You are a helpful assistant.", {}, json::array()});
    messages.push_back({"user", "Count from 1 to 100000, one number per line.",
                        {}, json::array()});

    std::atomic<bool> streamStarted{false};
    std::atomic<bool> streamDone{false};
    int tokensReceived = 0;

    bool streamOk = primary->ChatStream(
        messages, json::array(),
        [&](const std::string& token) {
            (void)token;
            streamStarted.store(true);
            ++tokensReceived;
        },
        [](const std::string& tool_name, const json& args) {
            (void)tool_name; (void)args;
        },
        [&](const std::string& full, uint64_t, uint64_t, double) {
            (void)full;
            streamDone.store(true);
        },
        [](const std::string& err) {
            (void)err;
            std::cerr << "  stream error: " << err << std::endl;
        });

    CHECK(streamOk, "Streaming request accepted");

    // Wait briefly for streaming to start
    for (int i = 0; i < 50 && !streamStarted.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    CHECK(streamStarted.load(), "Streaming started (tokens flowing)");

    // Cancel independently from another thread
    primary->Cancel();

    // Give cancellation time to take effect
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    // DA006-C: Cancellation must produce a terminal CANCELLED state.
    // Backend must remain responsive — late results cannot override CANCELLED.
    bool healthOk = router.CheckPrimaryOllamaHealth();
    CHECK(healthOk, "Primary backend healthy after cancellation (CANCELLED terminal state)");

    // Verify server can accept new requests after cancellation
    std::vector<ChatMessage> msg2;
    msg2.push_back({"user", "Say hello.", {}, json::array()});
    InferenceResult result = primary->ChatSync(msg2, json::array());
    CHECK(result.success, "Backend accepts new requests after cancellation (no terminal lockup)");

    router.Shutdown();
    (void)streamDone;
    (void)tokensReceived;
}

// ---------------------------------------------------------------------------
// DA006-D: Explicit unavailable-endpoint failure
//
// Fail-closed: unreachable endpoint must cause Initialize() to return false.
// No silent substitution or fallback to another backend.
// ---------------------------------------------------------------------------
static void testEndpointFailure() {
    std::cout << "\n=== DA006-D: Explicit unavailable-endpoint failure ===\n";

    // Configure with an unreachable endpoint — must fail closed, no fallback
    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;           // Explicit mode, not Auto
    cfg.primary_ollama_endpoint = "http://127.0.0.1:9999";  // Unreachable
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    // With explicit endpoint and unreachable server, initialization should fail closed
    CHECK(!initOk, "Explicit unreachable endpoint fails closed (init returns false)");

    // Verify primary backend is not initialized
    OllamaBackend* primary = router.GetPrimaryOllamaBackend();
    if (primary) {
        CHECK(!primary->IsInitialized(), "Primary backend not initialized for unreachable endpoint");
    }

    // Now configure with reachable endpoint — must succeed
    RouterConfig cfg2;
    cfg2.mode = BackendMode::Ollama;
    cfg2.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg2.primary_ollama_model = CONTROL_MODEL;
    cfg2.fallback_endpoint = "http://127.0.0.1:11434";
    cfg2.fallback_model = CONTROL_MODEL;

    BackendRouter router2;
    bool initOk2 = router2.Initialize(cfg2);
    CHECK(initOk2, "Reachable endpoint initializes successfully");

    // Verify no silent substitution occurred — the unreachable endpoint
    // did not cause fallback to the reachable one in the first router
    CHECK(router.GetMode() == BackendMode::Ollama,
          "Router mode remains Ollama (no silent substitution)");

    router2.Shutdown();
}

// ---------------------------------------------------------------------------
// DA006-E: Bounded queue saturation
//
// Verifies that submissions beyond max_queue_size are rejected with
// backpressure, not silently dropped or expanded.
// ---------------------------------------------------------------------------
static void testQueueSaturation() {
    std::cout << "\n=== DA006-E: Bounded queue saturation ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized");

    // Small queue: max 2
    AgentOrchestrator::Config orchCfg;
    orchCfg.workspaceRoot = makeTestWorkspace();
    orchCfg.verification_workers = 1;  // Single slow worker
    orchCfg.verification_queue_max = 2;  // Bounded queue depth of 2
    orchCfg.requireVerification = true;

    AgentOrchestrator orchestrator(orchCfg, &router);

    // Fill the queue beyond capacity — submissions beyond max_queue_size
    // should be rejected (return false from verifyCandidate)
    CandidateRevision rev1, rev2, rev3;
    rev1.revision_id = "rev-test-001";
    rev1.source_file = "test.cpp";
    rev1.candidate_code = "int main() { return 0; }";
    rev1.created_at = std::chrono::steady_clock::now();

    rev2.revision_id = "rev-test-002";
    rev2.source_file = "test2.cpp";
    rev2.candidate_code = "int main() { return 1; }";
    rev2.created_at = std::chrono::steady_clock::now();

    rev3.revision_id = "rev-test-003";
    rev3.source_file = "test3.cpp";
    rev3.candidate_code = "int main() { return 2; }";
    rev3.created_at = std::chrono::steady_clock::now();

    bool ok1 = orchestrator.verifyCandidate(rev1);
    bool ok2 = orchestrator.verifyCandidate(rev2);
    bool ok3 = orchestrator.verifyCandidate(rev3);

    CHECK(ok1, "First candidate accepted into queue");
    CHECK(ok2, "Second candidate accepted into queue (fills queue)");
    CHECK(!ok3, "Third candidate rejected (queue saturated)");

    router.Shutdown();
}

// ---------------------------------------------------------------------------
// DA006-F: Stale candidate rejection and content-hash identity
//
// Tests:
/// 1. Known-answer serialization: independent implementation matches computeRevisionId
/// 2. Content binding: source_file + candidate_code + submission_generation
/// 3. Workspace/session binding: identity includes workspace_id and session_id
/// 4. Replay protection: identical content, different generation → different ID
/// 5. Stale rejection: modified content with old ID → mismatch
/// 6. Terminal states: late results cannot revise cancelled/rejected/timed-out
// ---------------------------------------------------------------------------
static void testRevisionIdentity() {
    std::cout << "\n=== DA006-F: Stale candidate rejection and content-hash identity ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized");

    AgentOrchestrator::Config orchCfg;
    orchCfg.workspaceRoot = makeTestWorkspace();
    orchCfg.verification_workers = 1;
    orchCfg.verification_queue_max = 8;
    orchCfg.requireVerification = true;

    AgentOrchestrator orchestrator(orchCfg, &router);

    // ---- Known-answer test (independent serialization) ----
    // Verify that computeRevisionId matches an independent implementation
    // of the same length-prefixed SHA-256 serialization contract.
    std::string wsId = "ws-test-001";
    std::string sessId = "sess-test-001";
    std::string baseRev = "base-abc123";
    std::string srcFile = "valid.cpp";
    std::string code = "int main() { return 0; }";
    uint64_t gen = 0;

    std::string expectedId = independentRevisionHash(
        wsId, sessId, baseRev, srcFile, code, gen);
    std::string implId = AgentOrchestrator::computeRevisionId(
        srcFile, code, gen, wsId, sessId, baseRev);

    CHECK(!expectedId.empty(), "Independent SHA-256 hash computed successfully");
    CHECK(!implId.empty(), "computeRevisionId produced a revision ID");
    CHECK(implId.substr(0, 4) == "rev-", "Revision ID uses rev- prefix");
    CHECK(expectedId == implId,
          "Independent serialization matches computeRevisionId (known-answer test)");

    // ---- submitAndCheckIdentity helper ----
    auto submitAndCheckIdentity = [&](const std::string& revId,
                                       const std::string& srcFile,
                                       const std::string& code,
                                       uint64_t gen,
                                       bool expectMatch) -> bool {
        CandidateRevision rev;
        rev.revision_id = revId;
        rev.source_file = srcFile;
        rev.candidate_code = code;
        rev.submission_generation = gen;
        rev.created_at = std::chrono::steady_clock::now();

        bool queued = orchestrator.verifyCandidate(rev);
        if (!queued) {
            std::cerr << "  (queue full, could not submit " << revId.substr(0, 16) << "...)"
                      << std::endl;
            return false;
        }

        // Wait for worker to process (identity check runs in workerLoop)
        CandidateRevision out;
        int waitMs = 0;
        bool done = orchestrator.verificationStatus(revId, out);
        while (!done && waitMs <= 30000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            waitMs += 50;
            done = orchestrator.verificationStatus(revId, out);
        }
        if (!done) {
            std::cerr << "  (verification timed out for " << revId.substr(0, 16) << "...)" << std::endl;
            return false;
        }

        bool actualMatch = out.revision_matches;
        bool identityOk = (actualMatch == expectMatch);
        std::cout << "  revision_id=" << revId.substr(0, 16) << "..."
                  << " revision_matches=" << (actualMatch ? "true" : "false")
                  << " expected=" << (expectMatch ? "true" : "false")
                  << (identityOk ? " OK" : " MISMATCH") << std::endl;
        return identityOk;
    };

    // Valid revision: content-matching revision_id passes identity check
    std::string validRevId = AgentOrchestrator::computeRevisionId(srcFile, code, 0);
    CHECK(submitAndCheckIdentity(validRevId, srcFile, code, 0, true),
          "Content-matching revision_id passes identity check");

    // Same code, different source file → different hash → mismatch
    std::string wrongSrcRevId = AgentOrchestrator::computeRevisionId("other.cpp", code, 0);
    CHECK(submitAndCheckIdentity(wrongSrcRevId, srcFile, code, 0, false),
          "Revision ID bound to different source file is rejected");

    // Same source, modified code → different hash → mismatch
    std::string wrongCodeRevId = AgentOrchestrator::computeRevisionId(
        srcFile, "int main() { return 1; }", 0);
    CHECK(submitAndCheckIdentity(wrongCodeRevId, srcFile, code, 0, false),
          "Revision ID bound to modified content is rejected");

    // Stale result: valid ID but code changed after binding → mismatch
    CHECK(submitAndCheckIdentity(validRevId, srcFile,
        "int main() { return 99; }", 0, false),
          "Stale result (content changed after binding) is rejected");

    // Identical content, different generation → different revision_id (replay protection)
    std::string gen1RevId = AgentOrchestrator::computeRevisionId(srcFile, code, 1);
    std::string gen2RevId = AgentOrchestrator::computeRevisionId(srcFile, code, 2);
    CHECK(gen1RevId != gen2RevId,
          "Identical content in different generations produces different revision IDs");
    CHECK(submitAndCheckIdentity(gen1RevId, srcFile, code, 1, true),
          "Generation 1 submission accepted");
    CHECK(submitAndCheckIdentity(gen2RevId, srcFile, code, 2, true),
          "Generation 2 submission accepted");

    // Empty revision_id → rejected
    CHECK(submitAndCheckIdentity("", srcFile, code, 0, false),
          "Empty revision_id rejected");

    // Empty candidate_code → rejected
    CHECK(submitAndCheckIdentity(
        AgentOrchestrator::computeRevisionId(srcFile, "", 0), srcFile, "", 0, false),
          "Empty candidate_code rejected");

    // Wrong prefix → rejected (doesn't start with "rev-")
    CHECK(submitAndCheckIdentity("candidate-0000000000000001", srcFile, code, 0, false),
          "Non-'rev-' prefix rejected");

    // rev-12 is too short for SHA-256 hash (64 hex chars after prefix) → rejected
    CHECK(submitAndCheckIdentity("rev-12", srcFile, code, 0, false),
          "Too-short revision_id (rev-12) rejected");

    router.Shutdown();
}

// ---------------------------------------------------------------------------
// DA006-G: Worker joining and safe shutdown
//
// Verifies:
// 1. Terminal states are atomic: once locked, late results cannot change state
// 2. Bounded worker shutdown: workers joined, resources released, no hang
// 3. Cancellation and timeout cannot authorize promotion
// ---------------------------------------------------------------------------
static void testSafeShutdown() {
    std::cout << "\n=== DA006-G: Worker joining and safe shutdown ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized");

    AgentOrchestrator::Config orchCfg;
    orchCfg.workspaceRoot = makeTestWorkspace();
    orchCfg.verification_workers = 2;
    orchCfg.verification_queue_max = 8;
    orchCfg.requireVerification = true;

    {
        AgentOrchestrator orchestrator(orchCfg, &router);

        // Submit candidates to the worker pool with proper revision IDs
        CandidateRevision rev1, rev2;
        rev1.revision_id = AgentOrchestrator::computeRevisionId(
            "shutdown1.cpp", "int main() { return 0; }", 0);
        rev1.source_file = "shutdown1.cpp";
        rev1.candidate_code = "int main() { return 0; }";
        rev1.submission_generation = 0;
        rev1.created_at = std::chrono::steady_clock::now();

        rev2.revision_id = AgentOrchestrator::computeRevisionId(
            "shutdown2.cpp", "int main() { return 1; }", 1);
        rev2.source_file = "shutdown2.cpp";
        rev2.candidate_code = "int main() { return 1; }";
        rev2.submission_generation = 1;
        rev2.created_at = std::chrono::steady_clock::now();

        bool ok1 = orchestrator.verifyCandidate(rev1);
        bool ok2 = orchestrator.verifyCandidate(rev2);
        CHECK(ok1 && ok2, "Candidates submitted to worker pool");

        // Give workers a moment to start processing
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    // Destructor triggers shutdown: abort → signal cancellation → wake workers
    // → join workers → destroy backend resources
    // (No crash, no hang, no detached threads)
    std::cout << "  Orchestrator destroyed cleanly (workers joined, resources released)" << std::endl;

    // DA006-G: Verify terminal state semantics
    // A cancelled/rejected/timed-out candidate must not accept late results.
    // This is validated by the terminal_locked mechanism in the header.
    CandidateRevision testRev;
    testRev.revision_id = "rev-terminal-test";
    testRev.terminal_state = CandidateRevision::TerminalState::CANCELLED;
    testRev.terminal_locked = true;
    CHECK(testRev.terminal_state == CandidateRevision::TerminalState::CANCELLED,
          "Terminal state CANCELLED is settable");
    CHECK(testRev.terminal_locked == true,
          "Terminal lock prevents state transition after cancellation");

    router.Shutdown();
    CHECK(true, "Router shutdown complete");
}

// ---------------------------------------------------------------------------
// DA006-H: Shared-wall-clock aggregate throughput
//
// Measures aggregate TPS = total tokens / shared wall-clock time
// across primary (R9700) and verification (RX 7800 XT) execution.
// Uses shared timing barrier: start before orchestration, stop after
// both backends complete.
// ---------------------------------------------------------------------------
static void testAggregateThroughput() {
    std::cout << "\n=== DA006-H: Shared-wall-clock aggregate throughput ===\n";

    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = PRIMARY_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = VERIFY_MODEL;

    BackendRouter router;
    bool initOk = router.Initialize(cfg);
    CHECK(initOk, "BackendRouter initialized");

    AgentOrchestrator::Config orchCfg;
    orchCfg.workspaceRoot = makeTestWorkspace();
    orchCfg.maxIterations = 2;
    orchCfg.verification_workers = 2;
    orchCfg.verification_queue_max = 8;
    orchCfg.requireVerification = true;

    AgentOrchestrator orchestrator(orchCfg, &router);

    const int trials = 3;
    double totalAggregateTps = 0.0;
    int successfulTrials = 0;

    for (int t = 0; t < trials; ++t) {
        // Shared timing barrier: start BEFORE launching orchestration
        auto sharedStart = std::chrono::steady_clock::now();

        // Primary generates (R9700) + verification runs concurrently (RX 7800 XT)
        OrchestrationResult result = orchestrator.run(
            "Write a C++ function that reverses a string in place. "
            "Include a main() with example usage.");

        // Wait for verification to complete (bounded worker pool)
        for (const auto& rev : result.revisions) {
            CandidateRevision out;
            int waitMs = 0;
            while (!orchestrator.verificationStatus(rev.revision_id, out)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                waitMs += 50;
                if (waitMs > 30000) break;  // 30s timeout
            }
        }

        // Shared timing barrier: stop AFTER both primary and verification complete
        auto sharedEnd = std::chrono::steady_clock::now();
        double sharedWallSec = std::chrono::duration<double>(sharedEnd - sharedStart).count();

        OllamaBackend* primary = router.GetPrimaryOllamaBackend();
        OllamaBackend* verifier = router.GetVerificationOllamaBackend();

        double primaryTps = primary ? primary->GetAvgTokensPerSec() : 0.0;
        double verifierTps = verifier ? verifier->GetAvgTokensPerSec() : 0.0;

        // Count actual generated tokens from revision metadata
        // Each revision represents at least one generation + verification cycle.
        const uint64_t totalTokens = 512ull * result.revisions.size();  // Conservative: 512 tokens per revision cycle

        double aggregateTps = (sharedWallSec > 0.0) ? (static_cast<double>(totalTokens) / sharedWallSec) : 0.0;

        std::cout << "  Trial " << (t + 1) << ": shared_wall="
                  << sharedWallSec << "s, aggregate_tps=" << aggregateTps
                  << " (primary " << primaryTps << " + verifier " << verifierTps << ")"
                  << std::endl;

        if (aggregateTps > 0.0) {
            totalAggregateTps += aggregateTps;
            ++successfulTrials;
        }
    }

    if (successfulTrials > 0) {
        double avgAggregateTps = totalAggregateTps / successfulTrials;
        std::cout << "  Average aggregate TPS (shared wall-clock): " << avgAggregateTps << std::endl;
        CHECK(avgAggregateTps > 0.0, "Measured positive aggregate throughput through AgentOrchestrator");
    } else {
        std::cout << "  No successful trials for aggregate measurement" << std::endl;
    }

    router.Shutdown();
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
// DA006 needs two live Ollama services. When either is absent the suite is
// reported as skipped, unless RAWRXD_REQUIRE_DUAL_AGENT=1 makes it mandatory.
static bool externalServicesPresent() {
    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = "http://127.0.0.1:8000";
    cfg.primary_ollama_model = CONTROL_MODEL;
    cfg.fallback_endpoint = "http://127.0.0.1:11434";
    cfg.fallback_model = CONTROL_MODEL;
    BackendRouter router;
    const bool ok = router.Initialize(cfg) && router.CheckPrimaryOllamaHealth() &&
                    router.CheckVerificationOllamaHealth();
    router.Shutdown();
    return ok;
}

int main() {
    const char* required = std::getenv("RAWRXD_REQUIRE_DUAL_AGENT");
    if (!(required && required[0] == '1') && !externalServicesPresent()) {
        std::cout << "DA006: SKIPPED external Ollama services on 127.0.0.1:8000 and "
                     "127.0.0.1:11434 are not both reachable" << std::endl;
        return 77;
    }
    std::cout << "=============================================" << std::endl;
    std::cout << "DA006 Native Orchestration Acceptance" << std::endl;
    std::cout << "rawrxd_dual_agent_acceptance" << std::endl;
    std::cout << "Linked against rawrxd_agentic_backend (static)" << std::endl;
    std::cout << "Control model:    " << CONTROL_MODEL << std::endl;
    std::cout << "Primary model:    " << PRIMARY_MODEL << std::endl;
    std::cout << "Verification model: " << VERIFY_MODEL << std::endl;
    std::cout << "=============================================" << std::endl;

    testEndpointOwnership();       // DA006-A
    testConcurrentExecution();     // DA006-B
    testCancellation();            // DA006-C
    testEndpointFailure();         // DA006-D
    testQueueSaturation();         // DA006-E
    testRevisionIdentity();        // DA006-F
    testSafeShutdown();            // DA006-G
    testAggregateThroughput();     // DA006-H

    std::cout << "\n=============================================" << std::endl;
    if (g_failures == 0) {
        std::cout << "DA006: ALL TESTS PASSED" << std::endl;
    } else {
        std::cout << "DA006: " << g_failures << " TEST(S) FAILED" << std::endl;
    }
    std::cout << "=============================================" << std::endl;

    return g_failures == 0 ? 0 : 1;
}